"""Dashboard views for the single capture AI observer."""
import json
import time
from pathlib import Path
import pandas as pd
import streamlit as st
from nidps_live_research_panel import display_events, exact_train_reference


def read_observer(root, current):
    value=current.get('telemetry_file')
    if not value: return None, []
    p=Path(value).resolve()
    if p.parent != (Path(root)/'.nidps_dashboard_runtime').resolve(): return None, []
    status=p.with_suffix('.ai.status.json'); events=p.with_suffix('.ai.jsonl')
    try: stats=json.loads(status.read_text(encoding='utf-8'))
    except (OSError,ValueError): return None, []
    rows=[]
    try:
        # Only complete persisted records are displayed, never sample/replay data.
        data=events.read_text(encoding='utf-8')
        for line in data.splitlines(keepends=True):
            if line.endswith('\n'): rows.append(json.loads(line))
    except FileNotFoundError: pass
    except (OSError,ValueError) as exc:
        stats['error']='Cannot read evidence: '+str(exc)
    return stats,rows


def metrics(stats, telemetry, running):
    st.caption('Current capture' if running else 'Most recent capture (stopped)')
    cols=st.columns(5)
    values=[(telemetry or {}).get('packets_captured','—'), (stats or {}).get('windows','—'), (stats or {}).get('flags','—'), (stats['windows']-stats['flags']) if stats else '—', (stats or {}).get('distinct','—')]
    for c,k,v in zip(cols,['Packets captured','AI windows','AI attack flags','AI benign predictions','Unique AI inputs'],values): c.metric(k,v)
    if stats:
        st.caption(f"AI eligible packets: {stats['eligible']:,} · Queue drops: {stats['drops']} · Pending: {stats['pending']} · Analysis: {stats['status']}")
        if stats.get('error'): st.error(stats['error'])
        if running and stats.get('updated_at') and time.time()-stats['updated_at']>5:
            st.warning('AI status update delayed; counters may be stale. Check capture console. The evidence log is independent.')
        if stats.get('telemetry_write_failures'):
            st.caption(f"Status publication failures: {stats['telemetry_write_failures']} (not packet drops).")
        if not running and stats['status']=='RUNNING': st.warning('Capture exited without confirmed AI shutdown; evidence may be incomplete.')
    elif running: st.warning('Waiting for AI observer telemetry. No prediction counts are inferred.')



def protocol_rows(rows):
    data=[]
    for proto in ('TCP','UDP','ICMP'):
        rr=[r for r in rows if r['protocol']==proto]
        flags=sum(int(r['prediction']) for r in rr)
        models=sorted({('Causal GRU' if r.get('input_contract')=='protocol_context_3x6' else 'Packet-window MLP') for r in rr})
        data.append({'Protocol':proto,'Model(s) observed':', '.join(models) or 'Not scored','Scored windows':len(rr),'AI flags':flags,'Benign':len(rr)-flags})
    return data

def protocol_summary(rows):
    st.subheader('AI protocol activity')
    data=protocol_rows(rows)
    st.dataframe(pd.DataFrame(data),hide_index=True,width='stretch')
    if rows:
        st.bar_chart(pd.DataFrame(data).set_index('Protocol')[['AI flags','Benign']],color=['#e05265','#29a58c'],stack=True)
        last=next((r for r in reversed(rows) if r['prediction']),None)
        if last:
            st.caption(f"Latest AI flag: {last['protocol']} | window {last['window_id']} | score {last['attack_probability']:.5f} | threshold {last['threshold']:.5f}. Inspect details in Monitoring.")
    else:st.caption('No complete windows yet.')

def release_evaluation(root):
    p=Path(root)/'research_protocol_context/fresh_gate.json'
    try:
        gate=json.loads(p.read_text(encoding='utf-8'))
        if not (gate.get('research_only') and gate.get('complete') and gate.get('pass')):
            raise ValueError('Frozen gate incomplete')
        data=[{'Phase':r['phase'],'Protocol':r['protocol'],'Expected scenario':('Burst' if r['scenario_proxy_label'] else 'Normal'),'Windows':r['n'],'Legacy flags':r['parent_flags'],'GRU flags':r['candidate_flags'],'Gate':('PASS' if r['pass'] else 'FAIL')} for r in gate['phases']]
    except (OSError,ValueError,KeyError) as exc:
        st.warning('Frozen specialist evidence unavailable: '+str(exc))
        return
    st.subheader('Frozen specialist evaluation')
    st.dataframe(pd.DataFrame(data),hide_index=True,width='stretch')
    st.caption('Fresh controlled host-only capture, same lab family; scenario proxies, not independent attack ground truth. Frozen threshold 0.5. No fresh broad-population recall estimate.')

def monitoring(root,current,running,telemetry):
    stats,rows=read_observer(root,current)
    metrics(stats,telemetry,running)
    st.caption('Live IPv4 TCP, UDP and ICMP; 10 eligible packets per protocol window, host-only. AI flags are predictions, not confirmed attack types; no automatic blocking.')
    if not rows:
        st.info('No complete AI windows recorded for this capture yet.')
        return
    st.subheader('Live AI decisions')
    st.caption('TCP: packet-window MLP. ICMP/UDP: causal GRU for new sessions. Historical logs retain their actual model.')
    protocol_summary(rows)
    if len(rows)>500: st.caption('Showing most recent 500 predictions; totals above include the full session.')
    compare_key='unified_compare_'+str(current.get('run_id'))
    if st.button('Verify MLP inputs against original training reference',disabled=running,key='unified_input_check'):
        try:
            with st.spinner('Comparing 39-feature MLP inputs only; GRU uses a different contract...'):
                st.session_state[compare_key]=exact_train_reference(rows,root)
        except Exception as exc: st.error(str(exc))
    comparison=st.session_state.get(compare_key)
    if comparison:
        st.write(f"Exact matches: {comparison['matching_windows']}/{comparison['compared_windows']} · Reference rows: {comparison['reference_rows']:,} · MLP rows only; GRU inputs are not comparable to this reference. Not proof of no memorization.")
    display_events(rows[-500:],comparison)


def threats(root,current):
    _,rows=read_observer(root,current)
    flagged=[r for r in rows if r['prediction']]
    st.subheader('AI warnings — latest capture')
    st.caption('AI warnings are not verified attack subtypes or source attribution.')
    if flagged:
        selected=st.selectbox('AI warning protocol',['All protocols','TCP','UDP','ICMP'],key='ai_warning_protocol')
        visible=[r for r in flagged if selected=='All protocols' or r['protocol']==selected]
        if visible: display_events(visible[-100:])
        else: st.caption('No AI warnings for this protocol.')
    else: st.caption('No recorded AI flags in the latest capture.')


def lab_evidence(root,current,result):
    if result.get('run_id')!=current.get('run_id'): return
    stats,rows=read_observer(root,current)
    if stats is None: return
    start=pd.Timestamp(result['started']).timestamp(); end=pd.Timestamp(result['finished']).timestamp()
    # Exact capture-time bounds, not attribution of every overlapping window to the test.
    inside=[r for r in rows if start<=r['capture_start']<=r['capture_end']<=end]
    st.markdown('#### AI decisions during this test')
    st.write(f"{len(inside)} complete windows captured during the test · {sum(r['prediction'] for r in inside)} AI flags")
    st.caption('Time overlap is not per-window ground truth. Windows straddling either boundary are excluded.')
    if inside: st.dataframe(pd.DataFrame([{'Protocol':r['protocol'],'Prediction':r['classification'],'Attack score':r['attack_probability'],'Input fingerprint':r['input_sha256'][:16]} for r in inside]),hide_index=True,width='stretch')
