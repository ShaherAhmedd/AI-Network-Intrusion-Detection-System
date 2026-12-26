"""Evidence-first, isolated Step668 live panel. Research only; no prevention dispatch."""
import argparse,hashlib,json,os,queue,struct,subprocess,sys,threading,time,uuid
from collections import Counter,deque
from pathlib import Path
import numpy as np
import pandas as pd
import streamlit as st
import torch
from scapy.all import AsyncSniffer,IP,TCP,UDP,ICMP,get_if_addr

HOST,VM,IFACE='192.168.56.1','192.168.56.101','Ethernet 2'
ENGINE='8cf5d7197b0c565e1a2e5823945828e6d067c1466dcdf4872691b83913662d51'
LIVE_KEY='nidps_research_live';GATE_KEY='nidps_research_gate'

def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def require(ok,msg):
    if not ok:raise RuntimeError(msg)

def read(p):return json.loads(Path(p).read_text(encoding='utf-8'))

def verified_bundle(root):
    root=Path(root).resolve();bundle=root/'research_step668';doc=read(bundle/'bundle_manifest.json');require(doc['research_only'] and not doc['deployment_approved'] and sha(root/'src/live_detection.py')==ENGINE==doc['original_engine_sha256_unchanged'],'Frozen research baseline mismatch')
    for r in doc['files']:
        p=(bundle/r['file']).resolve();require(p.is_relative_to(bundle.resolve()) and sha(p)==r['sha256'],'Bundle checksum mismatch: '+r['file'])
    sys.path.insert(0,str(bundle));return bundle

@st.cache_resource(show_spinner='Verifying Step668 and loading PyTorch…')
def load_model(root):
    bundle=verified_bundle(root);from nidps_step673_step668_inference import Step668ResearchInference
    from nidps_step675_protocol_window_adapter import ProtocolWindowAdapter
    torch.set_num_threads(2);pack=bundle/'checkpoints';model=Step668ResearchInference(root,pack/'mlp_log_timing_residual_candidate_research_only.pt',pack/'nidps_step659_manifest_fpr_candidate_research_only.pt');return model,ProtocolWindowAdapter

def canonical_vector(x):
    a=np.asarray(x,dtype='<f4').copy();a[a==0]=0;return a

class AuditedPredictor:
    def __init__(self,base):self.base=base;self.feature_columns=base.feature_columns;self.last=None;self.previous=None;self.seen=set()
    def predict(self,frame):
        raw=frame[self.feature_columns].to_numpy(dtype=np.float64,copy=True);require(raw.shape==(1,39),'Unexpected inference shape')
        # Same float32 tensor contract as the frozen wrapper, no overrides.
        vector=canonical_vector(self.base.scaler.transform(raw)[0]);digest=hashlib.sha256(vector.tobytes()).hexdigest();p=self.base.predict(frame);prob=float(p.iloc[0]['attack_probability']);pred=int(p.iloc[0]['prediction'])
        details={'input_sha256':digest,'input_changed':None if self.previous is None else digest!=self.previous,'first_occurrence_in_session':digest not in self.seen,'model_input_float32':vector.tolist(),'raw_features':{k:float(v) for k,v in zip(self.feature_columns,raw[0])},'threshold':float(self.base.threshold),'sensitivity':[]}
        if pred:
            # Diagnostic only: neutralize each standardized dimension independently, then measure logit drop.
            # The original prediction is unchanged; counterfactuals need not represent physically valid packets.
            variants=np.repeat(vector[None,:],39,axis=0);variants[np.arange(39),np.arange(39)]=0
            with torch.inference_mode():
                orig=float(self.base.model(torch.from_numpy(vector[None,:]))[0]);alt=self.base.model(torch.from_numpy(variants)).detach().cpu().numpy()
            delta=orig-alt;order=np.argsort(-delta)[:5]
            details['sensitivity']=[{'feature':self.feature_columns[i],'value':float(raw[0,i]),'logit_drop_if_neutralized':float(delta[i])} for i in order if delta[i]>0]
        self.previous=digest;self.seen.add(digest);self.last=details;return p

class AuditedRouter:
    def __init__(self,model,router_type=None):
        if router_type is None:from nidps_step675_protocol_window_adapter import ProtocolWindowAdapter as router_type
        self.audit=AuditedPredictor(model);self.router=router_type(self.audit);self.window_no=0
    @property
    def counts(self):return self.router.counts
    def add(self,pkt):
        proto='TCP' if TCP in pkt else 'UDP' if UDP in pkt else 'ICMP' if ICMP in pkt else None
        prior=list(self.router.pending.get(proto,())) if proto else [];event=self.router.add(pkt)
        if event is None:return None
        packets=prior+[pkt];require(len(packets)==event['packet_count']==10 and self.audit.last is not None,'Packet evidence mismatch');h=hashlib.sha256()
        for q in packets:
            raw=bytes(q);ts=str(q.time).encode();h.update(struct.pack('<II',len(ts),len(raw)));h.update(ts);h.update(raw)
        self.window_no+=1;event.update(self.audit.last,window_id=self.window_no,packet_window_sha256=h.hexdigest(),capture_start=float(packets[0].time),capture_end=float(packets[-1].time));require(event['prevention_eligible'] is False,'Unexpected prevention eligibility');return event

class LiveSession:
    def __init__(self,model,router_type,duration):
        self.router=AuditedRouter(model,router_type);self.duration=duration;self.stop_event=threading.Event();self.lock=threading.Lock();self.q=queue.Queue(maxsize=4096);self.events=deque(maxlen=500);self.count=Counter();self.errors=[];self.status='STARTING';self.started=time.monotonic();self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def callback(self,pkt):
        with self.lock:self.count['captured']+=1
        try:self.q.put_nowait(pkt)
        except queue.Full:
            with self.lock:self.count['drops']+=1
    def run(self):
        sniffer=None
        try:
            require(get_if_addr(IFACE)==HOST,'Expected host-only adapter is unavailable');sniffer=AsyncSniffer(iface=IFACE,filter=f'ip and host {HOST} and host {VM} and (tcp or udp or icmp)',store=False,prn=self.callback);sniffer.start();time.sleep(.7);require(sniffer.running,'Npcap failed to start')
            with self.lock:self.status='RUNNING'
            while not self.stop_event.is_set() and time.monotonic()-self.started<self.duration:
                if not sniffer.running:raise RuntimeError('Capture stopped unexpectedly')
                try:pkt=self.q.get(timeout=.2)
                except queue.Empty:continue
                try:
                    event=self.router.add(pkt)
                    with self.lock:
                        self.count['processed']+=1;self.count['eligible']=sum(v for k,v in self.router.counts.items() if k.startswith('accepted_'))
                        if event:
                            self.count['windows']+=1;self.count['flags']+=event['prediction'];self.count['distinct_inputs']+=int(event['first_occurrence_in_session']);self.count['changed_inputs']+=int(event['input_changed'] is True);self.events.append(event)
                finally:self.q.task_done()
        except Exception as exc:
            with self.lock:self.errors.append(f'{type(exc).__name__}: {exc}')
        finally:
            if sniffer is not None and sniffer.running:
                try:sniffer.stop()
                except Exception as exc:
                    with self.lock:self.errors.append('Stop: '+str(exc))
            with self.lock:self.count['unprocessed_at_stop']=self.q.qsize();self.status='ERROR' if self.errors else 'STOPPED'
    def snapshot(self):
        with self.lock:return self.status,dict(self.count),list(self.events),list(self.errors),max(0,int(self.duration-(time.monotonic()-self.started)))

def exact_train_reference(events,root):
    """Exact float32 input equality against the original train array, never test/validation."""
    events=[e for e in events if e.get("input_contract","original_39")=="original_39"]
    if not events:return {"reference_rows":0,"compared_windows":0,"matching_windows":0,"unmatched_windows":0,"matches":{}}
    x=canonical_vector([e['model_input_float32'] for e in events]);keys=x.view(np.dtype('V156')).reshape(-1);unique,inverse=np.unique(keys,return_inverse=True);hits=np.zeros(len(unique),bool)
    train=np.load(Path(root)/'DATA/CICIoT2023/processed/X_train.npy',mmap_mode='r',allow_pickle=False);require(train.ndim==2 and train.shape[1]==39,'Original train feature contract mismatch')
    for i in range(0,len(train),65536):
        chunk=canonical_vector(train[i:i+65536]);rows=chunk.view(np.dtype('V156')).reshape(-1);idx=np.searchsorted(unique,rows);ok=idx<len(unique);valid=np.flatnonzero(ok);eq=rows[valid]==unique[idx[valid]];hits[idx[valid[eq]]]=True
    return {'reference_rows':len(train),'compared_windows':len(events),'matching_windows':int(hits[inverse].sum()),'unmatched_windows':int((~hits[inverse]).sum()),'matches':{e['input_sha256']:bool(h) for e,h in zip(events,hits[inverse])}}

def active_research():
    live=st.session_state.get(LIVE_KEY);gate=st.session_state.get(GATE_KEY)
    return bool((live and live.thread.is_alive()) or (gate and gate['process'].poll() is None))

def display_events(events,comparison=None):
    if not events:return
    matches=(comparison or {}).get('matches',{});rows=[]
    for e in reversed(events):
        rows.append({'Window':e['window_id'],'Captured UTC':pd.to_datetime(e['capture_end'],unit='s',utc=True).strftime('%H:%M:%S.%f')[:-3],'Protocol':e['protocol'],'Model':('Causal GRU' if e.get('input_contract')=='protocol_context_3x6' else 'Packet-window MLP'),'Prediction':e['classification'],'Attack score':e['attack_probability'],'Input fingerprint':e['input_sha256'][:14],'Packet fingerprint':e['packet_window_sha256'][:14],'Changed vs previous':'—' if e['input_changed'] is None else ('Yes' if e['input_changed'] else 'No'),'Original train exact match':('Yes' if matches[e['input_sha256']] else 'No') if e['input_sha256'] in matches else ('Not applicable (GRU)' if e.get('input_contract')=='protocol_context_3x6' else 'Not checked')})
    st.dataframe(pd.DataFrame(rows),hide_index=True,width='stretch',column_config={'Attack score':st.column_config.ProgressColumn('Attack score',min_value=0,max_value=1,format='%.5f')})
    alerts=[e for e in events if e['prediction']]
    if alerts:
        selected=st.selectbox('Inspect attack flag',list(reversed([e['window_id'] for e in alerts])),key='research_alert_inspect');e=next(e for e in alerts if e['window_id']==selected)
        st.markdown(f"**Why flagged:** score {e['attack_probability']:.6f} ≥ threshold {e['threshold']:.6f}. Binary model; not a verified attack subtype.")
        st.caption('Sensitivity: logit decrease when one standardized feature in the current window is set to its training mean. Diagnostic, not causal proof or a valid alternative packet.')
        if e['sensitivity']:st.dataframe(pd.DataFrame(e['sensitivity']),hide_index=True,width='stretch')
        else:st.caption('No positive single-feature decrease measured.')
    with st.expander('Inspect exact packet/model input fingerprints and features'):
        choice=st.selectbox('Window',list(reversed([e['window_id'] for e in events])),key='research_window_inspect');e=next(e for e in events if e['window_id']==choice);st.code(e['input_sha256']);st.code(e['packet_window_sha256']);st.write(f"Capture timestamps: {e['capture_start']:.6f} – {e['capture_end']:.6f}")
        if e.get('input_contract')=='protocol_context_3x6':
            st.caption('Actual GRU tensor: up to three causal windows, right padded; validity mask included.')
            st.write('Context packet fingerprints:',e['context_packet_window_sha256'])
        st.dataframe(pd.DataFrame({'Feature':list(e['raw_features']),'Observed value':list(e['raw_features'].values()),'Model input (float32)':e['model_input_float32']}),hide_index=True,width='stretch')
    st.caption('Fingerprints identify actual captured windows and exact model tensors. Repeated inputs are reported, not hidden. New fingerprints do not prove absence of memorization or independent validation.')

def start_gate(root):
    verified_bundle(root);require(get_if_addr(IFACE)==HOST,'Unexpected host-only interface');runtime=Path(root)/'.nidps_dashboard_runtime';runtime.mkdir(exist_ok=True);log=runtime/f'research_gate_{uuid.uuid4().hex[:12]}.log'
    with log.open('wb') as out:
        proc=subprocess.Popen([str(Path(root)/'.venv/Scripts/python.exe'),'-u',str(Path(__file__).resolve()),'--mixed-gate','--root',str(root)],cwd=str(root),stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    return {'process':proc,'log':log,'report':None}

def gate_result(gate,root):
    log=gate['log'].read_text(encoding='utf-8',errors='replace') if gate['log'].exists() else '';code=gate['process'].poll()
    if code is not None and gate.get('report') is None:
        lines=[v.split('REPORT:',1)[1].strip() for v in log.splitlines() if v.startswith('REPORT:')]
        if code==0 and len(lines)==1:
            p=Path(lines[0]).resolve();base=(Path(root)/'results/local_generalization/step668_live_mixed_sidecar').resolve();require(p.is_relative_to(base) and p.name=='report.json','Unexpected gate report path');doc=read(p);require(doc['research_only'] and not doc['deployment_approved'],'Unexpected gate status');gate['report']=doc
    return code,log,gate.get('report')

def render(root,legacy_active=False):
    root=Path(root).resolve();st.subheader('Live AI monitoring · Step668');st.caption('Research-only PyTorch detection · host-only · no prevention or firewall changes')
    try:model,router_type=load_model(str(root))
    except Exception as exc:st.error(str(exc));return
    st.caption(f'Verified model • threshold {model.threshold:.6f} • TCP / UDP / ICMP')
    if legacy_active:st.warning('Stop original monitoring before starting the independent research monitor.')
    @st.fragment(run_every=1)
    def panel():
        live=st.session_state.get(LIVE_KEY);gate=st.session_state.get(GATE_KEY);running=bool(live and live.thread.is_alive());testing=bool(gate and gate['process'].poll() is None)
        t1,t2,t3=st.columns([1,1,1.7])
        duration=t1.selectbox('Capture duration (seconds)',[180,300,600],disabled=running or testing,key='research_duration')
        if t1.button('Start live capture',type='primary',disabled=running or testing or legacy_active,key='research_start'):
            live=LiveSession(model,router_type,duration);st.session_state[LIVE_KEY]=live;st.session_state.pop('research_comparison',None);st.session_state['research_view']='passive';running=True
        if t2.button('Stop live capture',disabled=not running,key='research_stop'):live.stop_event.set()
        confirm=t3.checkbox('Confirm isolated lab and DRY_RUN; authorize existing bounded test',key='research_confirm')
        if t3.button('Run fresh live mixed lab test',disabled=running or testing or legacy_active or not confirm,key='research_test'):
            try:gate=start_gate(root);st.session_state[GATE_KEY]=gate;st.session_state['research_view']='gate';st.session_state.pop('research_comparison',None);testing=True
            except Exception as exc:st.error(str(exc))
        view=st.session_state.get('research_view','passive');events=[]
        if view=='gate' and gate:
            try:code,log,doc=gate_result(gate,root)
            except Exception as exc:st.error(str(exc));return
            st.write('**Controlled live lab:** '+('RUNNING' if code is None else ('COMPLETED' if code==0 else 'ERROR')))
            st.caption('Controlled test counts refer to selected lab packets only, not every packet on the interface. The separate passive monitor reports all packets within its host-only capture filter.')
            if doc:
                events=doc['events'];counts={'captured':sum(doc['packet_counts'].values()),'eligible':sum(doc['packet_counts'].values()),'windows':len(events),'flags':sum(e['prediction'] for e in events),'drops':doc['queue_drops'],'distinct_inputs':len({e['input_sha256'] for e in events})};st.write(f"Scored during traffic generation: **{doc['scored_during_generation']}/{len(events)}** • Ground-truth gate: **{'PASS' if doc['pass'] else 'FAIL'}**")
                st.dataframe(pd.DataFrame([{'Protocol':p,'Known lab label':doc['ground_truth'][p],'Windows':n,'Attack flags':doc['flagged_windows'][p]} for p,n in doc['window_counts'].items()]),hide_index=True,width='stretch')
            else:
                counts={'windows':sum(line.startswith('LIVE ') for line in log.splitlines()),'flags':sum('| ATTACK' in line for line in log.splitlines()),'captured':None,'eligible':None,'drops':None,'distinct_inputs':None}
            with st.expander('Live test console',expanded=testing):st.code(log[-6000:] or 'Starting verified test…')
        elif live:
            status,counts,events,errors,remaining=live.snapshot();st.write(f'**{status}** · {remaining if running else 0} seconds remaining');st.caption('Passive predictions are unlabeled; no verified attack subtype or attacker attribution.')
            for e in errors:st.error(e)
            if counts.get('unprocessed_at_stop'):st.warning(f"Unprocessed packets at stop: {counts['unprocessed_at_stop']}")
        else:counts={}
        cols=st.columns(6)
        for c,k,label in zip(cols,('captured','eligible','windows','flags','distinct_inputs','drops'),('Captured packets','Eligible packets','Scored windows','Attack flags','Unique model inputs','Queue drops')):c.metric(label,counts.get(k,0) if counts.get(k,0) is not None else 'Pending')
        if events:
            compare=st.session_state.get('research_comparison');finished=not running and not testing
            if st.button('Check exact inputs against original training array',disabled=not finished,key='research_train_check'):
                try:
                    with st.spinner('Checking exact equality against original training inputs only…'):compare=exact_train_reference(events,root);st.session_state['research_comparison']=compare
                except Exception as exc:st.error(str(exc));compare=None
            if compare:st.write(f"Original train reference: {compare['reference_rows']:,} rows · Exact matches: {compare['matching_windows']}/{compare['compared_windows']} · Unmatched: {compare['unmatched_windows']}. Not a check of every adapter-training capture or proof of no memorization.")
            display_events(events,compare)
        else:st.caption('Waiting for actual captured windows; no replay rows are substituted.')
    panel()

def mixed_gate(root):
    root=Path(root).resolve();b=verified_bundle(root);import nidps_step677_live_mixed_sidecar_gate as gate
    gate.ProtocolWindowAdapter=AuditedRouter
    pack=b/'checkpoints';sys.argv=[sys.argv[0],'--root',str(root),'--parent',str(pack/'nidps_step659_manifest_fpr_candidate_research_only.pt'),'--checkpoint',str(pack/'mlp_log_timing_residual_candidate_research_only.pt')];gate.main()

if __name__=='__main__':
    if '--mixed-gate' in sys.argv:
        ap=argparse.ArgumentParser();ap.add_argument('--mixed-gate',action='store_true');ap.add_argument('--root',required=True);a=ap.parse_args();mixed_gate(a.root)
    else:
        st.set_page_config(page_title='NIDPS Live AI',layout='wide');render(Path(os.environ.get('NIDPS_PROJECT_ROOT',r'D:\AI INTRUSION SYSTEM')))
