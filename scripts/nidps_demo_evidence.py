"""NIDPS submission demo evidence pack, read-only on project inputs.

From project root: python scripts/nidps_demo_evidence.py --normal-pid 26620
Optionally add --scan-log outputs/detection_<runid>.jsonl to select a specific
behavioral scan session. Otherwise list recent event logs without attributing them.
"""
from __future__ import annotations
import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def read_jsonl(path: Path):
    items=[]
    if not path.is_file():
        return items
    for i, line in enumerate(path.read_text(encoding='utf-8-sig').splitlines(),1):
        if not line.strip(): continue
        try: val=json.loads(line)
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f'{path.name}:{i}: {exc}') from exc
        if isinstance(val,dict): items.append(val)
    return items


def events_from(path):
    if path.suffix.lower()=='.jsonl': return read_jsonl(path)
    obj=json.loads(path.read_text(encoding='utf-8-sig'))
    if isinstance(obj,list): return [e for e in obj if isinstance(e,dict)]
    if isinstance(obj,dict):
        for key in ('events','detections','records','logs'):
            if isinstance(obj.get(key),list): return [e for e in obj[key] if isinstance(e,dict)]
        return [obj] if 'event_type' in obj else []
    return []


def summarize_normal(root,pid):
    d=root/'outputs'/'ciciot_live_diagnostics'
    t=d/f'packet_windows_{pid}.jsonl'; f=d/f'live_features_{pid}.jsonl'
    if not t.is_file(): raise FileNotFoundError(f'Normal session trace missing: {t}')
    windows=read_jsonl(t); feats=read_jsonl(f)
    payload_windows=0; full_windows=0; http_windows=0; payload_bytes=0
    for w in windows:
        packets=w.get('packets') or []
        if len(packets)==10: full_windows+=1
        nums=[int(p.get('transport_payload_bytes') or 0) for p in packets]
        if any(n>0 for n in nums): payload_windows+=1
        payload_bytes+=sum(nums)
        if packets and all(str(p.get('src_port'))=='8765' or str(p.get('dst_port'))=='8765' for p in packets): http_windows+=1
    predictions=Counter(str(e.get('classification','')).upper() for e in feats)
    return {'trace':str(t),'features':str(f) if f.exists() else None,
            'windows':len(windows),'full_10_packet_windows':full_windows,
            'http_port_only_windows':http_windows,'payload_windows':payload_windows,
            'payload_bytes':payload_bytes,'logged_ml_attack_windows':predictions['ATTACK'],
            'logged_ml_benign_windows':predictions['BENIGN'],
            'feature_records':len(feats)}


def scan_events(path):
    events=events_from(path)
    types=Counter(str(e.get('event_type','ML')).upper() for e in events)
    behavior=[e for e in events if str(e.get('event_type','')).upper()=='BEHAVIORAL' and str(e.get('attack_type','')).upper()=='PORT_SCAN']
    prevention=[e for e in events if str(e.get('event_type','')).upper()=='PREVENTION']
    return {'source':str(path),'total_events':len(events),'event_types':dict(types),
            'portscan_behavioral_events':len(behavior),'prevention_events':len(prevention),
            'portscan_source_ips':sorted({str(e.get('source_ip')) for e in behavior if e.get('source_ip')}),
            'caution':'Events are not causally linked to a test unless the log is confirmed to belong to the PortScan session.'}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-root',default='.')
    ap.add_argument('--normal-pid',default='26620',type=str)
    ap.add_argument('--scan-log',type=str,help='Path to specific PortScan detection session JSON/JSONL log')
    args=ap.parse_args()
    if not re.fullmatch(r'\d+',args.normal_pid): ap.error('Normal PID must be numeric')
    root=Path(args.project_root).resolve()
    try: normal=summarize_normal(root,args.normal_pid)
    except (FileNotFoundError,ValueError) as exc: ap.error(str(exc))
    recent=sorted([*root.glob('outputs/detection_*.json'),*root.glob('outputs/detection_*.jsonl')],key=lambda p:p.stat().st_mtime,reverse=True)[:5]
    scan=None
    if args.scan_log:
        p=Path(args.scan_log)
        if not p.is_absolute(): p=root/p
        if not p.is_file(): ap.error(f'Scan log missing: {p}')
        try:scan=scan_events(p)
        except (ValueError,OSError) as exc:ap.error(f'Could not read scan log: {exc}')
    now=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out=root/'results'/'submission_demo'/(now+'_read_only')
    out.mkdir(parents=True,exist_ok=True)
    result={'generated_utc':now,'normal_lab_session':normal,'selected_scan_log':scan,
            'recent_detection_logs_unattributed':[str(p) for p in recent],
            'limitations':['No new packets captured','No model or firewall modified',
            'Normal lab traffic gives controlled benign labels for this test only',
            'PortScan test requires independent behavioral event evidence from its session',
            'A logged ML ATTACK does not prove actual malicious traffic',
            'DRY_RUN prevention is a simulated decision, not an applied firewall block']}
    (out/'evidence.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    lines=['# NIDPS — Submission Demo Evidence (Read-only)','',f'Generated (UTC): {now}','',
      '## Normal HTTP test — controlled laboratory traffic',
      f'- Source: `{normal["trace"]}`',
      f'- Captured windows: **{normal["windows"]}**; complete 10-packet windows: **{normal["full_10_packet_windows"]}**',
      f'- HTTP-port-only windows: **{normal["http_port_only_windows"]}**; windows with payload: **{normal["payload_windows"]}**',
      f'- Transport payload bytes across recorded windows: **{normal["payload_bytes"]}**',
      f'- Original MLP logged ATTACK: **{normal["logged_ml_attack_windows"]}**; BENIGN: **{normal["logged_ml_benign_windows"]}**',
      '- **Limitation:** lab test was known benign, but the experimental MLP produced false alarms. Do not present its live accuracy as validated.',
      '', '## PortScan behavioral evidence']
    if scan:
        lines += [f'- Selected log: `{scan["source"]}`',f'- PORT_SCAN behavioral events: **{scan["portscan_behavioral_events"]}**',
                  f'- PREVENTION log events (all types): **{scan["prevention_events"]}**',
                  '- **Verification:** confirm the log belongs to the scan test and any prevention is DRY_RUN.']
    else:
        lines += ['- **NOT YET VERIFIED** from an explicitly selected scan-session log.',
                  '- Run the controlled Dashboard PortScan Test (DRY_RUN), stop monitoring, then rerun this tool with `--scan-log outputs/detection_<runid>.jsonl`.']
    lines += ['', '## Latest detection logs (not automatically assigned to a test)']
    lines += [f'- `{p}`' for p in recent] or ['- None found.']
    lines += ['', '## Submission-safe statement',
      'The lab dashboard demonstrates live packet capture and independently logged behavioral detection with DRY_RUN prevention. The CICIoT2023 MLP is experimental on live lab traffic and currently generates false positives; real blocking is not justified by these MLP results.',
      '', 'This report does not initiate attacks, capture packets, retrain models, or alter firewall rules.']
    (out/'DEMO_EVIDENCE.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('========== NIDPS DEMO READINESS — READ ONLY ==========')
    print('NORMAL_TRACE_WINDOWS:',normal['windows'])
    print('HTTP_PAYLOAD_WINDOWS:',normal['payload_windows'])
    print('ORIGINAL_ML_FALSE_ALERTS_ON_KNOWN_NORMAL:',normal['logged_ml_attack_windows'])
    print('PORTSCAN_SESSION:', 'SELECTED' if scan else 'NOT YET VERIFIED')
    if scan:print('PORTSCAN_BEHAVIORAL_EVENTS:',scan['portscan_behavioral_events'])
    print('LATEST_LOGS:')
    for p in recent: print(' ',p)
    print('REPORT:',out/'DEMO_EVIDENCE.md')
    print('READ ONLY. DRY_RUN. NO MODEL OR FIREWALL CHANGES.')

if __name__=='__main__': main()
