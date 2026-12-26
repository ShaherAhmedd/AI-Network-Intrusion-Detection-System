"""Research-only new-session paired gate: Original vs V1/V2/V3.

Captures fresh BENIGN TCP transfers and bounded authorized lab TCP port scans;
uses existing collector and Scapy, hashes all PCAPs, scores frozen models.
NOT an independent network-domain benchmark; never deploy from these results.
Run from NIDPS project root with its own virtualenv. DRY_RUN ONLY.
"""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
BASE = ROOT / 'results/local_generalization/research_candidates'
HOST, TARGET, IFACE = '192.168.56.1', '192.168.56.101', 'Ethernet 2'
KEY = Path.home() / '.ssh/nidps_lab_ed25519'
BENIGN = [
    {'name': 'gate_short_delayed', 'count': 17, 'request_bytes': 256, 'response_bytes': 768, 'pause': 0.62},
    {'name': 'gate_bulk_asymmetric', 'count': 9, 'request_bytes': 3072, 'response_bytes': 9216, 'pause': 0.42},
]
SCANS = [
    {'name': 'gate_scan_sparse', 'start': 8802, 'count': 55, 'delay': 0.13},
    {'name': 'gate_scan_steady', 'start': 8843, 'count': 55, 'delay': 0.09},
]


def stop(msg):
    raise SystemExit('ERROR: ' + msg)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()


def module_from(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        stop('Cannot import: '+str(path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def ssh(args, *, script=None, timeout=90):
    return subprocess.run(['ssh', '-T', '-i', str(KEY), '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8',
        f'idsuser@{TARGET}', *args], input=script, text=True,
        capture_output=True, timeout=timeout)


def score(model, arr, threshold):
    model.eval()
    chunks=[]
    with torch.inference_mode():
        for i in range(0, len(arr), 2048):
            t=torch.from_numpy(np.asarray(arr[i:i+2048], dtype=np.float32))
            chunks.append(torch.sigmoid(model(t).reshape(-1)).cpu().numpy())
    p=np.concatenate(chunks)
    return p, p>=threshold


def main():
    print('NIDPS NEW-SESSION PAIRED GATE — RESEARCH ONLY')
    print('Authorized isolated VM/host lab. No training, deployment or firewall changes. DRY_RUN ONLY.')
    if not (ROOT/'src/ciciot2023_inference.py').is_file():
        stop('Run from D:\\AI INTRUSION SYSTEM')
    if not KEY.is_file():
        stop('SSH key missing')
    collector_path=ROOT/'scripts/collect_diverse_benign_sessions.py'
    scan_path=ROOT/'scripts/nidps_local_portscan_candidate_check.py'
    for p in (collector_path,scan_path):
        if not p.is_file(): stop('Missing existing working collector: '+str(p))
    torch.set_num_threads(min(4,torch.get_num_threads()))
    sys.path.insert(0,str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    from scapy.all import AsyncSniffer, wrpcap
    inf=CICIoT2023Inference(project_dir=ROOT,device='cpu')
    cols=list(inf.feature_columns)
    if len(cols)!=39: stop('Feature contract mismatch')
    threshold=float(inf.threshold)
    base_path=ROOT/'results/CICIoT2023/MLP/best_mlp.pt'
    base_hash=sha(base_path)
    patterns={'V1':'*/candidate_mlp_research_only.pt',
              'V2':'candidate_v2_*/candidate_v2_research_only.pt',
              'V3':'candidate_v3_*/candidate_v3_research_only.pt'}
    paths={'Original':base_path}
    models={'Original':inf.model.cpu().eval()}
    for name,pattern in patterns.items():
        matches=sorted(BASE.glob(pattern))
        if not matches: stop(f'Missing {name} checkpoint')
        path=matches[-1]
        dat=torch.load(path,map_location='cpu',weights_only=True)
        if not isinstance(dat,dict) or dat.get('research_only') is not True or dat.get('DO_NOT_DEPLOY') is not True:
            stop(name+' safety flags missing')
        if dat.get('base_model_sha256')!=base_hash or list(dat.get('feature_columns',[]))!=cols:
            stop(name+' checkpoint/base feature hash mismatch')
        m=copy.deepcopy(models['Original'])
        m.load_state_dict(dat['model_state_dict'],strict=True)
        models[name]=m.eval()
        paths[name]=path
    # Check preconditions BEFORE starting any capture.
    pre=ssh(['true'],timeout=15)
    if pre.returncode: stop('Ubuntu SSH not ready: '+pre.stderr[-350:])
    import socket
    with socket.socket() as s:
        try: s.bind((HOST,8765))
        except OSError as exc: stop('Lab 8765 listener already in use: '+str(exc))
    b=module_from(collector_path,'existing_benign_gate')
    a=module_from(scan_path,'existing_scan_gate')
    if (b.HOST,b.TARGET,b.PORT)!=(HOST,TARGET,8765):
        stop('Benign collector endpoints unexpectedly changed')
    if (a.HOST,a.TARGET,a.IFACE)!=(HOST,TARGET,IFACE):
        stop('Attack collector endpoints unexpectedly changed')
    for profile in SCANS:
        if profile['start']<8800 or profile['start']+profile['count']-1>8899:
            stop('Scan range outside isolated lab allowlist')
    out=ROOT/'results/local_generalization/new_session_gate'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    rows=[]; sessions=[]
    for profile in BENIGN:
        print('\nBENIGN',profile['name'],flush=True)
        manifest, pkts=b.capture_one(profile)
        pcap=Path(manifest['pcap'])
        if manifest.get('label')!='BENIGN' or manifest.get('split')!='evaluation_only' or sha(pcap)!=manifest['pcap_sha256']:
            stop('Benign capture label or PCAP hash mismatch')
        sessions.append({'session_id':manifest['session_id'],'label':'BENIGN','pcap':str(pcap),
                         'sha256':sha(pcap),'packets':len(pkts),'profile':profile})
        for ix in range(len(pkts)//10):
            ten=pkts[ix*10:(ix+1)*10]
            prev=None if ix==0 else float(pkts[ix*10-1].time)
            features=extract_ciciot2023_live_features(ten,previous_packet_timestamp=prev)
            rows.append({'session_id':manifest['session_id'],'label':'BENIGN','window':ix+1,**features})
        print('Captured',len(pkts),'packets,',len(pkts)//10,'windows',flush=True)
    # These scans are bounded to the preexisting 8800..8899 host-only lab port range.
    for profile in SCANS:
        print('\nATTACK',profile['name'],flush=True)
        sniffer=AsyncSniffer(iface=IFACE,
            filter=f'tcp and host {HOST} and host {TARGET} and portrange 8800-8899',store=True)
        sniffer.start()
        try:
            time.sleep(.75)
            result=ssh(['python3','-'],script=a.attack_code(profile),timeout=65)
            time.sleep(.8)
        finally:
            pkts=list(sniffer.stop())
        if result.returncode: stop('Remote portscan failed: '+result.stderr[-400:])
        reports=[s.split('=',1)[1] for s in result.stdout.splitlines() if s.startswith('NIDPS_SCAN_REPORT=')]
        if len(reports)!=1 or json.loads(reports[0]).get('completed')!=profile['count']:
            stop('Portscan completion unverified')
        if len(pkts)<10: stop('Not enough captured attack packets')
        pcap=out/(profile['name']+'.pcap')
        wrpcap(str(pcap),pkts)
        sessions.append({'session_id':profile['name'],'label':'ATTACK','attack_type':'TCP_PORT_SCAN',
                         'pcap':str(pcap),'sha256':sha(pcap),'packets':len(pkts),'profile':profile})
        for ix in range(len(pkts)//10):
            ten=pkts[ix*10:(ix+1)*10]
            prev=None if ix==0 else float(pkts[ix*10-1].time)
            features=extract_ciciot2023_live_features(ten,previous_packet_timestamp=prev)
            rows.append({'session_id':profile['name'],'label':'ATTACK','window':ix+1,**features})
        print('Captured',len(pkts),'packets,',len(pkts)//10,'windows',flush=True)
    df=pd.DataFrame(rows)
    raw=df[cols].apply(pd.to_numeric,errors='coerce').to_numpy(dtype=np.float64,copy=True)
    if not np.isfinite(raw).all(): stop('Nonfinite features')
    xx=inf.scaler.transform(raw).astype(np.float32)
    if not np.isfinite(xx).all(): stop('Nonfinite scaled features')
    scores=df[['session_id','label','window']].copy()
    for name,model in models.items():
        probs,flag=score(model,xx,threshold)
        scores[f'{name}_p']=probs
        scores[f'{name}_flag']=flag
    scores.to_csv(out/'paired_window_scores.csv',index=False)
    summary=[]
    print('\n========== PAIRED SESSION RESULTS ==========')
    for sid,grp in scores.groupby('session_id',sort=False):
        label=grp['label'].iloc[0]
        item={'session_id':sid,'label':label,'windows':len(grp)}
        for name in models:
            flagged=int(grp[f'{name}_flag'].sum())
            item[name+'_flagged']=flagged
            item[name+'_any_alert']=flagged>0
        summary.append(item)
        print(f'{sid} [{label}] windows={len(grp)} '+ ' '.join(f'{n}={item[n+"_flagged"]}/{len(grp)}' for n in models))
    pd.DataFrame(summary).to_csv(out/'paired_session_scores.csv',index=False)
    print('\n========== WINDOW-WEIGHTED SUMMARY (small correlated samples) ==========')
    for label in ('BENIGN','ATTACK'):
        sub=scores[scores.label==label]
        print(label,'n_windows=',len(sub),' '.join(f'{name}={sub[name+"_flag"].mean():.1%}' for name in models))
    report={'classification':'NEW TEMPORAL LAB SESSIONS, NOT INDEPENDENT NETWORK DOMAIN',
            'threshold':threshold,'models':{name:{'path':str(p),'sha256':sha(p)} for name,p in paths.items()},
            'sessions':sessions,'paired_session_summary':summary,
            'safety':'DRY_RUN ONLY / NO MODEL ADOPTION',
            'limitations':['Same host-pair and script families as development; not an independent external-domain evaluation.',
                'PortScan only; does not validate DNS spoofing, DoS or DDoS.',
                'Window samples within a session are correlated.',
                'Lab traffic uses host-only interface and hard-coded experimental window semantics.',
                'Results cannot justify model deployment or real firewall prevention.']}
    (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('\nREPORT:',out/'report.json')
    print('Original and V1/V2/V3 checkpoint files were read only. No engine, firewall or model edits.')

if __name__=='__main__':
    main()
