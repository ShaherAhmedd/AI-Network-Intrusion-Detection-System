"""Step 699: new ordinary TCP lab sessions, frozen Step695/Step668 comparison."""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
import numpy as np
import pandas as pd
import torch
from scapy.all import PcapReader, Ether, IP, TCP, get_if_addr
from nidps_step686_packet_feature_preflight import decode,window_features
from nidps_step688_context_deep_network import sha,require
from nidps_step696_flow_consensus_holdout_audit import MANIFEST, EXPECTED_SHA, load_frozen, predict
from nidps_step673_step668_inference import Step668ResearchInference

COLLECTOR_SHA='5333a190266e8b7116cf918b33b52c5f30c672e5ac747f3fc760506928fd5d41'
HOST,VM,IFACE,PORT='192.168.56.1','192.168.56.101','Ethernet 2',8765
PROFILES={'short_text':14,'medium_exchange':12,'large_exchange':8}
def extract_session(rec,base,extract_old):
    require(rec['label']=='BENIGN' and rec['split']=='evaluation_only' and rec['host']==HOST and rec['target']==VM and rec['interface']==IFACE and rec['port']==PORT,'Unexpected collection scope')
    name=rec['profile']['name']
    require(name in PROFILES and rec['connections']==PROFILES[name],'Incomplete controlled session')
    path=Path(rec['pcap']);require(path.resolve().parent.parent==base.resolve() and sha(path)==rec['pcap_sha256'],'Capture provenance mismatch')
    pk=[]
    with PcapReader(str(path)) as rd:
        for p in rd:
            require(Ether in p and IP in p and TCP in p and {str(p[IP].src),str(p[IP].dst)}=={HOST,VM} and PORT in (int(p[TCP].sport),int(p[TCP].dport)),'Unexpected capture packet')
            require(not pk or float(p.time)>=float(pk[-1].time),'Nonmonotonic recorded packet')
            pk.append(p)
    require(len(pk)==rec['packet_count'] and len(pk)//10==rec['windows_of_10'] and len(pk)%10==rec['trailing_packets'] and len(pk)>=10,'Capture count mismatch')
    x=[];old=[];stats=Counter()
    for i in range(0,len(pk)-9,10):
        group=pk[i:i+10];rows=[decode(bytes(p),float(p.time),stats) for p in group]
        require(all(r is not None for r in rows),'Packet feature decode failure')
        x.append(window_features(rows).astype(np.float32))
        old.append(extract_old(group,previous_packet_timestamp=float(pk[i-1].time) if i else None))
    return np.stack(x),pd.DataFrame(old)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    ap.add_argument('--confirm-isolated-dry-run',action='store_true',help='Confirm authorized host-only lab, monitoring stopped and prevention DRY_RUN')
    args=ap.parse_args();require(args.confirm_isolated_dry_run,'Confirm isolated DRY_RUN lab explicitly before collection')
    root=Path(args.root).resolve();torch.set_num_threads(2)
    require(get_if_addr(IFACE)==HOST,'Unexpected host-only interface')
    engine=root/'src/live_detection.py';before=sha(engine);mp=root/MANIFEST
    model,state,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')))
    pack=root/'research_step668/checkpoints'
    old=Step668ResearchInference(root,pack/'mlp_log_timing_residual_candidate_research_only.pt',pack/'nidps_step659_manifest_fpr_candidate_research_only.pt')
    require(old.threshold==state['threshold'],'Threshold mismatch')
    from ciciot2023_live_features import extract_ciciot2023_live_features
    collector=root/'scripts/collect_diverse_benign_sessions.py'
    require(sha(collector)==COLLECTOR_SHA,'Existing benign collector changed: stop for review')
    base=root/'outputs/local_benign_sessions';prior_batches={p.resolve() for p in base.glob('batch_*') if p.is_dir()}
    prior_hashes=set()
    for p in base.glob('*/manifest.json'):
        d=json.loads(p.read_text(encoding='utf-8'));prior_hashes.add(d.get('pcap_sha256'))
    print('=== STEP 699: FRESH DIVERSE BENIGN TCP SESSION GATE ===',flush=True)
    print('Existing verified normal-only host-only collector; no attack generation, training, deployment or firewall changes.',flush=True)
    run=subprocess.run([sys.executable,str(collector)],cwd=str(root),timeout=360)
    require(run.returncode==0,'Benign collection failed or incomplete; no gate result')
    fresh=[p for p in base.glob('batch_*') if p.is_dir() and p.resolve() not in prior_batches]
    require(len(fresh)==1,'Expected exactly one fresh collection batch')
    batch=fresh[0];records=json.loads((batch/'sessions.json').read_text(encoding='utf-8'))
    require(len(records)==3 and {r['profile']['name'] for r in records}==set(PROFILES),'Fresh profile coverage mismatch')
    require(len({r['pcap_sha256'] for r in records})==3 and all(r['pcap_sha256'] not in prior_hashes for r in records),'PCAP duplicates an old session')
    results=[]
    for rec in records:
        x,old_x=extract_session(rec,base,extract_ciciot2023_live_features)
        a=predict(model,state,x);b=old.predict(old_x)['prediction'].to_numpy(dtype=bool)
        require(len(a)==len(b)==rec['windows_of_10'],'Output count mismatch')
        row={'profile':rec['profile']['name'],'pcap_sha256':rec['pcap_sha256'],'windows':len(a),'step695_fp':int(a.sum()),'step668_fp':int(b.sum()),'pass':bool(not a.any())}
        results.append(row)
        print(f'{row["profile"]:16s} Step695={row["step695_fp"]}/{len(a)} | Step668={row["step668_fp"]}/{len(b)} benign flags | {"PASS" if row["pass"] else "FAIL"}',flush=True)
    passed=all(r['pass'] for r in results)
    require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step699_fresh_diverse_benign_gate'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'checkpoint_sha256':EXPECTED_SHA,'threshold':state['threshold'],'batch':str(batch),'results':results,'pass':passed,'limitations':['Fresh sessions but same lab pair, service and scripted profiles previously used historically.','Correlated windows and small samples; not general network FPR or broad transfer.','No attack, DNS or ICMP evaluation in this gate.','Evaluation-only captures must not be used for tuning.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('FRESH BENIGN GATE:', 'PASS' if passed else 'FAIL',flush=True)
    print('REPORT:',rp,flush=True);print('No model, threshold, dashboard, engine or firewall changes.',flush=True)
if __name__=='__main__':main()
