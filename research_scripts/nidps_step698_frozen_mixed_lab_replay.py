"""Step 698: frozen Step695 offline replay of previously recorded controlled mixed traffic."""
import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import torch
from scapy.all import PcapReader, Ether, IP, TCP, UDP, ICMP
from nidps_step686_packet_feature_preflight import FEATURES, decode, window_features
from nidps_step688_context_deep_network import sha, require
from nidps_step696_flow_consensus_holdout_audit import MANIFEST, EXPECTED_SHA, load_frozen, predict

CASES=(
    ('benign','results/local_generalization/step668_live_benign_sidecar/20261225T173148427159Z/report.json',{'TCP':8,'UDP':3,'ICMP':3}, {'TCP':0,'UDP':0}),
    ('mixed','results/local_generalization/step668_live_mixed_sidecar/20261225T173357995271Z/report.json',{'TCP':6,'UDP':3,'ICMP':3}, {'TCP':6,'UDP':0}),
)
HOSTS={'192.168.56.1','192.168.56.101'}

def extract_replay(root,rel,expected):
    doc=json.loads((root/rel).read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['pass'] is True and doc['generator_verified'] is True and doc['coverage_verified'] is True and doc['queue_drops']==0 and not doc['errors'],'Invalid prior lab capture')
    path=Path(doc['pcap']);require(path.resolve().parent==(root/rel).resolve().parent and sha(path)==doc['pcap_sha256'],'Capture hash mismatch')
    require(doc['window_counts']==expected,'Unexpected prior window counts')
    pending=defaultdict(list);features=defaultdict(list);counts=Counter();stats=Counter();previous={}
    with PcapReader(str(path)) as rd:
        for packet in rd:
            require(IP in packet and Ether in packet and {str(packet[IP].src),str(packet[IP].dst)}==HOSTS,'Out-of-scope packet in recorded lab')
            ip=packet[IP]
            if TCP in packet and int(ip.proto)==6:
                require(22 not in (int(packet[TCP].sport),int(packet[TCP].dport)),'Management packet unexpected')
                proto='TCP'
            elif UDP in packet and int(ip.proto)==17:proto='UDP'
            elif ICMP in packet and int(ip.proto)==1:proto='ICMP'
            else:raise ValueError('Unexpected transport')
            t=float(packet.time);require(proto not in previous or t>=previous[proto],'Nonmonotonic per-protocol time');previous[proto]=t
            counts[proto]+=1
            if proto=='ICMP':continue
            row=decode(bytes(packet),t,stats);require(row is not None,'Feature decode failed')
            pending[proto].append(row)
            if len(pending[proto])==10:
                features[proto].append(window_features(pending[proto]).astype(np.float32));pending[proto]=[]
    require(dict(counts)==doc['packet_counts'] and all(len(pending[p])==0 for p in ('TCP','UDP')),'Packet coverage mismatch')
    require(all(len(features[p])==expected[p] for p in ('TCP','UDP')) and counts['ICMP']==expected['ICMP']*10,'Window coverage mismatch')
    previous_events={p:[int(e['prediction']) for e in doc['events'] if e['protocol']==p] for p in ('TCP','UDP')}
    require(all(len(previous_events[p])==expected[p] for p in ('TCP','UDP')),'Prior event count mismatch')
    return {p:np.stack(features[p]) for p in ('TCP','UDP')},previous_events,counts,doc['pcap_sha256']

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve();torch.set_num_threads(2)
    engine=root/'src/live_detection.py';before=sha(engine)
    mp=root/MANIFEST;model,state,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')))
    print('=== STEP 698: FROZEN MIXED-LAB OFFLINE REPLAY ===',flush=True)
    print('Historical controlled captures, not used in Step695 training or epoch selection. No traffic transmission. Per-protocol windows; ICMP unscored.',flush=True)
    results=[];all_pass=True
    for name,rel,expected,target in CASES:
        features,old,counts,digest=extract_replay(root,rel,expected)
        per=[]
        for p in ('TCP','UDP'):
            flags=predict(model,state,features[p]);n=len(flags);flagged=int(flags.sum())
            prior=np.asarray(old[p],dtype=bool);prior_count=int(prior.sum())
            ok=flagged==target[p] and prior_count==target[p]
            all_pass &= ok
            per.append({'protocol':p,'windows':n,'expected_flags':target[p],'step668_flags':prior_count,'step695_flags':flagged,'agreement':int((flags==prior).sum()),'pass':bool(ok)})
            print(f'{name:8s} {p}: Step668={prior_count}/{n} | Step695={flagged}/{n} | expected={target[p]} | {"PASS" if ok else "FAIL"}',flush=True)
        print(f'{name:8s} ICMP: UNSUPPORTED BY STEP695 ({expected["ICMP"]} windows excluded)',flush=True)
        results.append({'case':name,'pcap_sha256':digest,'protocol_results':per,'icmp_excluded_windows':expected['ICMP']})
    require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step698_frozen_mixed_lab_replay'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'prevention_eligible':False,'checkpoint_sha256':EXPECTED_SHA,'threshold':state['threshold'],'results':results,'pass':bool(all_pass),'limitations':['Two very small, historical controlled capture sessions; not independent broad generalization.','Per-protocol buffering differs from consecutive raw record windows used for Step695 training.','Prior Step668 flags are recorded comparison only, not a newly evaluated model.','No ICMP, DNS or SYN coverage, no source attribution, no deployment.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPLAY GATE:', 'PASS' if all_pass else 'FAIL',flush=True)
    print('REPORT:',rp,flush=True)
    print('No packets sent, new training, threshold, dashboard, engine or firewall changes.',flush=True)
if __name__=='__main__':main()
