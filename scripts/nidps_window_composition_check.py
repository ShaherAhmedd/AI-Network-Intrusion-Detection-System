"""Read-only CICIoT2023 lab window-composition study using a saved PCAP.

Compare undirected IP-pair 10-packet windows against TCP-connection-specific
10-packet windows. No synthetic padding; a short TCP connection (<10 pkts)
produces NO connection-window score. The latter is a counterfactual diagnostic,
not a training-compatible replacement. No capture, training, firewall changes.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def die(msg):
    raise SystemExit('ERROR: ' + msg)


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for buf in iter(lambda: f.read(1 << 20), b''):
            h.update(buf)
    return h.hexdigest()


def find_lab_pcaps(root):
    # Search only known lab-output locations; avoid walking datasets or private folders.
    dirs = [root / 'outputs', root / 'results' / 'local_generalization']
    paths = []
    for d in dirs:
        if d.is_dir():
            paths.extend(d.rglob('*.pcap'))
            paths.extend(d.rglob('*.pcapng'))
    return sorted(set(paths), key=lambda p: p.stat().st_mtime, reverse=True)


def flow_identifier(p):
    from scapy.layers.inet import IP, TCP
    ip = p[IP]
    tcp = p[TCP]
    return tuple(sorted(((str(ip.src), int(tcp.sport)), (str(ip.dst), int(tcp.dport)))))


def score(inference, features, torch, pd, np):
    frame = pd.DataFrame([features], columns=inference.feature_columns)
    scaled = inference.scaler.transform(frame).astype(np.float32)
    if not np.isfinite(scaled).all():
        raise ValueError('Non-finite standardized features')
    with torch.inference_mode():
        logit = inference.model(torch.from_numpy(scaled).to(inference.device)).reshape(-1)[0]
        prob = float(torch.sigmoid(logit).item())
    return prob, ('ATTACK' if prob >= inference.threshold else 'BENIGN')


def analyze_group(name, packets, inference, extractor, torch, pd, np, previous_time=None):
    feats = extractor(packets, previous_packet_timestamp=previous_time)
    p, prediction = score(inference, feats, torch, pd, np)
    return {
        'group': name,
        'p_attack': round(p, 9),
        'prediction': prediction,
        'syn_flag_number': feats.get('syn_flag_number'),
        'HTTPS': feats.get('HTTPS'),
        'Rate': feats.get('Rate'),
        'IAT': feats.get('IAT'),
        'ack_count': feats.get('ack_count'),
        'packet_count': len(packets),
        'unique_tcp_connections': len({flow_identifier(k) for k in packets}),
        'payload_packets': sum(bool(bytes(k.payload.payload.payload)) for k in packets if k.haslayer('TCP')),
        'first_ts': float(packets[0].time),
        'last_ts': float(packets[-1].time),
    }


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.', help='Project root containing src and original checkpoint')
    ap.add_argument('--pcap', help='Specific saved BENIGN HTTP lab PCAP (preferred)')
    ap.add_argument('--host', default='192.168.56.1')
    ap.add_argument('--target', default='192.168.56.101')
    ap.add_argument('--port', type=int, default=8765)
    args=ap.parse_args()
    root=Path(args.root).resolve()
    if not (root/'src/ciciot2023_inference.py').is_file():
        die('Run from D:\\AI INTRUSION SYSTEM, or supply --root')
    if args.pcap:
        pcap=Path(args.pcap).expanduser().resolve()
    else:
        candidates=find_lab_pcaps(root)
        if not candidates:
            die('No saved PCAP found under outputs/ or results/local_generalization/. Provide --pcap path. Nothing was modified.')
        pcap=candidates[0]
        print('AUTO-SELECTED MOST RECENT PCAP:',pcap)
        print('WARNING: Confirm this PCAP is known BENIGN HTTP; otherwise rerun with --pcap.')
    if not pcap.is_file(): die('PCAP missing: '+str(pcap))
    if pcap.stat().st_size > 200*1024*1024:
        die('PCAP >200 MB; specify a smaller isolated lab capture')
    from scapy.all import rdpcap
    from scapy.layers.inet import IP, TCP
    import numpy as np
    import pandas as pd
    import torch
    sys.path.insert(0,str(root/'src'))
    from ciciot2023_live_features import extract_ciciot2023_live_features
    from ciciot2023_inference import CICIoT2023Inference
    inf=CICIoT2023Inference(project_dir=root,device='cpu')
    if len(inf.feature_columns)!=39: die('Expected exactly 39 features')
    inf.model.eval()
    all_packets=rdpcap(str(pcap))
    allowed={args.host,args.target}
    pkts=[]
    for pkt in all_packets:
        if IP not in pkt or TCP not in pkt: continue
        ip,tcp=pkt[IP],pkt[TCP]
        if {str(ip.src),str(ip.dst)}!=allowed: continue
        if args.port not in (int(tcp.sport),int(tcp.dport)): continue
        pkts.append(pkt)
    pkts.sort(key=lambda p:float(p.time))
    if not pkts: die('PCAP has zero matching TCP packets for supplied host, target and port')
    rows=[]
    errors=[]
    def calc_windows(label, windows):
        previous=None
        for i,w in enumerate(windows,1):
            try:
                result=analyze_group(label,w,inf,extract_ciciot2023_live_features,torch,pd,np,previous)
                result['window_index']=i
                rows.append(result)
            except Exception as e:
                errors.append({'group':label,'window':i,'error':str(e)})
            previous=float(w[-1].time)
    baseline=[pkts[i:i+10] for i in range(0,len(pkts)-9,10)]
    calc_windows('IP_PAIR_AS_LIVE',baseline)
    by_connection=defaultdict(list)
    for pkt in pkts: by_connection[flow_identifier(pkt)].append(pkt)
    connection_windows=[]
    eligible=0
    for k,items in by_connection.items():
        windows=[items[i:i+10] for i in range(0,len(items)-9,10)]
        eligible+=bool(windows)
        # Each separate connection has its own previous timestamp, not source-global IAT.
        calc_windows('CONNECTION_ONLY',windows)
        connection_windows.extend(windows)
    out=root/'results'/'local_generalization'/'window_composition_study'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    if rows:
        with (out/'scores.csv').open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    groups={}
    for group in ('IP_PAIR_AS_LIVE','CONNECTION_ONLY'):
        subset=[r for r in rows if r['group']==group]
        groups[group]={'scored_windows':len(subset),
            'attack_predictions':sum(r['prediction']=='ATTACK' for r in subset),
            'mean_attack_probability':round(sum(r['p_attack'] for r in subset)/len(subset),6) if subset else None,
            'mixed_connection_windows':sum(r['unique_tcp_connections']>1 for r in subset)}
    report={'pcap':str(pcap),'pcap_sha256':hash_file(pcap),
            'raw_packets':len(all_packets),'matching_lab_http_packets':len(pkts),
            'tcp_connections':len(by_connection),'connections_with_at_least_10_packets':eligible,
            'short_connection_count':sum(len(x)<10 for x in by_connection.values()),
            'unscored_tail_packets_pair':len(pkts)%10,
            'threshold_original_unchanged':inf.threshold,'groups':groups,'errors':errors,
            'limitations':['Results are from a saved capture, not new live validation.',
                'Each connection needs >=10 real packets; NO padding or stitching performed.',
                'Connection-only windows differ from original dataset producer and may lack comparability.',
                'Changing window grouping cannot be approved based on score changes alone.',
                'Only source-aligned 39-feature original MLP used. No checkpoint, threshold, capture, firewall changes.']}
    (out/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
    print('\n=== NIDPS WINDOW COMPOSITION STUDY: READ ONLY ===')
    print('SOURCE:',pcap)
    print('MATCHING PACKETS:',len(pkts),'TCP CONNECTIONS:',len(by_connection))
    print('CONNECTIONS WITH >=10 REAL PACKETS:',eligible)
    for name,result in groups.items():
        print(f"{name}: windows={result['scored_windows']} ATTACK={result['attack_predictions']} mean_p={result['mean_attack_probability']} mixed={result['mixed_connection_windows']}")
    if not groups['CONNECTION_ONLY']['scored_windows']:
        print('INTERPRETATION: Short-lived HTTP connections have fewer than 10 packets. Connection-only comparison is NOT scoreable without new longer connections; do NOT pad or infer a model result.')
    if errors: print('EXTRACTION WARNINGS:',len(errors),'(see report.json)')
    print('REPORT:',out/'report.json')
    print('UNCHANGED: MODEL / THRESHOLD / LIVE ENGINE / FIREWALL. DRY_RUN ONLY.')

if __name__=='__main__': main()
