"""Step 694: build an isolated binary research dataset from conservative flow consensus."""
import argparse
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, defaultdict

import dpkt
import numpy as np
import nidps_step691_pcap_flow_alignment_preflight as p691
import nidps_step692_timestamp_interval_audit as p692
import nidps_step693_window_consensus_audit as p693
from nidps_step686_packet_feature_preflight import FEATURES, decode, window_features

STRIDE=100
PHASE=20
WINDOW=10
MACRO=100_000
SPLITS=('train','validation','holdout')
CLASSES={'BENIGN':0,'PORTSCAN':1}
MINIMUM={'train':(1000,200),'validation':(200,50),'holdout':(200,50)}
AUDIT='results/local_generalization/step693_window_consensus_audit/20261225T204614750403Z/report.json'

def split_at(i):
    p=i%MACRO
    if p<55000: return 'train'
    if 60000<=p<75000: return 'validation'
    if 80000<=p<95000: return 'holdout'
    return None

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):
            h.update(block)
    return h.hexdigest()

def scan(path,expected_records):
    windows=[]
    queries=defaultdict(list)
    stats=Counter()
    dec=Counter()
    pending=[]
    keypool={}
    records=0
    size=path.stat().st_size
    with path.open('rb',buffering=4*1024*1024) as f:
        reader=dpkt.pcapng.Reader(f)
        if reader.datalink()!=1: raise ValueError('Expected Ethernet capture')
        for records,(ts,payload) in enumerate(reader,1):
            i=records-1
            phase=i%STRIDE
            if PHASE<=phase<PHASE+WINDOW:
                if phase==PHASE: pending=[]
                split=split_at(i)
                if split is not None:
                    k=p691.packet_key(payload)
                    row=decode(payload,float(ts),dec) if k is not None else None
                    if k is not None:
                        k=keypool.setdefault(k,k)
                    pending.append((float(ts)-p692.OFFSET_SECONDS,k,row))
                    if phase==PHASE+WINDOW-1:
                        stats['sampled_'+split]+=1
                        if len(pending)!=WINDOW or any(k is None or r is None for _,k,r in pending):
                            stats['unsupported_window']+=1
                        elif any(pending[j][0]<pending[j-1][0] for j in range(1,WINDOW)):
                            stats['nonmonotonic_window']+=1
                        else:
                            x=window_features([r for _,_,r in pending]).astype(np.float32)
                            if not np.isfinite(x).all(): raise ValueError('Nonfinite feature')
                            n=len(windows)
                            keys=frozenset(k for _,k,_ in pending)
                            windows.append((split,x,keys))
                            for j,(t,k,_) in enumerate(pending):
                                queries[k].append((n*WINDOW+j,t))
                        pending=[]
                elif phase==PHASE+WINDOW-1:
                    stats['embargo_sample_windows']+=1
            if records%2_000_000==0:
                print(f'  scanned {records:,} | feature candidates {len(windows):,}',flush=True)
    if records!=expected_records or path.stat().st_size!=size:
        raise ValueError('Capture record count or size differs from audit')
    return windows,queries,stats,dec

def gather(root,day,expected):
    print('START',day,flush=True)
    path=root/'captures/cic_ids2017'/f'{day}-WorkingHours.pcap'
    windows,queries,stats,dec=scan(path,expected)
    metadata,meta=p692.load_sample_intervals(root/'data_metadata/GeneratedLabelledFlows.zip',day,set(queries))
    states=[None]*(len(windows)*WINDOW)
    for k,qs in queries.items():
        narrow=p693.sweep(qs,metadata.get(k,[]),1)
        wide=p693.sweep(qs,metadata.get(k,[]),2)
        for q,_ in qs:
            status,lab=narrow[q]
            if status!='consensus': states[q]=(status,None)
            elif wide[q]!=('consensus',lab): states[q]=('tolerance_sensitive',None)
            else: states[q]=('robust_consensus',lab)
    del metadata,queries
    if any(s is None for s in states): raise ValueError('Unassigned candidate status')
    accepted=[]
    for i,(split,x,keys) in enumerate(windows):
        outcome,lab=p693.window_outcome(states[i*WINDOW:(i+1)*WINDOW])
        stats[outcome]+=1
        if outcome!='unanimous_window': continue
        if lab not in CLASSES:
            stats['excluded_other_class']+=1
            continue
        accepted.append((split,x,CLASSES[lab],keys,day))
    print('  candidate counts:',dict(Counter(f'{s}:{y}' for s,_,y,_,_ in accepted)),flush=True)
    print('  window stats:',dict(stats),flush=True)
    return accepted,{'day':day,'record_count':expected,'counts':dict(stats),'decoder_counts':dict(dec),'metadata_counts':dict(meta)}

def purge(items):
    # Prefer retaining training examples; reject any later partition window
    # containing a canonical key seen in the earlier retained partitions.
    used=set()
    kept={s:[] for s in SPLITS}
    report={}
    for split in SPLITS:
        rows=[r for r in items if r[0]==split]
        added=set()
        removed=Counter()
        for row in rows:
            _,x,y,keys,day=row
            if not used.isdisjoint(keys):
                removed[y]+=1
                continue
            kept[split].append(row)
            added.update(keys)
        if not used.isdisjoint(added): raise ValueError('Cross-split key intersection')
        used.update(added)
        report[split]={'before':dict(Counter(r[2] for r in rows)),'removed_cross_split_key':dict(removed),'after':dict(Counter(r[2] for r in kept[split]))}
        print('  ',split,report[split],flush=True)
    return kept,report

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve()
    doc=json.loads((root/AUDIT).read_text(encoding='utf-8'))
    if doc['research_only'] is not True or doc['dataset_written'] is not False:
        raise ValueError('Invalid Step693 audit')
    expected={r['day']:r['total_records'] for r in doc['results']}
    if set(expected)!=set(('Monday','Friday')): raise ValueError('Missing expected captures')
    print('=== STEP 694: FLOW-CONSENSUS BINARY RESEARCH DATASET ===',flush=True)
    print('28 identity-free features; unanimous 10 consecutive TCP/UDP raw records; BENIGN/PORTSCAN only. No training/deployment.',flush=True)
    print('Fixed chronological partitions inside recurring record blocks, embargo gaps, then cross-partition canonical flow-key purge. Historical diagnostic only.',flush=True)
    items=[]
    sources=[]
    for day in ('Monday','Friday'):
        a,s=gather(root,day,expected[day]);items.extend(a);sources.append(s)
    print('CROSS-PARTITION FLOW KEY PURGE',flush=True)
    kept,purge_report=purge(items)
    counts={s:{lab:sum(r[2]==y for r in kept[s]) for lab,y in CLASSES.items()} for s in SPLITS}
    print('FINAL COUNTS',counts,flush=True)
    eligible=all(counts[s][lab]>=MINIMUM[s][y] for s in SPLITS for lab,y in CLASSES.items())
    out=root/'results/local_generalization/step694_flow_consensus_dataset'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    files=[]
    if eligible:
        for split in SPLITS:
            for day in ('Monday','Friday'):
                rows=[r for r in kept[split] if r[4]==day]
                if not rows: continue
                x=np.stack([r[1] for r in rows]).astype(np.float32)
                y=np.asarray([r[2] for r in rows],dtype=np.int64)
                if x.shape!=(len(rows),len(FEATURES)) or not np.isfinite(x).all(): raise ValueError('Feature contract mismatch')
                path=out/f'{split}_{day.lower()}.npz'
                np.savez_compressed(path,X=x,y=y)
                files.append({'file':path.name,'split':split,'source':day,'windows':len(y),'sha256':sha(path)})
    manifest={'research_only':True,'deployment_approved':False,'complete':eligible,'label_scope':'conservative_flow_metadata_consensus_proxy','classes':CLASSES,'feature_names':list(FEATURES),'window_size':WINDOW,'stride':STRIDE,'phase':PHASE,'macro_records':MACRO,'partition_policy':'55% train, 5% gap, 15% validation, 5% gap, 15% holdout, 5% gap within fixed record macroblocks; exact canonical keys purged from later partitions','counts':counts,'minimum_counts':MINIMUM,'sources':sources,'purge':purge_report,'files':files,'feature_extractor_sha256':sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'limitations':['Historical CICIDS2017 data previously examined; no independent external holdout.','Consensus labels are not verified packet truth; exclusion of mixed or ambiguous windows and overlap causes selection bias.','Cross-split exact canonical key disjointness does not ensure distinct hosts, sessions, or capture conditions.','Record-count embargo not a fixed time duration.','Only BENIGN and PORTSCAN; excludes all other labels and unsupported records, including ICMP. No DNS or SYN class evidence.','Raw addresses, ports, keys, timestamps, payloads and capture identifiers excluded from X.','No full source hash recomputed; capture size stable during scan and record counts matched prior audit.','Holdout arrays must remain unopened for model tuning.']}
    dest=out/'manifest.json'
    dest.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print('MANIFEST:',dest,flush=True)
    print('DATASET COMPLETE' if eligible else 'COVERAGE GATE FAILED: no arrays written',flush=True)
    print('No model, threshold, firewall or original source changes.',flush=True)

if __name__=='__main__':
    main()
