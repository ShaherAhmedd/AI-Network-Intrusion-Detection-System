"""Build a separate scenario-labeled, chronological packet-feature research dataset."""
import argparse
import hashlib
import json
import math
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from nidps_step686_packet_feature_preflight import FEATURES, decode, window_features


CLASSES={'Benign':0,'Recon-PortScan':1,'DNS-Spoofing':2}
BOUNDARIES=(('train',0.00,0.65),('validation',0.70,0.85),('holdout',0.90,1.00))
AUDIT='results/local_generalization/step685b_pcap_metadata_audit/20261225T193145572220Z/report.json'
PREFLIGHT='results/local_generalization/step686_packet_feature_preflight/20261225T193426690198Z/report.json'


def require(ok,msg):
    if not ok:raise ValueError(msg)


def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):h.update(block)
    return h.hexdigest()


def limits(total):
    # Ordinal split across each continuous source family, not shuffled rows.
    return [(name,math.floor(total*lo),math.floor(total*hi)) for name,lo,hi in BOUNDARIES]


def scan(item, family_offset, family_total, out, source_index):
    path=Path(item['file']);n=int(item['packet_records']);require(path.stat().st_size==item['bytes'],'Source size mismatch')
    ranges=limits(family_total);parts={name:[] for name,_,_ in ranges};stats=Counter();pending=[];active=None;h=hashlib.sha256();record_no=0;next_progress=1_000_000
    skipped=0;partial=0
    with path.open('rb',buffering=4*1024*1024) as f:
        gh=f.read(24);require(len(gh)==24 and gh[:4]==b'\xd4\xc3\xb2\xa1','Unexpected PCAP format');h.update(gh);record=struct.Struct('<IIII')
        while True:
            hdr=f.read(16)
            if not hdr:break
            require(len(hdr)==16,'Truncated record header')
            sec,frac,inc,orig=record.unpack(hdr);require(frac<1000000 and inc<=orig and inc<=16*1024*1024,'Invalid record metadata')
            payload=f.read(inc);require(len(payload)==inc,'Truncated record payload');h.update(hdr);h.update(payload)
            pos=family_offset+record_no;split=None
            for name,lo,hi in ranges:
                if lo<=pos<hi:split=name;break
            if split!=active:
                partial+=len(pending);pending=[];active=split
            if split is None:skipped+=1
            else:
                row=decode(payload,sec+frac/1e6,stats)
                if row is not None:
                    pending.append(row)
                    if len(pending)==10:
                        parts[split].append(window_features(pending).astype(np.float32));pending=[]
            record_no+=1
            if record_no>=next_progress:
                print(f'  {record_no:,}/{n:,} records | emitted={sum(len(v) for v in parts.values()):,} windows',flush=True);next_progress+=1_000_000
    partial+=len(pending)
    require(record_no==n and h.hexdigest()==item['sha256'],'Source SHA256/record count mismatch')
    entries=[]
    for split,rows in parts.items():
        if not rows:continue
        x=np.asarray(rows,dtype=np.float32);require(x.ndim==2 and x.shape[1]==len(FEATURES) and np.isfinite(x).all(),'Invalid feature array')
        label=CLASSES[item['category_hint']];y=np.full(len(x),label,dtype=np.int64)
        # The model input is features ONLY. Capture IDs/ordinals are manifest metadata.
        dest=out/f'{split}_source{source_index:02d}.npz';np.savez(dest,X=x,y=y)
        entries.append({'file':dest.name,'split':split,'scenario_class':item['category_hint'],'class_id':label,'windows':len(x),'sha256':sha(dest),'source_index':source_index})
    return entries,{'source_index':source_index,'filename':path.name,'sha256':item['sha256'],'capture_family':item['category_hint'],'family_record_offset':family_offset,'records':n,'excluded_embargo_records':skipped,'incomplete_window_ip_rows_discarded':partial,'decoder_counts':dict(stats),'windows_by_split':{k:len(v) for k,v in parts.items()}}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');args=ap.parse_args();root=Path(args.root).resolve()
    a=json.loads((root/AUDIT).read_text(encoding='utf-8'));p=json.loads((root/PREFLIGHT).read_text(encoding='utf-8'))
    require(a['research_only'] is True and a['structural_pass'] is True and len(a['files'])==6,'Missing valid structural audit')
    require(p['research_only'] is True and p['pass'] is True and p['feature_names']==list(FEATURES),'Feature contract preflight mismatch')
    require(len({r['sha256'] for r in a['files']})==6,'Duplicate source hash')
    by_class={k:sorted([r for r in a['files'] if r['category_hint']==k],key=lambda r:r['first_timestamp']) for k in CLASSES}
    require({k:len(v) for k,v in by_class.items()}=={'Benign':4,'Recon-PortScan':1,'DNS-Spoofing':1},'Unexpected source coverage')
    out=root/'results/local_generalization/step687_context_dataset'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    print('=== STEP 687: BUILD RAW PACKET CONTEXT DATASET ===',flush=True)
    print('28 features; 10 consecutive eligible IP packets, disjoint windows; no windows across file/split boundaries.',flush=True)
    print('Labels are CAPTURE SCENARIO labels per CICIoT2023 paper, NOT verified packet/flow attack ground truth.',flush=True)
    print('Chronological source-family split: train first 65%, validation 70-85%, holdout 90-100%; remaining 10% embargo.',flush=True)
    print('Same capture families across partitions; new holdout is NOT external or independent of prior source data.',flush=True)
    entries=[];sources=[];source_index=0
    for family,items in by_class.items():
        total=sum(int(i['packet_records']) for i in items);offset=0
        for item in items:
            print('START',Path(item['file']).name,flush=True)
            e,s=scan(item,offset,total,out,source_index);entries.extend(e);sources.append(s)
            print('  windows:',s['windows_by_split'],'| embargo records:',s['excluded_embargo_records'],flush=True)
            offset+=int(item['packet_records']);source_index+=1
        require(offset==total,'Family bookkeeping mismatch')
    counts={split:{c:sum(e['windows'] for e in entries if e['split']==split and e['scenario_class']==c) for c in CLASSES} for split,_,_ in BOUNDARIES}
    require(all(v>0 for d in counts.values() for v in d.values()),'Missing class/split coverage')
    manifest={'research_only':True,'deployment_approved':False,'complete':True,'label_scope':'capture_scenario_weak_labels','label_source':'CICIoT2023 paper (doi:10.3390/s23135941), section 4; README_PCAP confirms file splitting','feature_names':list(FEATURES),'feature_extractor_sha256':sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'classes':CLASSES,'window_size':10,'split_policy':{k:[lo,hi] for k,lo,hi in BOUNDARIES},'source_families':sources,'files':entries,'counts':counts,'limitations':['No verified malicious label for each packet/window.','All benign PCAP chunks belong to one contiguous source family. One source each for Recon and DNS.','Chronological embargo reduces immediate adjacency but not source/capture confounding.','Same DNS and Recon captures underlie previously used CSVs. Holdout is a historical source-block diagnostic, not external validation.','No SYN classes in this new dataset; cannot replace existing five-class coverage.','Holdout arrays must stay closed during model tuning. No raw identifiers, addresses, absolute timestamps, payloads, or capture IDs in X.']}
    dest=out/'manifest.json';dest.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print('\nWINDOW COUNTS',flush=True)
    for split,d in counts.items():print(split,d,flush=True)
    print('DATASET COMPLETE:',dest,flush=True);print('No training, model replacement or firewall changes.',flush=True)


if __name__=='__main__':main()
