"""Step704B: timestamp-linked weak-label external research dataset, no fitting."""
import argparse, csv, io, json, zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
from nidps_step686_packet_feature_preflight import FEATURES, decode, window_features
from nidps_step703_edgeiiotset_label_provenance import csv_clock, DAY, HOUR
from nidps_step701_edgeiiotset_diagnostic import reader, PREFIX, PORTSCAN
from nidps_step688_context_deep_network import require, sha

CASES=[
 ('Heart_Rate',0,170435,'353a2d5f','train'),
 ('phValue',0,759665,'caecc81d','validation'),
 ('PortScan',1,23329,'384ffec9','chronological'),
]
SPLITS=('train','validation')
def paths(name):
    if name=='PortScan':
        return PORTSCAN,PREFIX+'Attack traffic/Port_Scanning_attack.csv'
    base=PREFIX+'Normal traffic/'+name+'/'+name
    return base+'.pcap',base+'.csv'

def tick(ts):
    return int(round(ts*10**6)) % DAY

def canonical(r):
    a=(r[3],r[9]); b=(r[4],r[10])
    return (r[8],min(a,b),max(a,b))

def scan(z,case):
    name,y,expected,crc,role=case
    pcap,table=paths(name)
    require(f'{z.getinfo(pcap).CRC:08x}'==crc,'PCAP differs from Step701')
    pt=Counter(); days=set()
    with z.open(pcap) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for ts,_ in rd:
            pt[tick(ts)]+=1
            days.add(int(round(ts*10**6))//DAY)
    require(sum(pt.values())==expected and len(days)>=1,'Unexpected record count')
    # Multiplicity is measured across the whole capture, not reset each UTC day.
    ct=Counter(); labels=Counter(); n=0
    with z.open(table) as f:
        rd=csv.DictReader(io.TextIOWrapper(f,encoding='utf-8-sig',newline=''))
        require(all(k in rd.fieldnames for k in ('frame.time','Attack_label','Attack_type')),'CSV schema mismatch')
        for row in rd:
            n+=1
            labels[(row['Attack_label'],row['Attack_type'])]+=1
            t=csv_clock(row['frame.time'])
            if t is not None:ct[(t+23*HOUR)%DAY]+=1
    require(set(labels)=={(str(y),'Port_Scanning' if y else 'Normal')},'Unexpected CSV labels')
    linked={k for k,v in ct.items() if v==1 and pt.get(k)==1}
    frac=len(linked)/n
    require(frac>=.90,'Unique timestamp link coverage under 90%')
    print(' ',name,'CSV unique correspondence',len(linked),'/',n,flush=True)
    del ct,pt
    counters=Counter();decoder=Counter();pending=[]; items={s:[] for s in SPLITS}
    # Fixed group boundaries irrespective of eligibility. No crossing embargo or split.
    train_end=int(expected*.65)//10*10
    val_start=(int(expected*.75)+9)//10*10
    scanned=0
    with z.open(pcap) as f:
        for i,(ts,payload) in enumerate(reader(f)):
            scanned+=1
            role_i=role if role!='chronological' else ('train' if i<train_end else 'validation' if i>=val_start else None)
            if role_i is None:
                counters['embargo_records']+=1
                continue
            r=decode(payload,float(ts),decoder)
            pending.append((r,tick(ts) in linked))
            if len(pending)!=10:continue
            counters['candidate_'+role_i]+=1
            if not all(m for _,m in pending):counters['unlinked_window']+=1
            elif any(r is None or r[2]!=4 or r[5]+r[6]!=1 for r,_ in pending):counters['unsupported_window']+=1
            else:
                rows=[r for r,_ in pending]
                if any(b[0]<a[0] for a,b in zip(rows,rows[1:])) or rows[-1][0]<=rows[0][0]:
                    counters['invalid_time_window']+=1
                else:
                    x=window_features(rows).astype(np.float32)
                    require(np.isfinite(x).all(),'Nonfinite features')
                    items[role_i].append((x,frozenset(canonical(r) for r in rows)))
                    counters['accepted_'+role_i]+=1
            pending=[]
    require(scanned==expected,'Second-pass count mismatch')
    counters['trailing_records']=len(pending)
    return items,{'source':name,'csv_rows':n,'unique_linked_rows':len(linked),'csv_link_fraction':frac,
                  'pcap_utc_days':len(days),'pcap_crc32':crc,'csv_crc32':f'{z.getinfo(table).CRC:08x}','counts':dict(counters)}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',default='.')
    ap.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'))
    a=ap.parse_args();root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    print('=== STEP 704B: EDGE-IIOTSET TIMESTAMP-LINKED CONTEXT DATASET ===',flush=True)
    print('10 consecutive IPv4 TCP/UDP raw records; unique CSV timestamps for all 10; weak scenario proxy labels only.',flush=True)
    print('Heart_Rate train; phValue validation; Modbus excluded (no parseable frame.time); PortScan 65% train / 10% embargo / 25% validation.',flush=True)
    print('Only already inspected Step701 captures; original holdout untouched. No training.',flush=True)
    all_items={};reports=[]
    with zipfile.ZipFile(a.archive) as z:
        for case in CASES:
            print('START:',case[0],flush=True)
            items,rep=scan(z,case)
            all_items[case[0]]=items;reports.append(rep)
            print(' ',rep['counts'],flush=True)
    # Strict purge of every exact bidirectional transport key shared with training,
    # across these three sources. Identities are transient and are never written.
    trainkeys=set()
    for items in all_items.values():
        for _,ks in items['train']:trainkeys.update(ks)
    purges={}
    for name,items in all_items.items():
        old=len(items['validation'])
        items['validation']=[(x,ks) for x,ks in items['validation'] if trainkeys.isdisjoint(ks)]
        purges[name]={'validation_before':old,'validation_removed':old-len(items['validation']),'validation_after':len(items['validation'])}
    print('FLOW-KEY PURGE:',purges,flush=True)
    counts={s:{'Benign':sum(len(all_items[c[0]][s]) for c in CASES if c[1]==0),
               'PortScan':len(all_items['PortScan'][s])} for s in SPLITS}
    print('COUNTS:',counts,flush=True)
    # Conservative minimum: keep this a diagnostic branch if insufficient coverage.
    complete=all(counts[s]['Benign']>=200 and counts[s]['PortScan']>=50 for s in SPLITS) and counts['train']['PortScan']>=200
    complete=complete and len(all_items['phValue']['validation'])>=200
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step704b_edgeiiotset_context_dataset'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);files=[]
    if complete:
        for name,y,*_ in CASES:
            for s in SPLITS:
                r=all_items[name][s]
                if not r:continue
                x=np.stack([v for v,_ in r]).astype(np.float32)
                target=np.full(len(x),y,dtype=np.int64)
                require(x.shape==(len(target),len(FEATURES)) and np.isfinite(x).all(),'Feature shape invalid')
                p=out/f'{s}_{name.lower()}.npz';np.savez_compressed(p,X=x,y=target)
                files.append({'file':p.name,'split':s,'source':name,'windows':len(x),'sha256':sha(p)})
    doc={'research_only':True,'deployment_approved':False,'complete':complete,'feature_names':list(FEATURES),
         'label_scope':'timestamp_linked_capture_scenario_proxy_not_verified_packet_truth','classes':{'Benign':0,'PortScan':1},
         'counts':counts,'excluded_capture':{'Modbus':'0/159502 parseable CSV timestamps'},'sources':reports,'purge':purges,'files':files,'window_size':10,
         'limitations':['Unique time-of-day matches over complete capture (including multi-day captures); CSV calendar day is unavailable, so absolute date alignment is not verified.',
          'Modbus excluded: its CSV frame.time contains no parseable timestamps; retained only as a scenario diagnostic from Step701.',
          'Unique clock links associate CSV and PCAP records but do not independently verify maliciousness.',
          'Only previously explored external sources; not pristine validation. PortScan splits share one capture.',
          'Distinct normal capture names do not prove independent devices or sessions.',
          'Exact key purge does not prove session independence; eligibility and purge can bias coverage.',
          'No DNS-Spoofing, ICMP or SYN-flood class coverage. No old holdout arrays accessed.',
          'No raw endpoint identities, payloads, timestamps or keys persisted.']}
    m=out/'manifest.json';m.write_text(json.dumps(doc,indent=2),encoding='utf-8')
    print('MANIFEST:',m,flush=True)
    print('DATASET COMPLETE' if complete else 'COVERAGE GATE FAILED: no arrays written',flush=True)
    print('No training, model replacement, firewall or original data changes.',flush=True)
if __name__=='__main__':main()


