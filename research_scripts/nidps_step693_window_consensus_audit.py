"""Step 693: conservative 10-record window label-consensus feasibility audit."""
import argparse
import heapq
import json
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter, defaultdict

import dpkt
import nidps_step691_pcap_flow_alignment_preflight as p691
import nidps_step692_timestamp_interval_audit as p692

STRIDE=2000
PHASE=500  # disjoint from Step691/692 sampled record indices
WINDOW=10

def scan_windows(path):
    windows=[]
    current=[]
    records=0
    with path.open('rb',buffering=4*1024*1024) as f:
        reader=dpkt.pcapng.Reader(f)
        if reader.datalink()!=1:
            raise ValueError('Expected Ethernet')
        for records,(ts,payload) in enumerate(reader,1):
            phase=(records-1)%STRIDE
            if PHASE<=phase<PHASE+WINDOW:
                current.append((float(ts)-p692.OFFSET_SECONDS,p691.packet_key(payload)))
                if len(current)==WINDOW:
                    windows.append(current)
                    current=[]
            if records%2_000_000==0:
                print(f'  scanned {records:,} packet records',flush=True)
    return windows,records

def sweep(queries,rows,scale):
    """Return temporary candidate consensus per query; no packet labels saved."""
    if not rows:
        return {i:('missing_key',None) for i,_ in queries}
    if any(r[2] is None for r in rows):
        return {i:('invalid_interval',None) for i,_ in queries}
    intervals=sorted((r[2]-scale*r[4],r[2]+r[3]+scale*r[4],r[0],j) for j,r in enumerate(rows))
    active=[]
    labels=Counter()
    pos=0
    result={}
    for i,t in sorted(queries,key=lambda x:x[1]):
        while pos<len(intervals) and intervals[pos][0]<=t:
            _,end,lab,j=intervals[pos]
            heapq.heappush(active,(end,j,lab))
            labels[lab]+=1
            pos+=1
        while active and active[0][0]<t:
            _,_,lab=heapq.heappop(active)
            labels[lab]-=1
            if labels[lab]==0:
                del labels[lab]
        if not labels:
            result[i]=('no_interval',None)
        elif len(labels)>1:
            result[i]=('opposing_candidates',None)
        else:
            result[i]=('consensus',next(iter(labels)))
    return result

def window_outcome(items):
    if any(status!='robust_consensus' for status,_ in items):
        # Exactly one rejection reason per window; packet report retains each cause.
        for reason in ('unsupported_packet','missing_key','invalid_interval','no_interval','opposing_candidates','tolerance_sensitive'):
            if any(status==reason for status,_ in items):
                return reason,None
        raise ValueError('Unexpected packet state')
    labels={lab for _,lab in items}
    if len(labels)!=1:
        return 'mixed_labels',None
    return 'unanimous_window',next(iter(labels))

def audit(root,archive,day):
    print('START',day,flush=True)
    windows,total_records=scan_windows(root/'captures/cic_ids2017'/f'{day}-WorkingHours.pcap')
    queries=defaultdict(list)
    states={}
    for i,window in enumerate(windows):
        for j,(t,k) in enumerate(window):
            q=i*WINDOW+j
            if k is None:
                states[q]=('unsupported_packet',None)
            else:
                queries[k].append((q,t))
    records,meta=p692.load_sample_intervals(archive,day,set(queries))
    for k,qs in queries.items():
        narrow=sweep(qs,records.get(k,[]),1)
        wide=sweep(qs,records.get(k,[]),2)
        for q,_ in qs:
            status,lab=narrow[q]
            if status!='consensus':
                states[q]=(status,None)
            elif wide[q]!=('consensus',lab):
                states[q]=('tolerance_sensitive',None)
            else:
                states[q]=('robust_consensus',lab)
    packets=Counter(status for status,_ in states.values())
    packet_labels=Counter(lab for status,lab in states.values() if status=='robust_consensus')
    outcomes=Counter()
    classes=Counter()
    for i in range(len(windows)):
        status,lab=window_outcome([states[i*WINDOW+j] for j in range(WINDOW)])
        outcomes[status]+=1
        if status=='unanimous_window':
            classes[lab]+=1
    assert sum(packets.values())==len(windows)*WINDOW
    assert sum(outcomes.values())==len(windows)
    print('  sampled windows:',len(windows),'| packet states:',dict(packets),flush=True)
    print('  window outcomes:',dict(outcomes),flush=True)
    print('  unanimous candidate window labels (aggregate only):',dict(classes),flush=True)
    return {'day':day,'total_records':total_records,'sampled_windows':len(windows),'packet_outcomes':dict(packets),'candidate_packet_label_counts':dict(packet_labels),'window_outcomes':dict(outcomes),'unanimous_window_candidate_counts':dict(classes),'metadata_counts':dict(meta)}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve()
    print('=== STEP 693: CONSERVATIVE WINDOW LABEL CONSENSUS AUDIT ===',flush=True)
    print('10 consecutive raw records per sampled burst, disjoint sampling phase. Require TCP/UDP for all 10 records; consensus at nominal and doubled timestamp tolerances. Aggregate only; no dataset or training.',flush=True)
    results=[audit(root,root/'data_metadata/GeneratedLabelledFlows.zip',day) for day in ('Monday','Friday')]
    out=root/'results/local_generalization/step693_window_consensus_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    path=out/'report.json'
    path.write_text(json.dumps({'research_only':True,'dataset_written':False,'stride':STRIDE,'phase':PHASE,'window_records':WINDOW,'results':results,'limitations':['Agreement with flow metadata is not independently verified packet truth.','Rejecting difficult or mixed windows creates selection bias; audited coverage is essential.','Windows consist of consecutive raw records and require all TCP/UDP, not the earlier eligible-IP window definition.','Historical source captures; no independent holdout or DNS-Spoofing evidence.']},indent=2),encoding='utf-8')
    print('REPORT:',path,flush=True)
    print('AUDIT COMPLETE | No dataset, model, threshold, firewall or source changes.',flush=True)

if __name__=='__main__':
    main()
