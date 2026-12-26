"""Step728: frozen new-day benign DNS flow-consensus diagnostic."""
import argparse,json
from pathlib import Path
from datetime import datetime,timezone
from collections import Counter,defaultdict
import numpy as np
import torch
import dpkt
from nidps_step727_frozen_three_domain_dns_diagnostic import load_new,NEW_SHA,load_step722,STEP722_SHA
from nidps_step717_dns_benign_context_dataset import response,features,WINDOW
from nidps_step718_dns_benign_autoencoder import score,transform
from nidps_step691_pcap_flow_alignment_preflight import packet_key
from nidps_step692_timestamp_interval_audit import load_sample_intervals,OFFSET_SECONDS
from nidps_step693_window_consensus_audit import sweep
from nidps_step694_flow_consensus_dataset import split_at,MACRO
from nidps_step688_context_deep_network import require,sha

EXPECTED_RECORDS=9997874
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2);old=load_step722(root);new=load_new(root)
    path=root/'captures/cic_ids2017/Friday-WorkingHours.pcap'
    archive=root/'data_metadata/GeneratedLabelledFlows.zip';require(path.is_file() and archive.is_file(),'Missing historical sources')
    size=path.stat().st_size;metadata_sha=sha(archive)
    print('=== STEP 728: FROZEN NEW-DAY BENIGN DNS DIAGNOSTIC ===',flush=True)
    print('CICIDS2017 Friday, historical train record blocks only. No validation or holdout arrays. Only train-block payloads decoded.',flush=True)
    print('Require all ten DNS responses to have benign flow-key/time consensus at both prior tolerances. Proxy labels only.',flush=True)
    print('No fitting, calibration, model replacement or network traffic.',flush=True)
    c=Counter();pending=[];windows=[];queries=defaultdict(list);previous_block=None
    def flush():
        c['trailing_responses']+=len(pending);pending.clear()
    with path.open('rb',buffering=4*1024*1024) as f:
        rd=dpkt.pcapng.Reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for i,(ts,raw) in enumerate(rd):
            if split_at(i)!='train':
                if pending:flush()
                continue
            block=i//MACRO
            if block!=previous_block:
                flush();previous_block=block
            r=response(float(ts),raw,c)
            if r is not None:
                pending.append((r,packet_key(raw)))
                if len(pending)==WINDOW:
                    rr=[v for v,_ in pending]
                    if any(b[0]<a[0] for a,b in zip(rr,rr[1:])) or rr[-1][0]<=rr[0][0]:
                        c['invalid_time_windows']+=1
                    elif any(k is None for _,k in pending):
                        c['unkeyed_windows']+=1
                    else:
                        n=len(windows);windows.append((block,features(rr)))
                        for j,(v,k) in enumerate(pending):queries[k].append((n*WINDOW+j,v[0]-OFFSET_SECONDS))
                    pending.clear()
            if i%1_000_000==0:print('  scanned',i,'candidate windows',len(windows),flush=True)
        flush()
    require(i+1==EXPECTED_RECORDS and path.stat().st_size==size,'Capture metadata mismatch')
    require(c['eligible_responses']==WINDOW*(len(windows)+c['invalid_time_windows']+c['unkeyed_windows'])+c['trailing_responses'],'Response accounting mismatch')
    print('EXTRACTION:',dict(c),'candidate windows',len(windows),flush=True)
    meta,mc=load_sample_intervals(archive,'Friday',set(queries))
    states=np.zeros(len(windows)*WINDOW,dtype=bool);status=Counter()
    for k,qs in queries.items():
        narrow=sweep(qs,meta.get(k,[]),1);wide=sweep(qs,meta.get(k,[]),2)
        for q,_ in qs:
            s=narrow[q]
            states[q]=s==wide[q]==('consensus','BENIGN')
            if states[q]:status['robust_benign']+=1
            elif s==wide[q] and s[0]=='consensus':status['robust_other_label']+=1
            elif s[0]!='consensus':status[s[0]]+=1
            else:status['tolerance_sensitive']+=1
    require(sum(status.values())==len(windows)*WINDOW,'Metadata accounting mismatch')
    keep=states.reshape(-1,WINDOW).all(1)
    selected=[(b,x) for (b,x),yes in zip(windows,keep) if yes]
    print('CONSENSUS:',dict(status),'accepted windows',len(selected),flush=True)
    def evaluate(items):
        n=len(items)
        if not n:return {'windows':0,'step722_flags':0,'step726_flags':0,'step722_fraction':None,'step726_fraction':None}
        x=np.stack([r for _,r in items])
        aa,bb=[score(m,transform(x,mu,sd))>t for m,mu,sd,t in (old,new)]
        a,b=int(aa.sum()),int(bb.sum())
        return {'windows':n,'step722_flags':a,'step726_flags':b,'step722_fraction':a/n,'step726_fraction':b/n,'old_only':int((aa&~bb).sum()),'new_only':int((bb&~aa).sum())}
    result=evaluate(selected)
    # Predeclared chronological groups, 20 macroblocks each; no model selection or fitting.
    groups=[]
    for g in range(5):
        r=evaluate([v for v in selected if v[0]//20==g]);r['group_index']=g+1;r['gate_pass']=(r['step726_fraction']<=.01) if r['windows']>=100 else None;groups.append(r)
        print('GROUP:',r,flush=True)
    coverage=len(selected)/len(windows) if windows else 0.
    sufficient=result['windows']>=1000 and sum(r['windows']>=100 for r in groups)>=3
    gate=sufficient and result['step726_fraction']<=.01 and all(r['gate_pass'] for r in groups if r['gate_pass'] is not None)
    print('OVERALL:',result,'consensus coverage',coverage,flush=True)
    print('NEW-DAY BENIGN PROXY GATE:', 'PASS' if gate else ('FAIL' if sufficient else 'INSUFFICIENT COVERAGE'),flush=True)
    require(sha(engine)==before and sha(archive)==metadata_sha,'Source or engine changed')
    out=root/'results/local_generalization/step728_frozen_new_day_dns_diagnostic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'checkpoint_sha256':{'step722':STEP722_SHA,'step726':NEW_SHA},
        'metadata_sha256':metadata_sha,'capture_bytes':size,'capture_records':EXPECTED_RECORDS,
        'train_block_extraction':dict(c),'candidate_windows':len(windows),'packet_consensus':dict(status),
        'metadata_counts':dict(mc),'consensus_coverage':coverage,'overall':result,'groups':groups,'gate_pass':gate,
        'limitations':['Friday was used for historical PortScan research but not DNS AE fit/calibration; new day within same CICIDS2017 family, not external independent validation.',
        'Only train block payloads decoded; parser reads record bytes elsewhere without feature decoding. No holdout arrays opened.',
        'Conservative flow consensus is proxy provenance; excluded windows are not assumed benign or malicious.',
        'No DNS-Spoofing positive labels; this gate measures benign anomaly flags only. Mixed scenario coverage is descriptive; minimum accepted sample 1000 and three groups with 100+ windows. Capture full SHA256 not recomputed.']},indent=2),encoding='utf8')
    print('REPORT:',rp,flush=True);print('No training, threshold, model, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()

