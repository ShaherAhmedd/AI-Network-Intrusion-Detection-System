"""Step725: materialize previously audited Monday benign DNS train-block contexts."""
import argparse,json
from pathlib import Path
from datetime import datetime,timezone
from collections import Counter,defaultdict
import numpy as np
import dpkt
from nidps_step717_dns_benign_context_dataset import response,features,WINDOW,FEATURES
from nidps_step691_pcap_flow_alignment_preflight import packet_key
from nidps_step692_timestamp_interval_audit import load_sample_intervals,OFFSET_SECONDS
from nidps_step693_window_consensus_audit import sweep
from nidps_step694_flow_consensus_dataset import split_at,MACRO
from nidps_step688_context_deep_network import require,sha
from nidps_step722_multidomain_dns_autoencoder import POPS,CIC

EXPECTED_RECORDS=11709971
PRIOR='results/local_generalization/step724_third_domain_dns_diagnostic/20261226T032210556618Z/report.json'
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    ref=json.loads((root/PRIOR).read_text(encoding='utf-8'))
    path=root/'captures/cic_ids2017/Monday-WorkingHours.pcap'
    archive=root/'data_metadata/GeneratedLabelledFlows.zip'
    size=path.stat().st_size;metadata_sha=sha(archive)
    require(ref['research_only'] is True and ref['gate_pass'] is False and ref['capture_bytes']==size and ref['capture_records']==EXPECTED_RECORDS and ref['metadata_sha256']==metadata_sha,'Prior provenance mismatch')
    print('=== STEP 725: THIRD-DOMAIN BENIGN DNS TRAINING DATA ===',flush=True)
    print('Same already-inspected Monday historical train blocks and conservative flow consensus as Step724.',flush=True)
    print('Chronological groups 1-4 fit; groups 5-6 calibration. Both previously inspected; NOT independent validation.',flush=True)
    print('No model scoring, fitting, network traffic, validation/holdout array access or deployment.',flush=True)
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
    meta,mc=load_sample_intervals(archive,'Monday',set(queries))
    states=np.zeros(len(windows)*WINDOW,dtype=bool);status=Counter()
    for k,qs in queries.items():
        narrow=sweep(qs,meta.get(k,[]),1);wide=sweep(qs,meta.get(k,[]),2)
        for q,_ in qs:
            s=narrow[q]
            states[q]=s==wide[q]==('consensus','BENIGN')
            status['robust_benign' if states[q] else 'not_robust_benign']+=1
    require(sum(status.values())==len(windows)*WINDOW,'Metadata accounting mismatch')
    keep=states.reshape(-1,WINDOW).all(1)
    selected=[(b,x) for (b,x),yes in zip(windows,keep) if yes]
    print('CONSENSUS:',dict(status),'accepted windows',len(selected),flush=True)
    require(dict(c)==ref['train_block_extraction'] and len(windows)==ref['candidate_windows']
        and dict(status)==ref['packet_consensus'] and dict(mc)==ref['metadata_counts'] and len(selected)==ref['overall']['windows'],'Step724 extraction parity failed')
    arrays={};items=[]
    for g in range(6):
        part='fit' if g<4 else 'calibration'
        rows=[x for b,x in selected if b//20==g]
        require(len(rows)==ref['groups'][g]['windows'],'Step724 group count mismatch')
        require(len(rows)>=200,'Insufficient group coverage')
        x=np.stack(rows).astype(np.float32)
        require(x.shape==(len(rows),len(FEATURES)) and np.isfinite(x).all() and np.all(x>=0),'Invalid feature array')
        name=f'{part}_group{g+1:02d}';arrays[name]=x
        items.append({'partition':part,'group_index':g+1,'windows':len(x),'file':name+'.npz'})
        print('GROUP',g+1,part,'windows',len(x),flush=True)
    counts={p:sum(i['windows'] for i in items if i['partition']==p) for p in ('fit','calibration')}
    require(sha(engine)==before and sha(archive)==metadata_sha,'Source or engine changed')
    out=root/'results/local_generalization/step725_third_domain_dns_train'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    for item in items:
        p=out/item['file'];np.savez_compressed(p,X=arrays[p.stem]);item['sha256']=sha(p)
    manifest={'research_only':True,'deployment_approved':False,'complete':True,
        'label_scope':'historical_benign_flow_consensus_response_context_proxy','feature_names':list(FEATURES),'window_size':WINDOW,
        'feature_extractor_sha256':sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py')),
        'pops_manifest_sha256':sha(root/POPS),'ciciot_manifest_sha256':sha(root/CIC),'step724_report_sha256':sha(root/PRIOR),
        'capture_bytes':size,'metadata_sha256':metadata_sha,'counts':counts,'files':items,
        'historical_holdout_arrays_opened':False,'previously_inspected':True,'limitations':[
        'All Monday groups previously evaluated in Step724; not independent validation.',
        'Conservative flow-consensus proxy, not verified per-response truth.',
        'Chronological groups share one capture family and potentially recurring flows.',
        'No raw identifiers or payloads stored. No new model or threshold.']}
    mp=out/'manifest.json';mp.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print('COUNTS:',counts,flush=True);print('MANIFEST:',mp,flush=True);print('DATASET COMPLETE | No training or production changes.',flush=True)
if __name__=='__main__':main()
