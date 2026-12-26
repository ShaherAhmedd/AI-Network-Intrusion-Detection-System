"""Step 702: paired frozen raw/protocol-window diagnostic on external scenario captures."""
import argparse
import json
import zipfile
from collections import Counter,defaultdict
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import pandas as pd
import torch
from scapy.all import Ether,IP,TCP,UDP
from nidps_step686_packet_feature_preflight import decode,window_features
from nidps_step688_context_deep_network import sha,require
from nidps_step696_flow_consensus_holdout_audit import MANIFEST,EXPECTED_SHA,load_frozen,predict
from nidps_step673_step668_inference import Step668ResearchInference
from nidps_step701_edgeiiotset_diagnostic import PREFIX,PORTSCAN,reader

# Normal capture selected by smallest size among Step701 normal files, not by scores.
CASES=(('Benign',PREFIX+'Normal traffic/Heart_Rate/Heart_Rate.pcap'),('PortScan scenario',PORTSCAN))
WINDOW=10

def score_capture(z,name,model,state,old,extract_old,sample_every):
    buffers=defaultdict(list);previous={};stats=defaultdict(Counter)
    features=defaultdict(list);legacy=defaultdict(list);global_stats=Counter()
    def flush(mode):
        if not features[mode]:return
        a=predict(model,state,np.stack(features[mode]))
        b=old.predict(pd.DataFrame(legacy[mode]))['prediction'].to_numpy(dtype=bool)
        c=stats[mode];c['step695_flags']+=int(a.sum());c['step668_flags']+=int(b.sum())
        c['both_flag']+=int((a&b).sum());c['only_step695']+=int((a&~b).sum());c['only_step668']+=int((~a&b).sum());c['neither_flag']+=int((~a&~b).sum())
        features[mode].clear();legacy[mode].clear()
    def accept(mode,item):
        q=buffers[mode];q.append(item)
        if len(q)!=WINDOW:return
        c=stats[mode];c['full_windows']+=1
        prev=previous.get(mode);previous[mode]=q[-1][0]
        if (c['full_windows']-1)%sample_every==0:
            c['sampled_windows']+=1
            rows=[v[2] for v in q]
            if any(r is None or r[2]!=4 or r[5]+r[6]!=1 for r in rows):c['unsupported_window']+=1
            elif q[-1][0]<=q[0][0] or any(q[j][0]<q[j-1][0] for j in range(1,WINDOW)) or (prev is not None and q[0][0]<prev):c['time_window_excluded']+=1
            else:
                packets=[]
                for t,raw,_ in q:
                    p=Ether(raw);p.time=t
                    packets.append(p)
                if not all(IP in p and (TCP in p or UDP in p) for p in packets):c['parser_disagreement_excluded']+=1
                else:
                    x=window_features(rows).astype(np.float32)
                    f=extract_old(packets,previous_packet_timestamp=prev)
                    require(np.isfinite(x).all(),'Nonfinite context feature')
                    features[mode].append(x);legacy[mode].append(f);c['eligible']+=1
                    if len(features[mode])>=256:flush(mode)
        q.clear()
    with z.open(name) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for ts,payload in rd:
            global_stats['records']+=1
            t=float(ts);row=decode(payload,t,global_stats)
            item=(t,payload,row);accept('raw',item)
            if row is not None and row[2]==4 and row[5]+row[6]==1:
                accept('TCP' if row[5] else 'UDP',item)
    results={}
    for mode in ('raw','TCP','UDP'):
        flush(mode);c=stats[mode];n=c['eligible']
        require(n==sum(c[k] for k in ('both_flag','only_step695','only_step668','neither_flag')),'Output count mismatch')
        results[mode]={**dict(c),'trailing_packets':len(buffers[mode]),'step695_flag_fraction':c['step695_flags']/n if n else None,'step668_flag_fraction':c['step668_flags']/n if n else None}
        print(' ',mode,'windows',n,'of',c['sampled_windows'],'| Step695 flags',c['step695_flags'],'| Step668 flags',c['step668_flags'],'| disagreements',c['only_step695']+c['only_step668'],flush=True)
    return {'modes':results,'records':global_stats['records'],'sample_every_window':sample_every}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');ap.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'));args=ap.parse_args()
    root=Path(args.root).resolve();torch.set_num_threads(2);engine=root/'src/live_detection.py';before=sha(engine)
    mp=root/MANIFEST;model,state,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')))
    pack=root/'research_step668/checkpoints';old=Step668ResearchInference(root,pack/'mlp_log_timing_residual_candidate_research_only.pt',pack/'nidps_step659_manifest_fpr_candidate_research_only.pt')
    require(old.threshold==state['threshold'],'Threshold mismatch')
    from ciciot2023_live_features import extract_ciciot2023_live_features
    print('=== STEP 702: EXTERNAL WINDOW-CONTRACT / PAIRED FROZEN DIAGNOSTIC ===',flush=True)
    print('All complete PortScan scenario windows; every fifth normal window; raw and per-protocol groups; common IPv4 TCP/UDP eligibility.',flush=True)
    print('Scenario flag fractions only; no verified attack-window labels, no parameter adjustment or training.',flush=True)
    results=[]
    with zipfile.ZipFile(Path(args.archive)) as z:
        for label,name in CASES:
            print('START:',label,Path(name).name,flush=True)
            r=score_capture(z,name,model,state,old,extract_ciciot2023_live_features,5 if label=='Benign' else 1)
            r.update(scenario=label,file=Path(name).name);results.append(r)
    require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step702_external_window_contract'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'step695_sha256':EXPECTED_SHA,'threshold':state['threshold'],'results':results,'limitations':['Scenario-level labels, not independently verified packet/window attack labels.','Per-protocol windows change the source representation; diagnostic only, no deployment decision.','IPv4 TCP/UDP common eligibility and timestamp checks exclude other packets.','Normal capture chosen by smallest size among prior three; sampling differs by capture, so no joint accuracy metric.','Same external capture already inspected at Step701; no pristine holdout claim.','No probability vectors, raw addresses, payloads or per-packet details emitted.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('DIAGNOSTIC COMPLETE. No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
