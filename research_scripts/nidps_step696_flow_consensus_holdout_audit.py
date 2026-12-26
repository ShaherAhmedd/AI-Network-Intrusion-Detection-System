"""Step 696: evaluate the frozen Step695 candidate on its historical holdout once."""
import argparse
import json
import math
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
import numpy as np
import torch
from nidps_step695_flow_consensus_pytorch import BinaryContext, MANIFEST, CLASSES, THRESHOLD, FPR_TARGET, RECALL_TARGET, load_partition
from nidps_step688_context_deep_network import sha, require
from nidps_step686_packet_feature_preflight import FEATURES

REPORT='results/local_generalization/step695_flow_consensus_pytorch/20261226T010246075332Z/report.json'
EXPECTED_SHA='30df53c3e5de0b93a8c34af25efdc481e09eee2a8423d9b8be1c909cfc571e68'

def load_frozen(root,mp,doc):
    report=json.loads((root/REPORT).read_text(encoding='utf-8'))
    require(report['research_only'] is True and report['deployment_approved'] is False and report['selected_epoch']==2 and report['post_selection_gate']==[0,11,0,13,0],'Unexpected training result')
    require(report['manifest_sha256']==sha(mp) and report['saved_sha256']==EXPECTED_SHA,'Research provenance mismatch')
    cp=Path(report['saved_checkpoint'])
    require(cp.resolve().parent==(root/REPORT).resolve().parent and sha(cp)==EXPECTED_SHA,'Checkpoint provenance mismatch')
    state=torch.load(cp,map_location='cpu',weights_only=True)
    require(state['research_only'] is True and state['deployment_approved'] is False and state['epoch']==2 and state['architecture']=='BinaryContext56_96_res2_48_1','Checkpoint contract mismatch')
    require(state['manifest_sha256']==sha(mp) and state['feature_names']==list(FEATURES) and state['classes']==CLASSES and state['threshold']==THRESHOLD,'Checkpoint/schema mismatch')
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True and doc['label_scope']=='conservative_flow_metadata_consensus_proxy','Invalid dataset manifest')
    require(doc['feature_names']==list(FEATURES) and doc['classes']==CLASSES and doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'Dataset feature contract mismatch')
    model=BinaryContext();model.load_state_dict(state['state_dict'],strict=True);model.eval()
    require(all(torch.isfinite(t).all().item() for t in model.state_dict().values()),'Nonfinite model state')
    return model,state,report

def load_holdout(mp,doc):
    xx=[];yy=[];days=[]
    for item in doc['files']:
        if item['split']!='holdout':continue
        p=mp.parent/item['file']
        require(p.resolve().parent==mp.parent.resolve() and sha(p)==item['sha256'],'Holdout artifact mismatch')
        with np.load(p,allow_pickle=False) as z:
            x=z['X'];y=z['y']
            require(x.shape==(item['windows'],28) and y.shape==(len(x),) and np.isfinite(x).all() and np.all(x>=0) and np.isin(y,[0,1]).all(),'Invalid holdout arrays')
            require(item['source'] in ('Monday','Friday') and np.all(x[:,FEATURES.index('icmp_fraction')]==0),'Unexpected holdout coverage')
            xx.append(x);yy.append(y);days.extend([item['source']]*len(y))
    x=np.concatenate(xx);y=np.concatenate(yy);d=np.asarray(days)
    require(all(int((y==k).sum())==doc['counts']['holdout'][lab] for lab,k in CLASSES.items()),'Holdout count mismatch')
    require({lab:int((y==k).sum()) for lab,k in CLASSES.items()}=={'BENIGN':5777,'PORTSCAN':481},'Frozen counts changed')
    return x,y,d

def predict(model,state,x):
    raw_mean,raw_std,log_mean,log_std=[np.asarray(state[k],dtype=np.float64) for k in ('raw_mean','raw_std','log_mean','log_std')]
    require(all(a.shape==(28,) and np.isfinite(a).all() for a in (raw_mean,raw_std,log_mean,log_std)) and np.all(raw_std>0) and np.all(log_std>0),'Scaler contract mismatch')
    z=np.concatenate([np.clip((x-raw_mean)/raw_std,-10,10),np.clip((np.log1p(x)-log_mean)/log_std,-10,10)],axis=1).astype(np.float32)
    with torch.inference_mode():logit=torch.cat([model(t) for t in torch.from_numpy(z).split(4096)]).numpy()
    require(np.isfinite(logit).all(),'Nonfinite score')
    return logit>=math.log(state['threshold']/(1-state['threshold']))

def metrics(y,p):
    tn=int(((y==0)&~p).sum());fp=int(((y==0)&p).sum());fn=int(((y==1)&~p).sum());tp=int(((y==1)&p).sum())
    div=lambda a,b:float(a/b) if b else None
    return {'n':len(y),'tn':tn,'fp':fp,'fn':fn,'tp':tp,'accuracy':div(tn+tp,len(y)),'fpr':div(fp,tn+fp),'recall':div(tp,tp+fn),'precision':div(tp,tp+fp),'f1':div(2*tp,2*tp+fp+fn)}

def rowkey(v):
    row=np.asarray(v,dtype=np.float32).copy();row[row==0]=0
    return row.tobytes()

def overlap_audit(mp,doc,x,y,p):
    # Only exact feature vectors; no identities, score values or example rows emitted.
    seen={}
    for split in ('train','validation'):
        xs,ys,_=load_partition(mp,doc,split)
        for v,l in zip(xs,ys):
            key=rowkey(v);seen[key]=seen.get(key,0)|(1<<int(l))
    buckets=Counter()
    for v,l,flag in zip(x,y,p):
        mask=seen.get(rowkey(v),0)
        cat='unseen_vector' if mask==0 else ('same_label_only' if mask==(1<<int(l)) else ('opposite_label_only' if mask==(1<<(1-int(l))) else 'both_labels'))
        buckets[(int(l),cat,'errors' if int(flag)!=int(l) else 'correct')]+=1
    return {str(k):{c:{'correct':buckets[k,c,'correct'],'errors':buckets[k,c,'errors']} for c in ('unseen_vector','same_label_only','opposite_label_only','both_labels')} for k in (0,1)}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve();mp=root/MANIFEST;doc=json.loads(mp.read_text(encoding='utf-8'))
    torch.set_num_threads(2);engine=root/'src/live_detection.py';before=sha(engine)
    model,state,training=load_frozen(root,mp,doc)
    print('=== STEP 696: FROZEN FLOW-CONSENSUS HOLDOUT AUDIT ===',flush=True)
    print('Step695 epoch 2; checkpoint/scaler/threshold frozen; no fitting, selection or deployment.',flush=True)
    print('Opening historical held-back partition once; not external validation.',flush=True)
    x,y,d=load_holdout(mp,doc);p=predict(model,state,x)
    overall=metrics(y,p);by_day={day:metrics(y[d==day],p[d==day]) for day in ('Monday','Friday')}
    print('OVERALL:',overall,flush=True)
    for day,m in by_day.items():print(day,m,flush=True)
    duplicate=overlap_audit(mp,doc,x,y,p)
    print('EXACT FEATURE OVERLAP WITH TRAIN/VALIDATION (aggregate):',duplicate,flush=True)
    gates={'monday_fpr_le_1pct':by_day['Monday']['fpr']<=FPR_TARGET,'friday_fpr_le_1pct':by_day['Friday']['fpr']<=FPR_TARGET,'portscan_recall_ge_80pct':overall['recall']>=RECALL_TARGET}
    for k,v in gates.items():print(k,'PASS' if v else 'FAIL',flush=True)
    passed=all(gates.values());require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step696_flow_consensus_holdout_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'holdout_opened':True,'checkpoint_sha256':EXPECTED_SHA,'manifest_sha256':sha(mp),'epoch':state['epoch'],'threshold':THRESHOLD,'validation_reference':training['selected_metrics'],'holdout':overall,'holdout_by_day':by_day,'exact_feature_overlap':duplicate,'gates':gates,'pass':passed,'limitations':['Historical filtered source blocks, not external or pristine data.','Flow metadata agreement is a proxy; ambiguous and mixed windows excluded.','Cross-partition exact flow-key disjointness does not ensure independent traffic conditions.','Exact feature overlap is a diagnostic, not proof of leakage.','Only binary benign/PortScan TCP/UDP; no DNS, ICMP or SYN coverage.','Do not retune using this opened holdout.']}
    path=out/'report.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('HOLDOUT DIAGNOSTIC:', 'PASS' if passed else 'FAIL',flush=True)
    print('REPORT:',path,flush=True)
    print('No model/scaler/threshold, firewall or production changes.',flush=True)

if __name__=='__main__':main()
