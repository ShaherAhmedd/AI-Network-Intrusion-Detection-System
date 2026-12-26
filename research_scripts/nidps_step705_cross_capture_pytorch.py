"""Step705: source-balanced joint PyTorch context model, no holdout."""
import argparse, json
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import torch
from torch.nn import functional as F
from nidps_step695_flow_consensus_pytorch import (
    BinaryContext, MANIFEST, CLASSES, FEATURES, THRESHOLD, BOUNDARY,
    load_partition, local_data,
)
from nidps_step696_flow_consensus_holdout_audit import load_frozen, predict, EXPECTED_SHA
from nidps_step688_context_deep_network import sha, require

EDGE='results/local_generalization/step704b_edgeiiotset_context_dataset/20261226T014909057803Z/manifest.json'
B_NAMES=('CIC_Monday','CIC_Friday','Edge_Heart_Rate')
B_VAL=('CIC_Monday','CIC_Friday','Edge_phValue')
A_NAMES=('CIC_Friday','Edge_PortScan')
LOCAL=('validation_BENIGN','validation_BENIGN_UDP','validation_ATTACK')
POST=('gate_BENIGN','gate_ATTACK','post_benign','post_attack','post_old_benign')

def edge_partition(mp,doc,split):
    require(split in ('train','validation'),'Holdout access prohibited')
    require(doc['complete'] is True and doc['research_only'] is True and doc['deployment_approved'] is False
            and doc['feature_names']==list(FEATURES) and doc['window_size']==10
            and doc['classes']=={'Benign':0,'PortScan':1}
            and doc['label_scope']=='timestamp_linked_capture_scenario_proxy_not_verified_packet_truth','Edge manifest contract mismatch')
    allowed={'Heart_Rate':0,'PortScan':1} if split=='train' else {'phValue':0,'PortScan':1}
    xs=[];ys=[];ds=[];seen=set()
    for item in doc['files']:
        if item['split']!=split:continue
        source=item['source'];require(source in allowed and source not in seen,'Unexpected source')
        seen.add(source);p=mp.parent/item['file']
        require(p.resolve().parent==mp.parent.resolve() and sha(p)==item['sha256'],'Edge array hash mismatch')
        with np.load(p,allow_pickle=False) as z:
            x=z['X']; y=z['y']
            require(x.shape==(item['windows'],28) and y.shape==(len(x),) and
                    np.all(y==allowed[source]) and np.isfinite(x).all() and np.all(x>=0) and
                    np.all(x[:,FEATURES.index('ipv4_fraction')]==1) and
                    np.all(x[:,FEATURES.index('icmp_fraction')]==0),'Invalid Edge feature arrays')
            xs.append(x);ys.append(y);ds.extend(['Edge_'+source]*len(y))
    require(seen==set(allowed),'Missing Edge source')
    x=np.concatenate(xs);y=np.concatenate(ys);d=np.asarray(ds)
    require({k:int((y==v).sum()) for k,v in doc['classes'].items()}==doc['counts'][split],'Edge count mismatch')
    return x,y,d

def merged(mp,doc,ep,edoc,split):
    a,b,c=load_partition(mp,doc,split)
    x,y,d=edge_partition(ep,edoc,split)
    return np.concatenate([a,x]),np.concatenate([b,y]),np.concatenate([np.char.add('CIC_',c),d])

def rates(y,d,f):
    out={}
    for name in B_VAL:
        m=(y==0)&(d==name);require(m.any(),'Missing benign source')
        out[name]={'n':int(m.sum()),'flags':int(f[m].sum()),'rate':float(f[m].mean())}
    for name in A_NAMES:
        m=(y==1)&(d==name);require(m.any(),'Missing attack source')
        out[name+'_attack']={'n':int(m.sum()),'flags':int(f[m].sum()),'rate':float(f[m].mean())}
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',default='.');p.add_argument('--edge-manifest',default=EDGE)
    a=p.parse_args();root=Path(a.root).resolve();mp=root/MANIFEST;ep=root/a.edge_manifest
    doc=json.loads(mp.read_text(encoding='utf-8'));edoc=json.loads(ep.read_text(encoding='utf-8'))
    torch.manual_seed(705);torch.set_num_threads(2);rng=np.random.default_rng(705)
    engine=root/'src/live_detection.py';before=sha(engine)
    parent,ps,_=load_frozen(root,mp,doc)
    xt,yt,dt=merged(mp,doc,ep,edoc,'train')
    xv,yv,dv=merged(mp,doc,ep,edoc,'validation')
    baseline=rates(yv,dv,predict(parent,ps,xv))
    retain=baseline['CIC_Friday_attack']['rate']-.01
    raw_mean=xt.mean(0,dtype=np.float64);raw_std=xt.std(0,dtype=np.float64).clip(1e-6)
    lx=np.log1p(xt);log_mean=lx.mean(0,dtype=np.float64);log_std=lx.std(0,dtype=np.float64).clip(1e-6);del lx
    require(all(np.isfinite(s).all() for s in (raw_mean,raw_std,log_mean,log_std)),'Invalid train scaler')
    def transform(x):
        z=np.concatenate([np.clip((x-raw_mean)/raw_std,-10,10),
                          np.clip((np.log1p(x)-log_mean)/log_std,-10,10)],1)
        return torch.from_numpy(z.astype(np.float32))
    train=transform(xt);val=transform(xv);del xt,xv
    lab={k:transform(x) for k,x in local_data(root).items()}
    pools=[np.flatnonzero((yt==0)&(dt==n)) for n in B_NAMES]
    pos=[np.flatnonzero((yt==1)&(dt==n)) for n in A_NAMES]
    require(all(len(i)>0 for i in pools+pos),'Empty train pool')
    model=BinaryContext();opt=torch.optim.AdamW(model.parameters(),lr=3e-4,weight_decay=2e-4)
    def score(x):
        model.eval()
        with torch.inference_mode():
            z=torch.cat([model(t) for t in x.split(4096)]).numpy()
        require(np.isfinite(z).all(),'Nonfinite model output')
        return z
    def flags(x):return score(x)>=BOUNDARY
    def bce(z,y):return F.binary_cross_entropy_with_logits(z,torch.full_like(z,float(y)))
    def draw(i,n):return rng.choice(i,n,replace=True)
    target=.0075;dual=np.full(3,4.0);hard=list(pools)
    best=None;best_rank=None;history=[]
    print('=== STEP 705: SOURCE-BALANCED CROSS-CAPTURE PYTORCH ===',flush=True)
    print('Fresh BinaryContext; scaler fitted on merged TRAIN only; source labels used for sampling, never input features.',flush=True)
    print('TRAIN',len(train),'VALIDATION',len(val),'| no historical holdout access',flush=True)
    print('BASELINE:',baseline,flush=True)
    print(f'Gate: each benign source <=1%; CIC recall >= {100*retain:.3f}%; Edge proxy flag rate >=80%; local [0,0,5].',flush=True)
    for ep_i in range(1,31):
        model.train()
        for _ in range(80):
            ids=np.concatenate([draw(i,320) for i in pools]+[draw(i,64) for i in hard]+[draw(i,160) for i in pos])
            z=model(train[ids]); parts=z.split([320]*3+[64]*3+[160]*2)
            loss=sum(bce(q,0) for q in parts[:3])/3 + .15*sum(bce(q,0) for q in parts[3:6])/3
            loss+=1.1*sum(bce(q,1) for q in parts[6:])/2
            for j,q in enumerate(parts[:3]):
                soft=torch.sigmoid((q-BOUNDARY)/.15).mean()
                loss+=float(dual[j])*(soft-target)/3+12.*F.relu(soft-target).square()/3
            for k in ('train_BENIGN','train_BENIGN_UDP','train_ATTACK'):
                q=model(lab[k]);y=int(k=='train_ATTACK')
                margin=F.relu(BOUNDARY+.8-q) if y else F.relu(q-BOUNDARY+.8)
                loss+=.3*bce(q,y)+.2*margin.square().mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(model.parameters(),2.);opt.step()
        train_fpr=[]
        for j,ids in enumerate(pools):
            q=score(train[ids]);train_fpr.append(float((q>=BOUNDARY).mean()))
            n=min(2000,len(ids));hard[j]=ids[np.argpartition(q,-n)[-n:]]
        dual=np.clip(dual+250*(np.asarray(train_fpr)-target),0,100)
        m=rates(yv,dv,flags(val));loc=[int(flags(lab[k]).sum()) for k in LOCAL]
        worst=max(m[n]['rate'] for n in B_VAL)
        cic=m['CIC_Friday_attack']['rate'];edge=m['Edge_PortScan_attack']['rate']
        feasible=worst<=.01 and cic>=retain and edge>=.80 and loc==[0,0,5]
        rank=(min(cic,edge),-worst,cic,edge)
        if feasible and (best_rank is None or rank>best_rank):
            best_rank=rank;best=(ep_i,{k:v.detach().clone() for k,v in model.state_dict().items()},m)
        history.append({'epoch':ep_i,'metrics':m,'local':loc,'train_source_fpr':train_fpr,'dual_next':dual.tolist(),'feasible':feasible})
        print(f'E{ep_i:02d} B Mon/Fri/Edge={100*m[B_VAL[0]]["rate"]:.3f}/{100*m[B_VAL[1]]["rate"]:.3f}/{100*m[B_VAL[2]]["rate"]:.3f}% | CIC={100*cic:.3f}% Edge proxy={100*edge:.3f}% LAB={loc} feasible={feasible}',flush=True)
    out=root/'results/local_generalization/step705_cross_capture_pytorch'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'parent_comparator_sha256':EXPECTED_SHA,
            'manifest_sha256':sha(mp),'edge_manifest_sha256':sha(ep),'threshold':THRESHOLD,'baseline':baseline,
            'gates':{'per_source_benign_max':.01,'cic_recall_min':retain,'edge_proxy_flag_min':.80},'epochs':history,
            'saved_checkpoint':None,'selected_epoch':None,'limitations':[
                'Edge captures use timestamp-linked scenario proxy labels, not verified packet attacks.',
                'CIC flow-consensus labels are also proxies. Both validation sets previously explored.',
                'Edge PortScan train/validation share a capture; device and source differences may confound results.',
                'No holdout access, no DNS/ICMP/SYN class guarantee, no deployment.']}
    if best is not None:
        epoch,state,m=best;model.load_state_dict(state);post=[int(flags(lab[k]).sum()) for k in POST]
        print('POST-SELECTION LOCAL GATE:',post,flush=True)
        report.update(selected_epoch=epoch,selected_metrics=m,post_selection_gate=post)
        if post==[0,11,0,13,0]:
            cp=out/'cross_capture_binary_research_only.pt'
            torch.save({'research_only':True,'deployment_approved':False,'architecture':'BinaryContext56_96_res2_48_1',
                        'state_dict':state,'feature_names':list(FEATURES),'classes':CLASSES,'threshold':THRESHOLD,
                        'raw_mean':raw_mean.tolist(),'raw_std':raw_std.tolist(),'log_mean':log_mean.tolist(),'log_std':log_std.tolist(),
                        'manifest_sha256':sha(mp),'edge_manifest_sha256':sha(ep),'epoch':epoch},cp)
            report.update(saved_checkpoint=str(cp),saved_sha256=sha(cp));print('RESEARCH CANDIDATE:',cp,flush=True)
        else:print('POST-SELECTION GATE FAILED. No checkpoint saved.',flush=True)
    else:print('NO FEASIBLE EPOCH. No checkpoint saved.',flush=True)
    require(sha(engine)==before,'Original engine changed')
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No holdout, model replacement, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
