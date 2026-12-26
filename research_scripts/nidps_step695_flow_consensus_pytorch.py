"""Step 695: constrained PyTorch binary neural research candidate; holdout closed."""
import argparse
import json
import math
from pathlib import Path
from datetime import datetime, timezone
import numpy as np
import torch
from torch import nn
from torch.nn import functional as F
from nidps_step686_packet_feature_preflight import FEATURES
from nidps_step688_context_deep_network import extract, sha, require, ResidualBlock

MANIFEST='results/local_generalization/step694_flow_consensus_dataset/20261226T005644402538Z/manifest.json'
CLASSES={'BENIGN':0,'PORTSCAN':1}
THRESHOLD=.4549960792064667
RECALL_TARGET=.80
FPR_TARGET=.01
BOUNDARY=math.log(THRESHOLD/(1-THRESHOLD))

class BinaryContext(nn.Module):
    def __init__(self):
        super().__init__()
        self.net=nn.Sequential(nn.Linear(56,96),nn.LayerNorm(96),nn.SiLU(),ResidualBlock(96),ResidualBlock(96),nn.LayerNorm(96),nn.Linear(96,48),nn.SiLU(),nn.Linear(48,1))
    def forward(self,x):
        return self.net(x).squeeze(-1)

def load_partition(mp,doc,split):
    require(split in ('train','validation'),'Holdout access prohibited')
    xx=[];yy=[];days=[]
    for item in doc['files']:
        if item['split']!=split: continue
        p=mp.parent/item['file']
        require(p.resolve().parent==mp.parent.resolve() and sha(p)==item['sha256'],'Artifact integrity failure')
        with np.load(p,allow_pickle=False) as z:
            x=z['X'];y=z['y']
            require(x.shape==(item['windows'],28) and y.shape==(len(x),) and np.isfinite(x).all() and np.all(x>=0) and np.isin(y,[0,1]).all(),'Invalid arrays')
            require(item['source'] in ('Monday','Friday'),'Unexpected source')
            xx.append(x);yy.append(y);days.extend([item['source']]*len(y))
    x=np.concatenate(xx);y=np.concatenate(yy);d=np.asarray(days)
    require(all(int((y==k).sum())==doc['counts'][split][lab] for lab,k in CLASSES.items()),'Count mismatch')
    require(np.all(x[:,FEATURES.index('icmp_fraction')]==0),'ICMP outside branch')
    return x,y,d

def local_data(root):
    res=root/'results/local_generalization';lab={}
    for r in json.loads((res/'pytorch_icmp_repair_stage2/20261225T024256033213Z/report.json').read_text())['files']:
        if r['label']=='BENIGN_ICMP': continue
        key=r['split']+'_'+r['label']
        lab.setdefault(key,[]).append(extract(r['path'],r['sha256'],r['windows'],'normal'))
    udp=json.loads((res/'udp_repair_dataset/20261225T164253151978Z/manifest.json').read_text())
    require(udp['complete'] is True,'UDP manifest incomplete')
    for r in udp['sessions']:
        require(r['label']=='BENIGN_UDP' and r['split'] in ('train','validation'),'Unexpected UDP data')
        lab.setdefault(r['split']+'_BENIGN_UDP',[]).append(extract(r['pcap'],r['sha256'],r['windows'],'udp'))
    lab={k:np.concatenate(v) for k,v in lab.items()}
    for rel,key in [('step668_fresh_benign_gate/20261225T170344917167Z/report.json','post_benign'),('step668_fresh_portscan_gate/20261225T170808743370Z/report.json','post_attack')]:
        d=json.loads((res/rel).read_text());require(d['pass'] is True,'Prior gate mismatch')
        lab[key]=np.concatenate([extract(r['pcap'],r['pcap_sha256'],r['windows'],'saved') for r in d['tests']])
    d=json.loads((res/'step659_fresh_benign_gate/20261225T163656056792Z/report.json').read_text())
    lab['post_old_benign']=np.concatenate([extract(r['pcap'],r['pcap_sha256'],r['windows'],'icmp' if r['name'].startswith('ICMP') else 'udp') for r in d['tests']])
    ix=FEATURES.index('icmp_fraction')
    # Only TCP/UDP windows are in this branch; do not claim ICMP retention.
    for k,a in lab.items():
        lab[k]=a[(a[:,ix]==0)&(a[:,FEATURES.index('tcp_fraction')]+a[:,FEATURES.index('udp_fraction')]>0.999)]
    expected={'train_BENIGN':25,'train_ATTACK':14,'validation_BENIGN':16,'validation_ATTACK':5,'gate_BENIGN':27,'gate_ATTACK':11,'train_BENIGN_UDP':24,'validation_BENIGN_UDP':9,'post_benign':13,'post_attack':13,'post_old_benign':11}
    require({k:len(a) for k,a in lab.items()}==expected,'Local TCP/UDP exact coverage mismatch: '+str({k:len(a) for k,a in lab.items()}))
    return lab

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',default='.');ap.add_argument('--manifest',default=MANIFEST)
    args=ap.parse_args();root=Path(args.root).resolve();mp=Path(args.manifest);mp=mp if mp.is_absolute() else root/mp
    doc=json.loads(mp.read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True and doc['label_scope']=='conservative_flow_metadata_consensus_proxy','Invalid research dataset')
    require(doc['feature_names']==list(FEATURES) and doc['classes']==CLASSES and doc['window_size']==10,'Feature/class contract mismatch')
    require(doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'Feature extractor hash mismatch')
    engine=root/'src/live_detection.py';engine_sha=sha(engine)
    torch.set_num_threads(2);torch.manual_seed(695);rng=np.random.default_rng(695)
    xt,yt,dt=load_partition(mp,doc,'train');xv,yv,dv=load_partition(mp,doc,'validation')
    raw_mean=xt.mean(0,dtype=np.float64);raw_std=xt.std(0,dtype=np.float64).clip(1e-6)
    lx=np.log1p(xt);log_mean=lx.mean(0,dtype=np.float64);log_std=lx.std(0,dtype=np.float64).clip(1e-6);del lx
    def transform(x):
        require(np.isfinite(x).all() and np.all(x>=0),'Invalid feature input')
        a=np.concatenate([np.clip((x-raw_mean)/raw_std,-10,10),np.clip((np.log1p(x)-log_mean)/log_std,-10,10)],axis=1)
        return torch.from_numpy(a.astype(np.float32))
    train=transform(xt);val=transform(xv);del xt,xv
    lab={k:transform(a) for k,a in local_data(root).items()}
    pools=[np.flatnonzero((yt==0)&(dt==day)) for day in ('Monday','Friday')]
    pos=np.flatnonzero(yt==1)
    for day in ('Monday','Friday'):require(np.any((yv==0)&(dv==day)),'Missing validation source')
    require(all(len(a)>0 for a in pools) and len(pos)>0 and np.any(yv==1),'Missing class')
    model=BinaryContext();opt=torch.optim.AdamW(model.parameters(),lr=3e-4,weight_decay=2e-4)
    def score(x):
        model.eval()
        with torch.no_grad():s=torch.cat([model(z) for z in x.split(4096)]).numpy()
        require(np.isfinite(s).all(),'Nonfinite neural score')
        return s
    def flags(x):return score(x)>=BOUNDARY
    def bce(z,y):return F.binary_cross_entropy_with_logits(z,torch.full_like(z,float(y)))
    def draw(a,n):return rng.choice(a,n,replace=True)
    def metrics():
        f=flags(val)
        m=[float(f[(yv==0)&(dv==day)].mean()) for day in ('Monday','Friday')]
        return {'benign_fpr':float(f[yv==0].mean()),'monday_fpr':m[0],'friday_fpr':m[1],'portscan_recall':float(f[yv==1].mean()),'fp':int(f[yv==0].sum()),'fn':int((~f[yv==1]).sum())}
    local_keys=('validation_BENIGN','validation_BENIGN_UDP','validation_ATTACK')
    post_keys=('gate_BENIGN','gate_ATTACK','post_benign','post_attack','post_old_benign')
    dual=np.array([4.,4.]);target=.0075;hard=[a for a in pools]
    history=[];best=None;best_rank=None
    print('=== STEP 695: FLOW-CONSENSUS BINARY PYTORCH NETWORK ===',flush=True)
    print('TRAIN:',len(train),'VALIDATION:',len(val),'| no holdout access; flow-consensus proxy labels',flush=True)
    print('Frozen threshold:',THRESHOLD,'| goal: each source FPR<=1%, PortScan>=80%, local TCP/UDP [0,0,5]',flush=True)
    print('Historical data only; no ICMP/DNS/SYN coverage; separate research candidate.',flush=True)
    for ep in range(1,31):
        model.train()
        for _ in range(100):
            ids=np.concatenate([draw(pools[0],512),draw(pools[1],512),draw(hard[0],64),draw(hard[1],64),draw(pos,192)])
            z=model(train[ids]);a,b,h1,h2,p=z.split([512,512,64,64,192])
            loss=bce(a,0)+bce(b,0)+.15*(bce(h1,0)+bce(h2,0))+1.1*bce(p,1)
            for j,n in enumerate((a,b)):
                soft=torch.sigmoid((n-BOUNDARY)/.15).mean()
                loss+=float(dual[j])*(soft-target)+12.*F.relu(soft-target).square()
            for k in ('train_BENIGN','train_BENIGN_UDP','train_ATTACK'):
                q=model(lab[k]);y=int(k=='train_ATTACK')
                margin=F.relu(BOUNDARY+.8-q) if y else F.relu(q-BOUNDARY+.8)
                loss+=.3*bce(q,y)+.2*margin.square().mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(model.parameters(),2.);opt.step()
        model.eval();train_fpr=[]
        for j,ids in enumerate(pools):
            q=score(train[ids]);train_fpr.append(float((q>=BOUNDARY).mean()))
            n=min(2000,len(ids));hard[j]=ids[np.argpartition(q,-n)[-n:]]
        dual=np.clip(dual+250*(np.asarray(train_fpr)-target),0,100)
        m=metrics();local=[int(flags(lab[k]).sum()) for k in local_keys]
        feasible=max(m['monday_fpr'],m['friday_fpr'])<=FPR_TARGET and m['portscan_recall']>=RECALL_TARGET and local==[0,0,5]
        history.append({'epoch':ep,'metrics':m,'local':local,'train_source_fpr':train_fpr,'dual_next':dual.tolist(),'feasible':feasible})
        rank=(m['portscan_recall'],-max(m['monday_fpr'],m['friday_fpr']),-m['benign_fpr'])
        if feasible and (best_rank is None or rank>best_rank):
            best_rank=rank;best=(ep,{k:v.detach().clone() for k,v in model.state_dict().items()},m)
        print(f'E{ep:02d} B={100*m["benign_fpr"]:.3f}% (Mon={100*m["monday_fpr"]:.3f}% Fri={100*m["friday_fpr"]:.3f}%) R={100*m["portscan_recall"]:.3f}% FP={m["fp"]} FN={m["fn"]} LAB={local} feasible={feasible}',flush=True)
    out=root/'results/local_generalization/step695_flow_consensus_pytorch'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'manifest_sha256':sha(mp),'threshold':THRESHOLD,'fpr_target':FPR_TARGET,'recall_target':RECALL_TARGET,'epochs':history,'selected_epoch':None,'saved_checkpoint':None,'limitations':['Flow metadata consensus proxy; not verified packet truth.','Historical source data; filtered and key-purged subset differs from live distribution.','Reused local lab gates; no independent validation.','No DNS, ICMP or SYN class coverage; not a replacement for current model.','No holdout array opened.']}
    if best:
        ep,state,m=best;model.load_state_dict(state);model.eval()
        post=[int(flags(lab[k]).sum()) for k in post_keys];report.update(selected_epoch=ep,selected_metrics=m,post_selection_gate=post)
        print('POST-SELECTION LOCAL TCP/UDP GATE:',post,flush=True)
        if post==[0,11,0,13,0]:
            cp=out/'flow_consensus_binary_research_only.pt'
            torch.save({'research_only':True,'deployment_approved':False,'architecture':'BinaryContext56_96_res2_48_1','state_dict':state,'feature_names':list(FEATURES),'classes':CLASSES,'threshold':THRESHOLD,'raw_mean':raw_mean.tolist(),'raw_std':raw_std.tolist(),'log_mean':log_mean.tolist(),'log_std':log_std.tolist(),'manifest_sha256':sha(mp),'epoch':ep},cp)
            report.update(saved_checkpoint=str(cp),saved_sha256=sha(cp));print('RESEARCH CANDIDATE:',cp,flush=True)
        else:print('POST-SELECTION GATE FAILED; no checkpoint saved.',flush=True)
    else:print('NO FEASIBLE EPOCH. No checkpoint saved.',flush=True)
    require(sha(engine)==engine_sha,'Original engine changed unexpectedly')
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No holdout access, deployment, model replacement or firewall changes.',flush=True)

if __name__=='__main__':main()
