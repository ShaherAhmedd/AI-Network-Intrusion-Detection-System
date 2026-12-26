"""Train a research-only 3-scenario context network. Holdout remains closed."""
import argparse
import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F
from scapy.all import PcapReader, Ether, IP, TCP, UDP, ICMP
from nidps_step686_packet_feature_preflight import FEATURES, decode, window_features


THRESHOLD=.4549960792064667
CLASSES={'Benign':0,'Recon-PortScan':1,'DNS-Spoofing':2}
DEFAULT_MANIFEST='results/local_generalization/step687_context_dataset/20261225T193734737108Z/manifest.json'


def require(ok,msg):
    if not ok:raise ValueError(msg)


def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):h.update(block)
    return h.hexdigest()


class ResidualBlock(nn.Module):
    def __init__(self,n):
        super().__init__();self.net=nn.Sequential(nn.LayerNorm(n),nn.Linear(n,n),nn.SiLU(),nn.Linear(n,n))
    def forward(self,x):return x+.5*self.net(x)


class ContextNet(nn.Module):
    def __init__(self):
        super().__init__();self.net=nn.Sequential(nn.Linear(56,128),nn.LayerNorm(128),nn.SiLU(),ResidualBlock(128),ResidualBlock(128),nn.LayerNorm(128),nn.Linear(128,64),nn.SiLU(),nn.Linear(64,3))
    def forward(self,x):return self.net(x)


def binary_logit(logits):return torch.logsumexp(logits[:,1:],dim=1)-logits[:,0]


def extract(path,digest,windows,mode):
    path=Path(path);require(sha(path)==digest,'PCAP hash mismatch: '+str(path));rows=[];pending=[];stats=Counter()
    with PcapReader(str(path)) as rd:
        for pkt in rd:
            if IP not in pkt or (TCP not in pkt and UDP not in pkt and ICMP not in pkt):continue
            if {str(pkt[IP].src),str(pkt[IP].dst)}!={'192.168.56.1','192.168.56.101'}:continue
            if mode=='icmp':
                if ICMP not in pkt or int(pkt[ICMP].type)!=8 or str(pkt[IP].src)!='192.168.56.101':continue
            elif mode=='udp':
                if UDP not in pkt or int(pkt[UDP].dport)!=8798 or str(pkt[IP].src)!='192.168.56.101':continue
            elif mode=='normal' and TCP in pkt and (int(pkt[TCP].sport)==22 or int(pkt[TCP].dport)==22):continue
            require(Ether in pkt,'Local packet not Ethernet')
            row=decode(bytes(pkt),float(pkt.time),stats);require(row is not None,'Local packet decode failed')
            pending.append(row)
            if len(pending)==10:rows.append(window_features(pending).astype(np.float32));pending=[]
    require(len(rows)==windows,'Local window count mismatch: '+str(path));return np.asarray(rows,dtype=np.float32)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');ap.add_argument('--manifest',default=DEFAULT_MANIFEST);args=ap.parse_args()
    root=Path(args.root).resolve();mp=Path(args.manifest);mp=mp if mp.is_absolute() else root/mp;doc=json.loads(mp.read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True and doc['label_scope']=='capture_scenario_weak_labels','Dataset flags invalid')
    require(doc['feature_names']==list(FEATURES) and doc['classes']==CLASSES and doc['window_size']==10,'Dataset feature/class mismatch')
    require(doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'Extractor hash mismatch')
    torch.set_num_threads(2);torch.manual_seed(688);rng=np.random.default_rng(688);root_data=mp.parent
    engine=root/'src/live_detection.py';engine_sha=sha(engine)
    def load(split):
        require(split in ('train','validation'),'Holdout access prohibited')
        xx=[];yy=[]
        for r in doc['files']:
            if r['split']!=split:continue
            path=root_data/r['file'];require(path.resolve().parent==root_data.resolve() and sha(path)==r['sha256'],'Dataset artifact hash mismatch')
            with np.load(path,allow_pickle=False) as z:
                x=z['X'];y=z['y'];require(x.shape==(r['windows'],28) and y.shape==(len(x),) and np.isfinite(x).all() and np.all(y==r['class_id']),'Dataset array mismatch');xx.append(x);yy.append(y)
        x=np.concatenate(xx);y=np.concatenate(yy);require(all(int((y==k).sum())==doc['counts'][split][name] for name,k in CLASSES.items()),'Count mismatch');return x,y
    xt,yt=load('train');xv,yv=load('validation')
    require(np.all(xt>=0) and np.all(xv>=0),'Expected nonnegative count/statistic features')
    # Fit BOTH representations exclusively on training data; no holdout files opened.
    raw_mean=xt.mean(0,dtype=np.float64);raw_std=xt.std(0,dtype=np.float64).clip(1e-6)
    log_train=np.log1p(xt);log_mean=log_train.mean(0,dtype=np.float64);log_std=log_train.std(0,dtype=np.float64).clip(1e-6);del log_train
    def transform(x):
        require(np.isfinite(x).all() and np.all(x>=0),'Invalid input')
        return torch.from_numpy(np.concatenate([np.clip((x-raw_mean)/raw_std,-10,10),np.clip((np.log1p(x)-log_mean)/log_std,-10,10)],axis=1).astype(np.float32))
    train=transform(xt);val=transform(xv);del xt,xv
    pools={k:np.flatnonzero(yt==k) for k in CLASSES.values()}
    res=root/'results/local_generalization';lab={}
    for r in json.loads((res/'pytorch_icmp_repair_stage2/20261225T024256033213Z/report.json').read_text())['files']:
        lab.setdefault(r['split']+'_'+r['label'],[]).append(extract(r['path'],r['sha256'],r['windows'],'icmp' if r['label']=='BENIGN_ICMP' else 'normal'))
    udp=json.loads((res/'udp_repair_dataset/20261225T164253151978Z/manifest.json').read_text());require(udp['complete'] is True,'UDP manifest incomplete')
    for r in udp['sessions']:
        require(r['label']=='BENIGN_UDP' and r['split'] in ('train','validation'),'Unexpected UDP data');lab.setdefault(r['split']+'_BENIGN_UDP',[]).append(extract(r['pcap'],r['sha256'],r['windows'],'udp'))
    lab={k:transform(np.concatenate(v)) for k,v in lab.items()};require({k:len(v) for k,v in lab.items()}=={'train_BENIGN':25,'train_ATTACK':14,'train_BENIGN_ICMP':12,'validation_BENIGN':16,'validation_ATTACK':5,'gate_BENIGN':27,'gate_ATTACK':11,'validation_BENIGN_ICMP':6,'train_BENIGN_UDP':24,'validation_BENIGN_UDP':9},'Local split mismatch')
    # Previously used labeled lab regression sets, excluded from training/epoch ranking.
    gate=[]
    for rel in ('step668_fresh_benign_gate/20261225T170344917167Z/report.json','step668_fresh_portscan_gate/20261225T170808743370Z/report.json'):
        d=json.loads((res/rel).read_text());require(d['pass'] is True,'Historical gate mismatch');gate.append(transform(np.concatenate([extract(r['pcap'],r['pcap_sha256'],r['windows'],'saved') for r in d['tests']])))
    old=json.loads((res/'step659_fresh_benign_gate/20261225T163656056792Z/report.json').read_text())
    gate.append(transform(np.concatenate([extract(r['pcap'],r['pcap_sha256'],r['windows'],'icmp' if r['name'].startswith('ICMP') else 'udp') for r in old['tests']])))
    require([len(g) for g in gate]==[16,13,14],'Historical gate size mismatch')
    model=ContextNet();opt=torch.optim.AdamW(model.parameters(),lr=3e-4,weight_decay=1e-4);boundary=math.log(THRESHOLD/(1-THRESHOLD))
    def scores(x):
        with torch.no_grad():return torch.cat([binary_logit(model(z)) for z in x.split(4096)]).numpy()
    def flags(x):return scores(x)>=boundary
    def measure():
        f=flags(val);return [float(f[yv==k].mean()) for k in range(3)]
    keys=['validation_BENIGN','validation_BENIGN_ICMP','validation_BENIGN_UDP','validation_ATTACK']
    def local():return [int(flags(lab[k]).sum()) for k in keys]
    def bce(q,target):return F.binary_cross_entropy_with_logits(q,torch.full_like(q,float(target)))
    probe_ids=rng.choice(pools[0],48000,replace=False);probe=train[probe_ids];train_target=.0075;dual=5.;hard=probe_ids
    def draw(pool,n):return rng.choice(pool,n,replace=True)
    def refresh():
        s=scores(probe);require(np.isfinite(s).all(),'Nonfinite train scores');return float((s>=boundary).mean()),probe_ids[np.argpartition(s,-2400)[-2400:]]
    print('=== STEP 688: CONTEXT DEEP NETWORK (PYTORCH) ===',flush=True)
    print('56 derived inputs (28 raw statistics + 28 log); 3 scenario logits; fixed binary threshold. No holdout access.',flush=True)
    print('TRAIN:',len(train),'VALIDATION:',len(val),'| weak scenario labels, not packet-level ground truth.',flush=True)
    print('Validation gate: benign FPR<=1%, Recon>=48.4%, DNS>=80.6%; local [0,0,0,5]. These are new-dataset scenario rates, not comparable old-test metrics.',flush=True)
    print('No SYN coverage in this branch. Research only; existing detection model remains unchanged.',flush=True)
    best=None;best_rank=None;history=[]
    for epoch in range(1,31):
        model.train()
        for _ in range(128):
            ids=np.concatenate([draw(pools[0],1536),draw(hard,128),draw(pools[1],256),draw(pools[2],256)])
            logits=model(train[ids]);q=binary_logit(logits);chunks=q.split([1536,128,256,256]);cls=logits.split([1536,128,256,256])
            loss=2.*bce(chunks[0],0)+.25*bce(chunks[1],0)+.85*bce(chunks[2],1)+.85*bce(chunks[3],1)
            loss+=.55*sum(w*F.cross_entropy(a,torch.full((len(a),),k,dtype=torch.long)) for w,a,k in zip([1.,.2,.5,.5],cls,[0,0,1,2]))/2.2
            soft=torch.sigmoid((chunks[0]-boundary)/.15).mean();loss+=dual*(soft-train_target)+16.*F.relu(soft-train_target).square()
            for k in ('train_BENIGN','train_BENIGN_ICMP','train_BENIGN_UDP','train_ATTACK'):
                z=binary_logit(model(lab[k]));target=int(k=='train_ATTACK');margin=F.relu(boundary+.8-z) if target else F.relu(z-boundary+.8)
                loss+=.4*bce(z,target)+.25*margin.square().mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(model.parameters(),2.);opt.step()
        model.eval();train_b,hard=refresh();used=dual;dual=float(np.clip(dual+350.*(train_b-train_target),0.,120.))
        m=measure();lv=local();ok=m[0]<=.01 and m[1]>=.484 and m[2]>=.806 and lv==[0,0,0,5]
        rank=(min(m[1],m[2]),m[1]+m[2],-m[0]);history.append({'epoch':epoch,'rates':m,'local':lv,'train_probe_fpr':train_b,'dual_used':used,'dual_next':dual,'feasible':ok})
        if ok and (best_rank is None or rank>best_rank):best_rank=rank;best=(epoch,{k:v.detach().clone() for k,v in model.state_dict().items()},m)
        print(f'E{epoch:02d} trainB={100*train_b:.3f}% dual={used:.2f}->{dual:.2f} | B={100*m[0]:.3f}% R={100*m[1]:.3f}% DNS={100*m[2]:.3f}% LAB={lv} feasible={ok}',flush=True)
    out=res/'step688_context_deep_network'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'manifest_sha256':sha(mp),'threshold':THRESHOLD,'epochs':history,'selected_epoch':None,'saved_checkpoint':None,'limitations':['Scenario-level weak labels; no verified per-window attack ground truth.','Same source family across chronological splits; no external validation.','Historical local lab gates are reused.','Three-class branch excludes SYN floods and cannot replace the existing five-class model.','No holdout array opened.']}
    if best is not None:
        ep,state,m=best;model.load_state_dict(state);model.eval();post=[int(flags(lab['gate_BENIGN']).sum()),int(flags(lab['gate_ATTACK']).sum())]+[int(flags(g).sum()) for g in gate]
        report.update(selected_epoch=ep,selected_rates=m,post_selection_gate=post);print('POST-SELECTION LOCAL GATE:',post,flush=True)
        if post==[0,11,0,13,0]:
            cp=out/'context_deep_network_research_only.pt';torch.save({'research_only':True,'deployment_approved':False,'architecture':'Context56_128_res2_64_3','state_dict':state,'feature_names':list(FEATURES),'classes':CLASSES,'threshold':THRESHOLD,'raw_mean':raw_mean.tolist(),'raw_std':raw_std.tolist(),'log_mean':log_mean.tolist(),'log_std':log_std.tolist(),'manifest_sha256':sha(mp),'epoch':ep},cp);report['saved_checkpoint']=str(cp);report['saved_sha256']=sha(cp);print('RESEARCH CANDIDATE:',cp,'SHA256:',sha(cp),flush=True)
        else:print('POST-SELECTION GATE FAILED. No checkpoint saved.',flush=True)
    else:print('NO FEASIBLE EPOCH. No checkpoint saved.',flush=True)
    require(sha(engine)==engine_sha,'Original engine changed unexpectedly');rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8');print('REPORT:',rp,flush=True);print('No holdout access, deployment, model replacement or firewall changes.',flush=True)


if __name__=='__main__':main()
