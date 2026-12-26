"""Frozen protocol specialists for the isolated read-only research observer."""
import hashlib
import json
from collections import deque
from pathlib import Path
import numpy as np
import torch
from torch import nn

FEATURES = ['Rate','Min','Max','AVG','Std']
REPORT_SHA = 'd8abcf87534d7a6f4f6ae2756fe5531eb428981ee8840daab4f9f89816d01b20'
CHECKPOINTS = {'ICMP': 'a653ac098ef43b340a9251f618f92dba53c7aef7e42e85c679e71390ea9401d1',
               'UDP': '11b0d6f6569f169def9426cff5d6d48ecf4bbfe074c675c2fc80f192b64c562a'}

class CurrentContextNet(nn.Module):
    def __init__(self):
        super().__init__()
        self.gru=nn.GRU(6,24,batch_first=True)
        self.current=nn.Sequential(nn.Linear(5,32),nn.SiLU(),nn.Linear(32,24),nn.SiLU())
        self.head=nn.Sequential(nn.Linear(48,24),nn.SiLU(),nn.Linear(24,1))
    def forward(self,x):
        lens=x[:,:,-1].sum(1).long().clamp(min=1)
        idx=torch.arange(len(x),device=x.device)
        h,_=self.gru(x)
        last=x[idx,lens-1,:-1]
        return self.head(torch.cat((self.current(last),h[idx,lens-1]),1)).squeeze(1)

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)

class Specialists:
    def __init__(self,bundle):
        bundle=Path(bundle)
        require(sha(bundle/'report.json')==REPORT_SHA,'Specialist report hash mismatch')
        report=json.loads((bundle/'report.json').read_text())
        self.models={}
        self.history={p:deque(maxlen=3) for p in CHECKPOINTS}
        self.previous=None
        self.seen=set()
        for proto,digest in CHECKPOINTS.items():
            r=report['models'][proto]
            path=bundle/(proto.lower()+'_continuous_gru_research_only.pt')
            require(r['proxy_gate_pass'] and sha(path)==digest==r['sha256'],'Checkpoint mismatch')
            ck=torch.load(path,map_location='cpu',weights_only=True)
            require(ck['research_only'] and not ck['deployment_approved'] and ck['protocol']==proto and ck['architecture']=='CurrentContextNet' and ck['features']==FEATURES and ck['context_windows']==3 and ck['threshold']==.5,'Invalid specialist contract')
            model=CurrentContextNet()
            model.load_state_dict(ck['state_dict'],strict=True)
            model.eval()
            self.models[proto]=(model,np.asarray(ck['mean'],dtype=np.float32),np.asarray(ck['std'],dtype=np.float32))

    def apply(self,event):
        e=dict(event)
        proto=e['protocol']
        if proto in self.models:
            raw=np.asarray([e['raw_features'][f] for f in FEATURES],dtype=np.float32)
            require(np.all(np.isfinite(raw)) and np.all(raw>=0),'Invalid specialist features')
            hist=self.history[proto]
            hist.append((raw,e['packet_window_sha256']))
            model,mu,sd=self.models[proto]
            n=len(hist)
            x=np.zeros((3,6),dtype=np.float32)
            raw_context=np.zeros((3,6),dtype=np.float32)
            raw_context[:n,:5]=np.stack([r[0] for r in hist])
            raw_context[:n,5]=1
            x[:n,:5]=(np.log1p(raw_context[:n,:5])-mu)/sd
            x[:n,5]=1
            x[x==0]=0
            with torch.inference_mode():
                logits=model(torch.from_numpy(x[None]))
                score=float(torch.sigmoid(logits)[0])
                sensitivity=[]
                if score>=.5:
                    variants=np.repeat(x[None],5,axis=0)
                    variants[np.arange(5),n-1,np.arange(5)]=0
                    delta=float(logits[0])-model(torch.from_numpy(variants)).numpy()
                    sensitivity=[{'feature':FEATURES[i], 'value':float(raw[i]), 'logit_drop_if_neutralized':float(delta[i])} for i in np.argsort(-delta) if delta[i]>0]
            e.update(parent_prediction=e['prediction'],parent_attack_probability=e['attack_probability'],
                     model=proto+'_CONTINUOUS_GRU_RESEARCH',input_contract='protocol_context_3x6',
                     model_input_float32=x.reshape(-1).tolist(),model_input_shape=[3,6],
                     raw_features={f'Context {j+1} / {f}':float(raw_context[j,i]) for j in range(3) for i,f in enumerate(FEATURES+['Valid mask'])},
                     context_packet_window_sha256=[r[1] for r in hist],
                     current_window_features=dict(zip(FEATURES,map(float,raw))),
                     threshold=.5,attack_probability=score,prediction=int(score>=.5),
                     classification='ATTACK' if score>=.5 else 'BENIGN', sensitivity=sensitivity)
            # Domain separator prevents comparing unrelated model contracts.
            e['input_sha256']=hashlib.sha256((proto+':3x6:').encode()+x.astype('<f4').tobytes()).hexdigest()
        else:
            e['input_contract']='original_39'
        digest=e['input_sha256']
        e['input_changed']=None if self.previous is None else digest!=self.previous
        e['first_occurrence_in_session']=digest not in self.seen
        self.seen.add(digest)
        self.previous=digest
        require(e['prevention_eligible'] is False,'Prevention must remain disabled')
        return e

class ProtocolResearchRouter:
    def __init__(self,parent,bundle):
        self.parent=parent
        self.specialists=Specialists(bundle)
    @property
    def counts(self): return self.parent.counts
    def add(self,pkt):
        e=self.parent.add(pkt)
        return self.specialists.apply(e) if e is not None else None
