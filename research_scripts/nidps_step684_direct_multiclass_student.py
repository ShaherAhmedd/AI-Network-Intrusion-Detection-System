"""Research-only direct 5-class PyTorch student with constrained binary FPR."""
import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch import nn
from torch.nn import functional as F


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    args = ap.parse_args()
    root = Path(args.root).resolve()
    bundle = root/'research_step668'
    sys.path.insert(0,str(bundle))
    from nidps_step673_step668_inference import Step668ResearchInference, sha, require, CANDIDATE_SHA, SCALER_SHA
    from scapy.all import PcapReader, IP, TCP, UDP, ICMP
    torch.set_num_threads(2)
    torch.manual_seed(684)
    rng = np.random.default_rng(684)
    base = Step668ResearchInference(root,bundle/'checkpoints/mlp_log_timing_residual_candidate_research_only.pt', bundle/'checkpoints/nidps_step659_manifest_fpr_candidate_research_only.pt')
    from ciciot2023_live_features import extract_ciciot2023_live_features
    base.model.requires_grad_(False).eval()
    th = base.threshold
    boundary = math.log(th/(1-th))
    proc = root/'DATA/CICIoT2023/processed'
    mf = pd.read_csv(proc/'split_manifest_v2.csv',usecols=['row_index','class_id','binary_label','split'])
    xt=np.load(proc/'X_train.npy',mmap_mode='r'); xv=np.load(proc/'X_val.npy',mmap_mode='r')
    tr=mf[mf.split==0].reset_index(drop=True); va=mf[mf.split==1].reset_index(drop=True)
    for part,x,tag in [(tr,xt,'train'),(va,xv,'val')]:
        y=np.load(proc/f'y_{tag}.npy',mmap_mode='r')
        require(len(part)==len(x)==len(y) and x.shape[1]==39 and np.array_equal(part.binary_label.to_numpy(),y),'Array/manifest mismatch: '+tag)
        require(np.array_equal(part.binary_label.to_numpy(),(part.class_id.to_numpy()!=0).astype(int)),'Class mapping mismatch')
    ti=np.flatnonzero(tr.row_index.to_numpy()>=8000); vi=np.flatnonzero(va.row_index.to_numpy()>=8000)
    tc=tr.class_id.to_numpy()[ti]; vc=va.class_id.to_numpy()[vi]
    require(set(np.unique(tc))==set(np.unique(vc))==set(range(5)),'Class coverage mismatch')
    engine=root/'src/live_detection.py'; engine_sha=sha(engine)
    cols=base.feature_columns
    # Train-only signed-log representation of the existing raw feature contract.
    mean=torch.tensor(base.scaler.mean_,dtype=torch.float64); scale=torch.tensor(base.scaler.scale_,dtype=torch.float64)
    mul=torch.ones(39,dtype=torch.float64);mul[cols.index('IAT')]=1000.
    def lograw(x):
        raw=x.double()*scale+mean
        return torch.sign(raw)*torch.log1p(raw.abs()*mul)
    warm_path=root/'results/local_generalization/step682_multitask_joint_repair/20261225T175646884124Z/step682_multitask_joint_repair_research_only.pt'
    warm_sha='681582f4e81ed5309198d05b637743d8ee739fe0dbc20fbace8e2eabefb7ae1d'
    require(sha(warm_path)==warm_sha,'Step682 checkpoint hash mismatch')
    warm=torch.load(warm_path,map_location='cpu',weights_only=True)
    require(warm['research_only'] is True and warm['deployment_approved'] is False and warm['parent_sha256']==CANDIDATE_SHA and warm['original_scaler_sha256']==SCALER_SHA,'Step682 ancestry/safety mismatch')
    require(warm['architecture']=='FrozenStep668SupervisedResidual_143_128_64_1' and warm['feature_columns']==cols and abs(warm['threshold']-th)<1e-10 and warm['residual_max_logit_shift']==10. and warm['epoch']==31,'Step682 architecture/threshold mismatch')
    require(np.allclose(warm['raw_log_multiplier'],mul.numpy()),'Log multiplier mismatch')
    lm=torch.tensor(warm['raw_log_mean'],dtype=torch.float64);ls=torch.tensor(warm['raw_log_std'],dtype=torch.float64)
    require(lm.shape==ls.shape==(39,) and torch.isfinite(lm).all().item() and torch.isfinite(ls).all().item() and (ls>0).all().item(),'Invalid log normalization')
    print('=== STEP 684: DIRECT MULTICLASS STUDENT (PYTORCH) ===',flush=True)
    print('Step682 frozen teacher; standalone 78-feature deep neural student, five class logits with binary log-odds. No test access.',flush=True)
    pools={k:ti[tc==k] for k in range(5)}
    def features(z):
        with torch.no_grad():
            h=base.model.parent.network[:-1](z)
            b=base.model(z)
            log=((lograw(z)-lm)/ls).clamp(-10,10).float()
            f=torch.cat([z.clamp(-10,10),h.clamp(0,10),log,b[:,None].clamp(-20,20)],dim=1)
        return f,b
    teacher=nn.Sequential(nn.Linear(143,128),nn.LayerNorm(128),nn.SiLU(),nn.Linear(128,64),nn.SiLU(),nn.Linear(64,1))
    teacher.load_state_dict(warm['head_state_dict'],strict=True);teacher.requires_grad_(False).eval()
    def teach(f,b):return b+10.*torch.tanh(teacher(f).squeeze(1))
    class Block(nn.Module):
        def __init__(self):
            super().__init__();self.net=nn.Sequential(nn.LayerNorm(192),nn.Linear(192,192),nn.SiLU(),nn.Linear(192,192))
        def forward(self,z):return z+.5*self.net(z)
    student=nn.Sequential(nn.Linear(78,192),nn.LayerNorm(192),nn.SiLU(),Block(),Block(),Block(),nn.LayerNorm(192),nn.Linear(192,96),nn.SiLU(),nn.Linear(96,5))
    def class_logits(f):
        # The last 39 log features are independent of the teacher. Hidden
        # activations and teacher score are intentionally NOT student inputs.
        return student(torch.cat([f[:,:39],f[:,103:142]],dim=1))
    def binary_logits(q):return torch.logsumexp(q[:,1:],dim=1)-q[:,0]
    def predict(f,b):return binary_logits(class_logits(f))
    # Mine errors from the actual frozen teacher, strictly train rows.
    scores=[]
    with torch.no_grad():
        for chunk in np.array_split(ti,math.ceil(len(ti)/8192)):
            z=torch.from_numpy(np.asarray(xt[chunk],dtype=np.float32));require(torch.isfinite(z).all().item(),'Nonfinite train input')
            a,c=features(z);p=torch.sigmoid(teach(a,c));require(torch.isfinite(p).all().item(),'Nonfinite teacher score');scores.append(p.numpy())
    p=np.concatenate(scores)
    hard={k:ti[(tc==k)&((p>=th) if k==0 else (p<th))] for k in (0,3,4)}
    require(all(len(hard[k])>0 for k in hard),'Missing hard-example pool')
    print('Step682 hard training pools B/R/DNS:',*[len(hard[k]) for k in (0,3,4)],flush=True)
    def materialize(x):
        f=[];b=[]
        with torch.no_grad():
            for z in x.split(4096):
                a,c=features(z);f.append(a);b.append(c)
        return torch.cat(f),torch.cat(b)
    validation=materialize(torch.from_numpy(np.asarray(xv[vi],dtype=np.float32)))
    def extract(path,digest,nwin,mode):
        path=Path(path);require(sha(path)==digest,'PCAP hash mismatch: '+str(path));packets=[]
        with PcapReader(str(path)) as rd:
            for pkt in rd:
                if IP not in pkt or (TCP not in pkt and UDP not in pkt and ICMP not in pkt):continue
                if {str(pkt[IP].src),str(pkt[IP].dst)}!={'192.168.56.1','192.168.56.101'}:continue
                if mode=='icmp':
                    if ICMP not in pkt or int(pkt[ICMP].type)!=8 or str(pkt[IP].src)!='192.168.56.101':continue
                elif mode=='udp':
                    if UDP not in pkt or int(pkt[UDP].dport)!=8798 or str(pkt[IP].src)!='192.168.56.101':continue
                elif mode=='normal' and TCP in pkt and (int(pkt[TCP].sport)==22 or int(pkt[TCP].dport)==22):continue
                packets.append(pkt)
        rows=[];prev=None
        for k in range(len(packets)//10):
            q=packets[k*10:(k+1)*10];feat=extract_ciciot2023_live_features(q,previous_packet_timestamp=prev)
            rows.append([feat[x] for x in cols]);prev=float(q[-1].time)
        require(len(rows)==nwin,'PCAP window count mismatch: '+str(path))
        z=base.scaler.transform(np.asarray(rows,dtype=np.float64)).astype(np.float32)
        require(np.isfinite(z).all(),'Nonfinite capture features');return torch.from_numpy(z)
    res=root/'results/local_generalization'; lab={}
    for row in json.loads((res/'pytorch_icmp_repair_stage2/20261225T024256033213Z/report.json').read_text())['files']:
        label,split=row['label'],row['split'];x=extract(row['path'],row['sha256'],row['windows'],'icmp' if label=='BENIGN_ICMP' else 'normal');lab.setdefault(split+'_'+label,[]).append(x)
    udp=json.loads((res/'udp_repair_dataset/20261225T164253151978Z/manifest.json').read_text())
    require(udp['complete'] is True and udp['counts']=={'train':24,'validation':9},'UDP manifest mismatch')
    for row in udp['sessions']:
        require(row['label']=='BENIGN_UDP' and row['split'] in ('train','validation'),'Unexpected capture split')
        lab.setdefault(row['split']+'_BENIGN_UDP',[]).append(extract(row['pcap'],row['sha256'],row['windows'],'udp'))
    lab={k:materialize(torch.cat(v)) for k,v in lab.items()}
    require({k:len(v[0]) for k,v in lab.items()}=={'train_BENIGN':25,'train_ATTACK':14,'train_BENIGN_ICMP':12,'validation_BENIGN':16,'validation_ATTACK':5,'gate_BENIGN':27,'gate_ATTACK':11,'validation_BENIGN_ICMP':6,'train_BENIGN_UDP':24,'validation_BENIGN_UDP':9},'Local split count mismatch')
    # Historical post-selection gates never used for training or epoch ranking.
    gate=[]
    for name in ('step669_fresh_benign.json','step670_fresh_portscan.json'):
        doc=json.loads((bundle/'evidence'/name).read_text());require(doc['pass'] is True and doc['candidate_sha256']==CANDIDATE_SHA,'Evidence mismatch')
        group=torch.cat([extract(r['pcap'],r['pcap_sha256'],r['windows'],'saved') for r in doc['tests']]);gate.append(materialize(group))
    old=json.loads((res/'step659_fresh_benign_gate/20261225T163656056792Z/report.json').read_text())
    gate.append(materialize(torch.cat([extract(r['pcap'],r['pcap_sha256'],r['windows'],'icmp' if r['name'].startswith('ICMP') else 'udp') for r in old['tests']])))
    require([len(g[0]) for g in gate]==[16,13,14],'Regression capture counts mismatch')
    def flags(fb,scorer=predict):
        with torch.no_grad():return torch.cat([(torch.sigmoid(scorer(f,b))>=th) for f,b in zip(fb[0].split(4096),fb[1].split(4096))]).numpy()
    def metrics(scorer=predict):
        flags_v=flags(validation,scorer);return [float(flags_v[vc==k].mean()) for k in range(5)]
    keys=['validation_BENIGN','validation_BENIGN_ICMP','validation_BENIGN_UDP','validation_ATTACK']
    def local(scorer=predict):return [int(flags(lab[k],scorer).sum()) for k in keys]
    baseline=metrics(teach); require(local(teach)==[0,0,0,5],'Step682 local baseline mismatch')
    require(np.allclose(baseline,[.008623104940385394,1.,1.,.45176260597947343,.7594256345874691],atol=1e-6,rtol=0),'Step682 validation parity mismatch')
    print('Baseline B/R/DNS:',*[round(100*baseline[k],3) for k in (0,3,4)],flush=True)
    print('Progress gate: FPR<=1%, Recon and DNS each +1pp, SYN>=99.5%, local [0,0,0,5]. Final targets R>=48.4%, DNS>=80.6%.',flush=True)
    opt=torch.optim.AdamW(student.parameters(),lr=3e-4,weight_decay=1e-4)
    def draw(pool,n):return rng.choice(pool,n,replace=True)
    def batch(ids):return features(torch.from_numpy(np.asarray(xt[ids],dtype=np.float32)))
    def bce(logits,target):return F.binary_cross_entropy_with_logits(logits,torch.full_like(logits,float(target)))
    sizes=[1536,64,128,160,160,160,160,48,48]
    cls_ids=[0,0,0,3,3,4,4,1,2]
    ce_weights=[1.,.2,.3,.5,.5,.5,.5,.15,.15]
    def class_loss(q):
        return sum(w*F.cross_entropy(g,torch.full((len(g),),k,dtype=torch.long)) for g,k,w in zip(q.split(sizes),cls_ids,ce_weights))/sum(ce_weights)
    def choose(dyn):
        return np.concatenate([draw(pools[0],1536),draw(hard[0],64),draw(dyn,128),draw(pools[3],160),draw(hard[3],160),draw(pools[4],160),draw(hard[4],160),draw(pools[1],48),draw(pools[2],48)])
    def lab_loss():
        loss=0.
        for k in ('train_BENIGN','train_BENIGN_ICMP','train_BENIGN_UDP','train_ATTACK'):
            q=predict(*lab[k]);target=int(k=='train_ATTACK');margin=F.relu(boundary+.8-q) if target else F.relu(q-boundary+.8)
            loss+=.35*bce(q,target)+.20*margin.square().mean()
        return loss
    # Distill teacher predictions to a genuinely independent student rather
    # than carrying another residual into deployment. Only training rows.
    print('Phase A: 6 train-only teacher distillation epochs (no validation selection).',flush=True)
    for ep in range(1,7):
        student.train();total=0.
        for _ in range(96):
            f,b=batch(choose(hard[0]));q=class_logits(f);out=binary_logits(q)
            with torch.no_grad():t=teach(f,b)
            loss=F.smooth_l1_loss(out,t.clamp(-12,12))+.4*class_loss(q)+.5*lab_loss()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(student.parameters(),2.);opt.step();total+=float(loss.detach())
        print(f'DISTILL {ep:02d} train_loss={total/96:.5f}',flush=True)
    for group in opt.param_groups:group['lr']=2e-4
    # Representative benign training probe: only original train rows; validation
    # metrics are used for epoch selection, never for the constraint controller.
    probe_ids=rng.choice(pools[0],48000,replace=False)
    probe=materialize(torch.from_numpy(np.asarray(xt[probe_ids],dtype=np.float32)))
    train_target=.0075
    dual=6.0
    dyn=hard[0]
    def refresh_benign_hard():
        with torch.no_grad():
            scores=torch.cat([predict(f,b) for f,b in zip(probe[0].split(4096),probe[1].split(4096))]).numpy()
        require(np.isfinite(scores).all(),'Nonfinite benign probe scores')
        # Highest-error-risk training rows, not validation rows. No raw features emitted.
        order=np.argpartition(scores,-2400)[-2400:]
        return float((scores>=boundary).mean()),probe_ids[order]
    student.eval();initial_probe,dyn=refresh_benign_hard()
    print(f'Train-only FPR constraint={100*train_target:.3f}% | representative benign probe={len(probe_ids):,} | initial FPR={100*initial_probe:.3f}% | dual={dual:.2f}',flush=True)
    history=[];best=None;rank=None
    for epoch in range(1,41):
        student.train()
        for _ in range(96):
            # Use a broad benign sample for the population constraint, plus a
            # refreshed difficult benign pool for supervised corrective gradients.
            ids=choose(dyn)
            f,b=batch(ids);q=class_logits(f);out=binary_logits(q);s=out.split(sizes)
            loss=1.8*bce(s[0],0)+.15*bce(s[1],0)+.35*bce(s[2],0)+.55*bce(s[3],1)+.70*bce(s[4],1)+.55*bce(s[5],1)+.70*bce(s[6],1)+.10*(bce(s[7],1)+bce(s[8],1))
            surrogate=torch.sigmoid((s[0]-boundary)/.15).mean()
            loss+=dual*(surrogate-train_target)+16.*F.relu(surrogate-train_target).square()
            with torch.no_grad():retained=teach(f,b)
            loss+=.12*F.smooth_l1_loss(out,retained.clamp(-12,12))+.6*class_loss(q)+lab_loss()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(student.parameters(),2.);opt.step()
        student.eval();train_fpr,dyn=refresh_benign_hard()
        # Projected dual ascent on the actual train-only FPR. No validation
        # feedback is permitted in the multiplier update or hard pool.
        old_dual=dual;dual=float(np.clip(dual+350.*(train_fpr-train_target),0.,120.))
        m=metrics();lv=local();ok=m[0]<=.01 and m[3]>=baseline[3]+.01 and m[4]>=baseline[4]+.01 and min(m[1:3])>=.995 and lv==[0,0,0,5]
        final=ok and m[3]>=.484 and m[4]>=.806
        r=(final,min((m[3]-baseline[3])/(.484-baseline[3]),(m[4]-baseline[4])/(.806-baseline[4])),m[3]+m[4],-m[0])
        if ok and (rank is None or r>rank):rank=r;best=(epoch,{k:v.detach().clone() for k,v in student.state_dict().items()},m,final)
        history.append({'epoch':epoch,'rates':m,'local':lv,'progress_gate':ok,'final_target':final,'train_probe_fpr':train_fpr,'dual_used':old_dual,'dual_next':dual})
        print(f'E{epoch:02d} trainB={100*train_fpr:.3f}% dual={old_dual:.2f}->{dual:.2f} | B={100*m[0]:.3f}% R={100*m[3]:.3f}% DNS={100*m[4]:.3f}% SYN={100*m[1]:.3f}/{100*m[2]:.3f}% LAB={lv} progress={ok} target={final}',flush=True)
    outdir=res/'step684_direct_multiclass_student'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');outdir.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'training_teacher_sha256':warm_sha,'scaler_sha256':SCALER_SHA,'baseline':baseline,'training_fpr_target':train_target,'training_probe_n':len(probe_ids),'epochs':history,'selected_epoch':None,'saved_checkpoint':None,'limitations':['Historical validation reused; no test or external validation.','Train probe overlaps optimization data deliberately; not an independent FPR estimate. Controller is a heuristic, not a mathematical FPR guarantee.','Five logits trained with class supervision, but binary detection only is gated.','Local captures correlated; cached gates not independent.','New standalone model requires a dedicated inference wrapper.']}
    if best is not None:
        ep,state,m,final=best;student.load_state_dict(state);student.eval()
        post=[int(flags(lab['gate_BENIGN']).sum()),int(flags(lab['gate_ATTACK']).sum())]+[int(flags(g).sum()) for g in gate]
        report.update(selected_epoch=ep,selected_rates=m,final_target=final,post_selection_gate=post)
        print('POST-SELECTION TCP benign/27, scan/11, fresh benign/16, scan/13, Step661 benign/14:',post,flush=True)
        if post==[0,11,0,13,0]:
            cp=outdir/'step684_direct_multiclass_student_research_only.pt';torch.save({'research_only':True,'deployment_approved':False,'architecture':'Direct78_192_Residual3_96_5','training_teacher_sha256':warm_sha,'original_scaler_sha256':SCALER_SHA,'feature_columns':cols,'threshold':th,'raw_log_multiplier':mul.tolist(),'raw_log_mean':lm.tolist(),'raw_log_std':ls.tolist(),'model_state_dict':state,'epoch':ep,'final_target':final,'binary_decision':'sigmoid(logsumexp(logits[1:])-logits[0])'},cp)
            report['saved_checkpoint']=str(cp);report['saved_sha256']=sha(cp);print('RESEARCH CANDIDATE:',cp,'FINAL TARGET:',final,'SHA256:',sha(cp),flush=True)
        else:print('POST-SELECTION GATE FAILED. No checkpoint saved.',flush=True)
    else:print('NO FEASIBLE PROGRESS EPOCH. No checkpoint saved.',flush=True)
    require(sha(engine)==engine_sha,'Original engine unexpectedly changed')
    rp=outdir/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8');print('REPORT:',rp,flush=True)
    print('No test access, production replacement, threshold, dashboard or firewall changes.',flush=True)


if __name__=='__main__':main()
