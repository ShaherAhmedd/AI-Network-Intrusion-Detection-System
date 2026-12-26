"""STEP 668: frozen-parent neural residual adapter with train-only log timing representation."""
import argparse
import copy
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

PARENT_SHA = 'f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
STAGE2_SHA = '4135e2e1db857e6b6e23b99c97a542064b6fd7c4ba134fd9e0d5320af6a05677'
SCALER_SHA = 'adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise SystemExit('ERROR: ' + message)


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('--root', default='.')
    a.add_argument('--checkpoint', required=True)
    a.add_argument('--manifest', required=True)
    args = a.parse_args()
    root, cp, manifest_path = Path(args.root).resolve(), Path(args.checkpoint).resolve(), Path(args.manifest).resolve()
    proc = root / 'DATA/CICIoT2023/processed'
    new_manifest = json.loads(manifest_path.read_text())
    require(new_manifest.get('complete') is True and new_manifest.get('research_only') is True, 'UDP dataset incomplete.')
    require(new_manifest.get('counts') == {'train': 24, 'validation': 9}, 'Unexpected UDP window counts.')
    require(sha(cp) == PARENT_SHA and sha(proc/'standard_scaler_train_only.joblib') == SCALER_SHA, 'Parent or scaler hash mismatch.')
    sys.path.insert(0, str(root/'src'))
    import numpy as np
    import pandas as pd
    import torch
    from torch.nn import functional as F
    from scapy.all import PcapReader, IP, TCP, UDP, ICMP
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    torch.set_num_threads(2); torch.manual_seed(664); rng = np.random.default_rng(664)
    inf = CICIoT2023Inference(project_dir=root, device='cpu')
    ck = torch.load(cp, map_location='cpu', weights_only=True)
    require(ck.get('research_only') is True and ck.get('deployment_approved') is False, 'Parent safety flags missing.')
    require(ck.get('feature_columns') == inf.feature_columns and len(inf.feature_columns) == 39 and abs(ck['threshold']-inf.threshold)<1e-10, 'Parent feature/threshold mismatch.')
    require(ck.get('input_checkpoint_sha256') == STAGE2_SHA, 'Parent ancestry mismatch.')
    parent = copy.deepcopy(inf.model); parent.load_state_dict(ck['model_state_dict'], strict=True); parent.eval()
    th = inf.threshold; boundary = math.log(th/(1-th)); cols = inf.feature_columns

    # Retain the ORIGINAL feature-hash grouped partitions, excluding earlier contiguous ranges.
    mf = pd.read_csv(proc/'split_manifest_v2.csv', usecols=['file_id','row_index','class_id','binary_label','split'])
    tr = mf[mf.split==0].reset_index(drop=True); va = mf[mf.split==1].reset_index(drop=True)
    xt = np.load(proc/'X_train.npy', mmap_mode='r'); xv = np.load(proc/'X_val.npy', mmap_mode='r')
    require(len(tr)==len(xt) and len(va)==len(xv), 'Manifest array size mismatch.')
    require(np.array_equal(tr.binary_label.to_numpy(), np.load(proc/'y_train.npy',mmap_mode='r')) and np.array_equal(va.binary_label.to_numpy(), np.load(proc/'y_val.npy',mmap_mode='r')), 'Manifest label mismatch.')
    vi = np.flatnonzero(va.row_index.to_numpy()>=8000); vc = va.class_id.to_numpy()[vi]
    vx = torch.from_numpy(np.asarray(xv[vi],dtype=np.float32)); pools = {}
    @torch.inference_mode()
    def probs(model,x):
        return torch.cat([torch.sigmoid(model(z)) for z in x.split(8192)]).numpy()
    for k,n in [(0,20000),(1,4000),(2,4000),(3,10000),(4,8000)]:
        elig = np.flatnonzero((tr.row_index.to_numpy()>=8000)&(tr.class_id.to_numpy()==k))
        ids = rng.choice(elig,n,replace=False); pools[k] = torch.from_numpy(np.asarray(xt[ids],dtype=np.float32))
        require(torch.isfinite(pools[k]).all().item(), 'Nonfinite training inputs.')
    hard = pools[0][np.argsort(probs(parent,pools[0]))[-2500:]]
    # Positive, labeled Recon and DNS training rows already detected by the parent.
    # Focus on its lowest-margin true positives, not validation rows or false-positive labels.
    retention = {}
    for k in (3,4):
        pp = probs(parent,pools[k]); detected=np.flatnonzero(pp>=th)
        require(len(detected)>=100, 'Too few detected train rows for retention.')
        ordered=detected[np.argsort(pp[detected])]
        retention[k]=pools[k][ordered[:min(2000,len(ordered))]]

    def extract(path, digest, nwin, mode):
        path = Path(path); require(sha(path)==digest, 'PCAP hash mismatch: '+str(path))
        packets=[]; rows=[]; prev=None
        with PcapReader(str(path)) as rd:
            for pkt in rd:
                if IP not in pkt or (TCP not in pkt and UDP not in pkt and ICMP not in pkt): continue
                if {str(pkt[IP].src),str(pkt[IP].dst)}!={'192.168.56.1','192.168.56.101'}: continue
                if mode=='icmp':
                    if ICMP not in pkt or int(pkt[ICMP].type)!=8 or str(pkt[IP].src)!='192.168.56.101': continue
                elif mode=='udp':
                    if UDP not in pkt or int(pkt[UDP].dport)!=8798 or str(pkt[IP].src)!='192.168.56.101': continue
                elif TCP in pkt and (int(pkt[TCP].sport)==22 or int(pkt[TCP].dport)==22): continue
                packets.append(pkt)
        for k in range(len(packets)//10):
            q=packets[k*10:(k+1)*10]; feat=extract_ciciot2023_live_features(q,previous_packet_timestamp=prev)
            rows.append([feat[x] for x in cols]); prev=float(q[-1].time)
        require(len(rows)==nwin, 'Window count mismatch: '+str(path))
        z=inf.scaler.transform(np.asarray(rows,dtype=np.float64)).astype(np.float32)
        require(np.isfinite(z).all(), 'Nonfinite PCAP features.'); return torch.from_numpy(z)

    stage2_dir = root/'results/local_generalization/pytorch_icmp_repair_stage2/20261225T024256033213Z'
    lab={}
    for row in json.loads((stage2_dir/'report.json').read_text())['files']:
        label, split=row['label'],row['split']; x=extract(row['path'],row['sha256'],row['windows'],'icmp' if label=='BENIGN_ICMP' else 'normal')
        lab.setdefault(split+'_'+label,[]).append(x)
    seen=set()
    for row in new_manifest['sessions']:
        require(row['label']=='BENIGN_UDP' and row['split'] in ['train','validation'] and row['sha256'] not in seen, 'Invalid UDP split/duplicate capture.')
        seen.add(row['sha256']); x=extract(row['pcap'],row['sha256'],row['windows'],'udp')
        lab.setdefault(row['split']+'_BENIGN_UDP',[]).append(x)
    lab={k:torch.cat(v) for k,v in lab.items()}
    require({k:len(v) for k,v in lab.items()}=={'train_BENIGN':25,'train_ATTACK':14,'train_BENIGN_ICMP':12,'validation_BENIGN':16,'validation_ATTACK':5,'gate_BENIGN':27,'gate_ATTACK':11,'validation_BENIGN_ICMP':6,'train_BENIGN_UDP':24,'validation_BENIGN_UDP':9}, 'Unexpected local split counts.')
    # Step661 failed captures excluded from training AND epoch selection; used only as post-selection regression.
    gate_report = json.loads((root/'results/local_generalization/step659_fresh_benign_gate/20261225T163656056792Z/report.json').read_text())
    later=[]
    for row in gate_report['tests']:
        require(row['pcap_sha256'] not in seen, 'Current training overlaps old STEP 661 capture.')
        later.append(extract(row['pcap'],row['pcap_sha256'],row['windows'],'icmp' if row['name'].startswith('ICMP') else 'udp'))
    later=torch.cat(later); require(len(later)==14,'Step661 gate count mismatch.')

    def flags(model,x): return int((probs(model,x)>=th).sum())
    def measure(model):
        f=probs(model,vx)>=th; return {k:float(f[vc==k].mean()) for k in range(5)}
    def local_val(model):
        return [flags(model,lab[k]) for k in ['validation_BENIGN','validation_BENIGN_ICMP','validation_BENIGN_UDP','validation_ATTACK']]
    baseline=measure(parent); base_local=local_val(parent)
    print('=== STEP 668: LOG-TIMING PYTORCH RESIDUAL ADAPTER ===',flush=True)
    print('Parent Step659 | 24 UDP train and 9 UDP validation windows. Manifest-based original train/validation only.',flush=True)
    print('Parent-detected near-boundary attack retention train pools: Recon',len(retention[3]),'DNS',len(retention[4]),flush=True)
    print('Frozen Step659; learned 105->64->32->1 residual with two derived signed-log timing features; no protocol override or threshold change.',flush=True)
    print('Parent: B/R/DNS',*[round(100*baseline[k],3) for k in [0,3,4]],'local val TCP/ICMP/UDP/scan',base_local,flush=True)
    print('Gate: BFPR<=1%, Recon/DNS within 0.5pp of parent, SYN recalls>=99.5%, local val [0,0,0,5]. No test access.',flush=True)
    # Reconstruct timing from the existing standardized inputs. Fit signed-log
    # feature normalization strictly on original train rows outside prior slices.
    ti=[cols.index('Rate'),cols.index('IAT')]
    timing_mean=np.asarray(inf.scaler.mean_)[ti].astype(np.float64)
    timing_scale=np.asarray(inf.scaler.scale_)[ti].astype(np.float64)
    timing_multiplier=np.array([1.,1000.],dtype=np.float64)
    train_idx=np.flatnonzero(tr.row_index.to_numpy()>=8000)
    train_timing=np.asarray(xt[np.ix_(train_idx,ti)],dtype=np.float64)*timing_scale+timing_mean
    log_timing=np.sign(train_timing)*np.log1p(np.abs(train_timing)*timing_multiplier)
    require(np.isfinite(log_timing).all(),'Nonfinite log timing statistics.')
    log_mean=log_timing.mean(axis=0);log_std=log_timing.std(axis=0)
    require(np.all(log_std>0),'Degenerate timing normalization.')
    print('Timing normalization: train rows',len(train_idx),'mean',log_mean.tolist(),'std',log_std.tolist(),flush=True)
    class ResidualAdapter(torch.nn.Module):
        def __init__(self, frozen_parent):
            super().__init__()
            self.parent=copy.deepcopy(frozen_parent).eval()
            for par in self.parent.parameters(): par.requires_grad_(False)
            self.register_buffer('timing_mean',torch.tensor(timing_mean,dtype=torch.float64))
            self.register_buffer('timing_scale',torch.tensor(timing_scale,dtype=torch.float64))
            self.register_buffer('timing_multiplier',torch.tensor(timing_multiplier,dtype=torch.float64))
            self.register_buffer('log_mean',torch.tensor(log_mean,dtype=torch.float64))
            self.register_buffer('log_std',torch.tensor(log_std,dtype=torch.float64))
            self.adapter=torch.nn.Sequential(torch.nn.Linear(105,64),torch.nn.SiLU(),torch.nn.Linear(64,32),torch.nn.SiLU(),torch.nn.Linear(32,1))
            torch.nn.init.zeros_(self.adapter[-1].weight);torch.nn.init.zeros_(self.adapter[-1].bias)
        def forward(self,x):
            with torch.no_grad():
                h=self.parent.network[:-1](x)
                logits=self.parent.network[-1](h).squeeze(1)
            raw_timing=x[:,ti].double()*self.timing_scale+self.timing_mean
            transformed=torch.sign(raw_timing)*torch.log1p(torch.abs(raw_timing)*self.timing_multiplier)
            log_features=((transformed-self.log_mean)/self.log_std).clamp(-10.,10.).float()
            features=torch.cat([x.clamp(-10.,10.),h.clamp(0.,10.),log_features],dim=1)
            correction=8.*torch.tanh(self.adapter(features).squeeze(1))
            return logits+correction
    model=ResidualAdapter(parent); model.eval()
    trainable=list(model.adapter.parameters())
    opt=torch.optim.AdamW(trainable,lr=2e-4,weight_decay=1e-4)
    require(np.allclose(probs(model,vx),probs(parent,vx),atol=1e-6),'Zero-initialized adapter changed parent predictions.')
    neg=torch.cat([lab['train_BENIGN'],lab['train_BENIGN_ICMP']]); udp=lab['train_BENIGN_UDP']; attack=lab['train_ATTACK']
    best=None; best_rank=None; best_epoch=None; log=[]
    def sample(z,n): return z[rng.integers(0,len(z),n)]
    for epoch in range(1,41):
        for _ in range(48):
            # Distill parent logits over each supervised original-train class; retain class decisions.
            loss=0.
            for k,n,w in [(0,256,.7),(1,32,.10),(2,32,.10),(3,128,.6),(4,96,.35)]:
                z=sample(pools[k],n); out=model(z)
                with torch.no_grad(): teacher=parent(z)
                loss+=w*F.smooth_l1_loss(out,teacher)
            xh=sample(hard,64); out=model(xh)
            loss+=.20*F.binary_cross_entropy_with_logits(out,torch.zeros_like(out))
            # Explicit protection of the parent's true-positive decisions on vulnerable attack rows.
            for k,w in [(3,1.0),(4,1.3)]:
                rr=model(sample(retention[k],128))
                loss+=w*F.relu((boundary+.15)-rr).square().mean()
            # Representative normal training examples, avoiding an elevated benign FPR.
            normal=model(sample(pools[0],512))
            loss+=1.8*torch.sigmoid((normal-boundary)/.2).mean()
            un=model(udp); nn=model(neg); aa=model(attack)
            # Positive margin below the fixed decision boundary on new normal UDP.
            loss+=1.0*F.binary_cross_entropy_with_logits(un,torch.zeros_like(un))+.5*F.relu(un-(boundary-.8)).square().mean()
            loss+=.65*(F.binary_cross_entropy_with_logits(nn,torch.zeros_like(nn))+F.binary_cross_entropy_with_logits(aa,torch.ones_like(aa)))
            opt.zero_grad(); loss.backward(); torch.nn.utils.clip_grad_norm_(trainable,1.); opt.step()
        q=measure(model); lv=local_val(model)
        ok=q[0]<=.01 and q[3]>=baseline[3]-.005 and q[4]>=baseline[4]-.005 and min(q[1],q[2])>=.995 and lv==[0,0,0,5]
        rank=(q[3],q[4],-q[0]);
        if ok and (best_rank is None or rank>best_rank): best=copy.deepcopy(model.state_dict());best_rank=rank;best_epoch=epoch
        log.append({'epoch':epoch,'metrics':q,'local_val':lv,'feasible':ok})
        print(f'E{epoch:02d} B={100*q[0]:.3f}% R={100*q[3]:.3f}% DNS={100*q[4]:.3f}% DD/DO={100*q[1]:.3f}/{100*q[2]:.3f}% LAB={lv} feasible={ok}',flush=True)
    require(all(torch.equal(v,model.parent.state_dict()[k]) for k,v in parent.state_dict().items()),'Frozen parent changed unexpectedly.')
    out=root/'results/local_generalization/pytorch_log_timing_residual_adapter_step668'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'parent_sha256':PARENT_SHA,'scaler_sha256':SCALER_SHA,'threshold':th,'udp_manifest_sha256':sha(manifest_path),'baseline':baseline,'baseline_local_val':base_local,'epochs':log,'selected_epoch':best_epoch,'saved_checkpoint':None,'limitations':['Same host-only lab; correlated windows.','Repeated historical validation and regression checks are not independent external tests.','Step661 cached failures excluded from training and epoch selection.','New research architecture: requires its dedicated log-timing residual-adapter scorer; not directly loadable into the existing live MLP.']}
    if best is not None:
        model.load_state_dict(best);g=[flags(model,lab['gate_BENIGN']),flags(model,lab['gate_ATTACK']),flags(model,later)]
        report['post_selection_gate']=g
        print('EPOCH',best_epoch,'POST-SELECTION GATE: TCP benign/27, PortScan/11, STEP661 benign/14:',g,flush=True)
        if g==[0,11,0]:
            path=out/'mlp_log_timing_residual_candidate_research_only.pt'
            torch.save({'research_only':True,'deployment_approved':False,'architecture':'FrozenParentLogTimingResidualAdapter_105_64_32_1','timing_indices':ti,'timing_mean':timing_mean.tolist(),'timing_scale':timing_scale.tolist(),'timing_multiplier':timing_multiplier.tolist(),'log_mean':log_mean.tolist(),'log_std':log_std.tolist(),'residual_max_logit_shift':8.0,'parent_state_dict':model.parent.state_dict(),'adapter_state_dict':model.adapter.state_dict(),'threshold':th,'feature_columns':cols,'original_scaler_sha256':SCALER_SHA,'input_checkpoint_sha256':PARENT_SHA,'epoch':best_epoch,'udp_manifest_sha256':sha(manifest_path),'post_selection_gate':g},path)
            report['saved_checkpoint']=str(path);report['saved_sha256']=sha(path);print('NEW RESEARCH CANDIDATE:',path,flush=True);print('SHA256:',sha(path),flush=True)
        else: print('POST-SELECTION GATE FAILED. No checkpoint saved.',flush=True)
    else: print('NO FEASIBLE EPOCH. No checkpoint saved.',flush=True)
    report_path=out/'report.json'; report_path.write_text(json.dumps(report,indent=2),encoding='utf-8');print('REPORT:',report_path,flush=True)
    print('No original model, parent candidate, scaler, threshold, live engine, dashboard or firewall changes.',flush=True)


if __name__=='__main__':
    main()
