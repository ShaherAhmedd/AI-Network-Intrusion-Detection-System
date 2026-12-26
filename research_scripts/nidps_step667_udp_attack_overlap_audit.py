"""STEP 667: geometric overlap audit of normal lab UDP and original train data, NOT a classifier."""
import argparse, hashlib, json, sys
from pathlib import Path

PARENT_SHA='f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
SCALER_SHA='adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def require(ok,msg):
    if not ok: raise SystemExit('ERROR: '+msg)


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--root',default='.');a.add_argument('--checkpoint',required=True);a.add_argument('--manifest',required=True);args=a.parse_args()
    root=Path(args.root).resolve(); cp=Path(args.checkpoint).resolve(); mp=Path(args.manifest).resolve(); proc=root/'DATA/CICIoT2023/processed'
    require(sha(cp)==PARENT_SHA and sha(proc/'standard_scaler_train_only.joblib')==SCALER_SHA,'Parent/scaler hash mismatch.')
    sys.path.insert(0,str(root/'src'))
    import numpy as np
    import pandas as pd
    import torch
    from scapy.all import PcapReader,IP,UDP
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    torch.set_num_threads(2);rng=np.random.default_rng(667)
    inf=CICIoT2023Inference(project_dir=root,device='cpu');ck=torch.load(cp,map_location='cpu',weights_only=True)
    require(ck.get('research_only') is True and ck.get('deployment_approved') is False,'Safety flags missing.')
    require(ck['feature_columns']==inf.feature_columns and abs(ck['threshold']-inf.threshold)<1e-10,'Checkpoint contract mismatch.')
    inf.model.load_state_dict(ck['model_state_dict'],strict=True);inf.model.eval();cols=inf.feature_columns
    m=json.loads(mp.read_text());require(m.get('complete') is True and m['counts']=={'train':24,'validation':9},'UDP dataset incomplete.')
    records=[];raws=[]
    for sess in m['sessions']:
        path=Path(sess['pcap']);require(sha(path)==sess['sha256'],'PCAP hash mismatch.')
        with PcapReader(str(path)) as rd:pk=list(rd)
        require(len(pk)==sess['packets'] and all(IP in x and UDP in x and str(x[IP].src)=='192.168.56.101' and str(x[IP].dst)=='192.168.56.1' and int(x[UDP].dport)==8798 for x in pk),'PCAP scope mismatch.')
        prev=None
        for k in range(sess['windows']):
            q=pk[k*10:(k+1)*10];f=extract_ciciot2023_live_features(q,previous_packet_timestamp=prev);raws.append([f[x] for x in cols]);prev=float(q[-1].time)
            records.append((sess['split'],sess['name'],k))
    raw=np.asarray(raws,dtype=np.float64);z=inf.scaler.transform(raw).astype(np.float32);require(np.isfinite(z).all(),'Nonfinite local features.')
    xyz=torch.from_numpy(z)
    manifest=pd.read_csv(proc/'split_manifest_v2.csv',usecols=['row_index','class_id','binary_label','split']); t=manifest[manifest.split==0].reset_index(drop=True); x=np.load(proc/'X_train.npy',mmap_mode='r')
    require(len(t)==len(x) and np.array_equal(t.binary_label.to_numpy(),np.load(proc/'y_train.npy',mmap_mode='r')),'Manifest mismatch.')
    print('=== STEP 667: UDP / ATTACK FEATURE OVERLAP AUDIT (READ ONLY) ===')
    print('24 train and 9 validation local UDP windows; balanced 12000 examples/class from original manifest train rows >=8000. Geometry only; no nearest-neighbor classifier, no test access, no training.')
    distances={}; neighbors={}; samples={}; labels=['Benign','DDoS-SYN','DoS-SYN','Recon','DNS-Spoofing']
    for k,name in enumerate(labels):
        elig=np.flatnonzero((t.row_index.to_numpy()>=8000)&(t.class_id.to_numpy()==k)); ids=rng.choice(elig,12000,replace=False)
        arr=np.asarray(x[ids],dtype=np.float32);require(np.isfinite(arr).all(),'Nonfinite original train features.')
        # Euclidean distance in original standardized 39-dimensional input space.
        dist=torch.cdist(xyz,torch.from_numpy(arr),compute_mode='donot_use_mm_for_euclid_dist')
        top=dist.topk(5,largest=False,dim=1);distances[name]=top.values.numpy();neighbors[name]=arr[top.indices[:,0].numpy()];samples[name]=arr
        print(f'{name:14s} nearest-distance median={np.median(distances[name][:,0]):.6f} | min={distances[name][:,0].min():.6f} | median top5={np.median(distances[name]):.6f}')
    with torch.inference_mode():pp=torch.sigmoid(inf.model(xyz)).numpy()
    print('\nPROFILE MEDIANS: parent score and nearest distance in balanced sampled classes')
    print('split       profile                   n     parent_p   benign_d   Recon_d    DNS_d')
    for split,name in dict.fromkeys((r[0],r[1]) for r in records):
        idx=np.array([r[0]==split and r[1]==name for r in records]);n=int(idx.sum())
        print(f'{split:10s} {name:25s} {n:2d}   {np.median(pp[idx]):.5f}    {np.median(distances["Benign"][idx,0]):.5f}    {np.median(distances["Recon"][idx,0]):.5f}    {np.median(distances["DNS-Spoofing"][idx,0]):.5f}')
    # Compare nearest examples in each class without inferring their labels from distance.
    names=['Protocol Type','UDP','TCP','DNS','Rate','IAT','Min','AVG','Max','Std','Tot sum','Tot size','Number']
    ii=[cols.index(c) for c in names]
    for name in ['Benign','Recon','DNS-Spoofing']:
        back=inf.scaler.inverse_transform(neighbors[name].astype(np.float64)); diff=np.abs(neighbors[name]-z)
        near=distances[name][:,0]
        print(f'\nNEAREST {name} | exact standardized matches in sample={int((near==0).sum())}/{len(z)}')
        print('feature             local median     neighbor median     median abs standardized delta')
        for j in ii:print(f'{cols[j]:18s} {np.median(raw[:,j]):13.6g} {np.median(back[:,j]):17.6g} {np.median(diff[:,j]):14.6f}')
        print('Largest median standardized gaps:',', '.join(f'{cols[j]}={np.median(diff[:,j]):.4g}' for j in np.argsort(np.median(diff,axis=0))[::-1][:6]))
    print('\nCaveat: balanced sampled geometry is not classification or proof of separability; local windows are correlated and from one host-only setup. No files modified.')


if __name__=='__main__': main()
