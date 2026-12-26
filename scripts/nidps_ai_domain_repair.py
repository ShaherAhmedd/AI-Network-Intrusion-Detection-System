"""Offline, explicitly labeled NIDPS local-domain ML repair experiment.

Requires at least TWO independently captured PCAPs of each class, each with
>= 10 eligible packets. Session-held-out evaluation; never edits the live AI.

Example:
 python scripts/nidps_ai_domain_repair.py --root . \
  --benign outputs/normal_a.pcap outputs/normal_b.pcap \
  --attack outputs/scan_a.pcap outputs/scan_b.pcap

Inputs are labeled by the operator, not filename heuristics. No traffic is sent.
"""
from __future__ import annotations
import argparse, hashlib, json, math, sys
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
import numpy as np

SEED=20261225

def fail(msg): raise SystemExit('ERROR: '+msg)
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for piece in iter(lambda:f.read(1024*1024),b''):h.update(piece)
 return h.hexdigest()

def read_windows(path,extractor,cols,host,target,limit):
 from scapy.all import PcapReader,IP,TCP,UDP,ICMP
 samples=[];eligible=0;ignored=Counter();queue=[];previous=None
 try:
  with PcapReader(str(path)) as reader:
   for pkt in reader:
    if IP not in pkt or not (TCP in pkt or UDP in pkt or ICMP in pkt):
     ignored['non_IP_transport']+=1;continue
    if {str(pkt[IP].src),str(pkt[IP].dst)}!={host,target}:
     ignored['other_IP_pair']+=1;continue
    if TCP in pkt and (int(pkt[TCP].sport)==22 or int(pkt[TCP].dport)==22):
     ignored['management_SSH']+=1;continue
    eligible+=1;queue.append(pkt)
    if len(queue)==10:
     try:
      data=extractor(queue,previous_packet_timestamp=previous)
      vec=np.asarray([data[k] for k in cols],dtype=np.float64)
      if np.isfinite(vec).all(): samples.append(vec)
      else:ignored['nonfinite_features']+=10
     except (ValueError,ArithmeticError,ZeroDivisionError): ignored['invalid_window']+=10
     previous=float(queue[-1].time);queue=[]
     if len(samples)>=limit:break
 except Exception as exc: fail(f'Cannot parse {path}: {exc}')
 return np.array(samples,dtype=np.float64).reshape(-1,len(cols)), {'eligible':eligible,'windows':len(samples),'leftover_packets':len(queue),'skipped':dict(ignored)}

def scores(original,z):
 import torch
 probs=[]
 original.model.eval()
 with torch.inference_mode():
  for start in range(0,len(z),512):
   p=torch.sigmoid(original.model(torch.from_numpy(np.asarray(z[start:start+512],dtype=np.float32)).to(original.device))).reshape(-1)
   probs.extend(p.cpu().numpy().tolist())
 return np.array(probs,dtype=np.float64)

def measures(y,prob,threshold):
 y=np.asarray(y,dtype=int);pred=np.asarray(prob)>=threshold
 return {'samples':len(y),'normal_windows':int((y==0).sum()),'attack_windows':int((y==1).sum()),
  'normal_false_alerts':int(pred[y==0].sum()),'attack_detected':int(pred[y==1].sum()),
  'false_positive_rate':float(pred[y==0].mean()) if (y==0).any() else None,
  'attack_recall':float(pred[y==1].mean()) if (y==1).any() else None}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('--root',default='.')
 ap.add_argument('--benign',nargs='+',required=True,help='Explicit BENIGN PCAP files from distinct captures')
 ap.add_argument('--attack',nargs='+',required=True,help='Explicit ATTACK PCAP files from distinct captures')
 ap.add_argument('--host',default='192.168.56.1')
 ap.add_argument('--target',default='192.168.56.101')
 ap.add_argument('--max-windows-per-session',type=int,default=1000)
 args=ap.parse_args()
 root=Path(args.root).resolve();sys.path.insert(0,str(root/'src'))
 if args.max_windows_per_session<1:fail('max-windows-per-session must be positive')
 if not (root/'src/ciciot2023_live_features.py').exists() or not (root/'src/ciciot2023_inference.py').exists():fail('Run from the NIDPS project root')
 from ciciot2023_live_features import extract_ciciot2023_live_features
 from ciciot2023_inference import CICIoT2023Inference
 from sklearn.ensemble import HistGradientBoostingClassifier
 original=CICIoT2023Inference(project_dir=root,device='cpu')
 cols=list(original.feature_columns)
 if len(cols)!=39:fail('Original model feature contract is not 39')
 groups=[];fingerprints={};session_paths=set()
 for y,items in ((0,args.benign),(1,args.attack)):
  for raw in items:
   p=Path(raw)
   if not p.is_absolute():p=root/p
   p=p.resolve()
   if not p.is_file():fail(f'Missing PCAP: {p}')
   if p.suffix.lower() not in ('.pcap','.pcapng'):fail(f'Not a PCAP: {p}')
   if p in session_paths:fail(f'Duplicate path: {p}')
   session_paths.add(p);h=digest(p)
   if h in fingerprints:fail(f'Duplicate file bytes across sessions: {p} and {fingerprints[h]}')
   fingerprints[h]=p
   a,meta=read_windows(p,extract_ciciot2023_live_features,cols,args.host,args.target,args.max_windows_per_session)
   groups.append({'label':y,'path':str(p),'sha256':h,'features':a,'capture':meta})
 if len([g for g in groups if g['label']==0 and len(g['features'])])<2 or len([g for g in groups if g['label']==1 and len(g['features'])])<2:
  print('CAPTURE INVENTORY:')
  for g in groups:print('BENIGN' if g['label']==0 else 'ATTACK',len(g['features']),'windows:',g['path'],'|',g['capture'])
  fail('Need >=2 nonempty independent capture sessions PER CLASS. Do not train/evaluate on a single repeated session.')
 # Keep LAST capture of each class for held-out validation. Rest fit only.
 train_groups=[];test_groups=[]
 for y in (0,1):
  items=[g for g in groups if g['label']==y and len(g['features'])]
  train_groups+=items[:-1];test_groups.append(items[-1])
 def assemble(gs):
  X=np.concatenate([g['features'] for g in gs],axis=0)
  y=np.concatenate([np.full(len(g['features']),g['label'],dtype=np.int32) for g in gs])
  return X,y
 train_x,train_y=assemble(train_groups);test_x,test_y=assemble(test_groups)
 if len(train_x)<20 or len(test_x)<20:fail('Need >=20 windows each in fit and holdout (both classes combined). Collect longer, independent captures.')
 # Duplicate windows between fit/held-out render session separation invalid.
 def fingerprints_of(x):return {hashlib.sha256(np.round(r,6).tobytes()).hexdigest() for r in x}
 overlapping=fingerprints_of(train_x)&fingerprints_of(test_x)
 if overlapping:fail(f'{len(overlapping)} identical feature vectors overlap fit and holdout; collect genuinely independent traffic.')
 scaler=original.scaler
 z_train=np.asarray(scaler.transform(train_x),dtype=np.float32)
 z_test=np.asarray(scaler.transform(test_x),dtype=np.float32)
 if not np.isfinite(z_train).all() or not np.isfinite(z_test).all():fail('Nonfinite scaled features')
 candidate=HistGradientBoostingClassifier(loss='log_loss',max_iter=150,learning_rate=.05,max_leaf_nodes=8,min_samples_leaf=5,l2_regularization=20.0,random_state=SEED)
 candidate.fit(z_train,train_y)
 original_p=scores(original,z_test);candidate_p=candidate.predict_proba(z_test)[:,1]
 # No tuning on holdout; use fixed 0.5 candidate threshold.
 base=measures(test_y,original_p,float(original.threshold))
 new=measures(test_y,candidate_p,0.5)
 # Do not promote on 1-2 held-out captures. This is a development experiment only.
 outcome={'status':'RESEARCH_ONLY_NOT_DEPLOYED','original_model_threshold':float(original.threshold),
   'candidate_threshold_fixed':0.5,'original_holdout':base,'candidate_holdout':new,
   'capture_sessions':[{'label':'BENIGN' if g['label']==0 else 'ATTACK','path':g['path'],'sha256':g['sha256'],'capture':g['capture'],'split':'holdout' if any(g is t for t in test_groups) else 'fit'} for g in groups],
   'limitations':['Two holdout captures do not validate production safety.','Windowing differs from CICIoT2023 source and must be separately checked.','The NIDPS live research filter currently takes TCP port 8765 only: attack PCAPs are evaluated OFFLINE, not currently streamed into the live ML path.','No independent untouched attack subtype gate.','No model checkpoint or live detection source was changed.'],
   'deployment_approved':False}
 out=root/'results/local_generalization/domain_repair'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
 (out/'report.json').write_text(json.dumps(outcome,indent=2),encoding='utf-8')
 print('ORIGINAL (held-out):',base)
 print('REPAIRED CHALLENGER (held-out):',new)
 print('DEPLOYMENT APPROVED: NO — offline research only')
 print('REPORT:',out/'report.json')
 print('Original model, scaler, threshold, dashboard, capture, and firewall unchanged.')
if __name__=='__main__':main()
