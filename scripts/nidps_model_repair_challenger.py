"""NIDPS model repair experiment: trained challenger, measured gates, NEVER auto-deploy.

Uses only original CICIoT2023 TRAIN data + local BENIGN development sessions to
fit a HistGradientBoostingClassifier. Retrospective original TEST is a regression
check; explicitly not untouched. Local live HTTP session 26620 is previously
observed; never described as an independent validation set.

No network, live engine, model, scaler, dashboard or firewall changes.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import pandas as pd

SEED=20261225
SUBTYPES={
 'Recon_PortScan':('reconportscan','portscan'),
 'DNS_Spoofing':('dnsspoofing',),
 'DDoS_SYN_Flood':('ddossynflood',),
 'DoS_SYN_Flood':('dossynflood',),
}

def die(msg): raise SystemExit('ERROR: '+str(msg))
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
 return h.hexdigest()
def norm(name):return ''.join(c for c in str(name).lower() if c.isalnum())
def metrics(y,p,t):
 y=np.asarray(y).reshape(-1).astype(bool);q=np.asarray(p).reshape(-1)>=t
 assert len(y)==len(q) and len(y)>0
 neg=~y;pos=y
 return {'n':int(len(y)),'n_benign':int(neg.sum()),'n_attack':int(pos.sum()),
         'benign_fpr':float(np.mean(q[neg])) if neg.any() else None,
         'attack_recall':float(np.mean(q[pos])) if pos.any() else None,
         'threshold':float(t)}
def original_scores(net,x):
 import torch
 out=[];net.eval()
 with torch.inference_mode():
  for i in range(0,len(x),2048):
   a=np.asarray(x[i:i+2048],dtype=np.float32)
   out.append(torch.sigmoid(net(torch.from_numpy(a)).reshape(-1)).numpy())
 return np.concatenate(out).astype(np.float64)
def get_raw(local,cols,scaler):
 x=local.loc[:,cols].apply(pd.to_numeric,errors='coerce').to_numpy(dtype=np.float64,copy=True)
 if len(x)==0 or not np.isfinite(x).all():die('Invalid local windows')
 return scaler.transform(x).astype(np.float32)
def local_records(root,cols,scaler):
 batches=sorted((root/'outputs/local_benign_development').glob('batch_*'))
 found=[p for p in batches if (p/'sessions.json').is_file() and (p/'benign_windows_development_candidate.csv').is_file()]
 if not found:die('Development session CSV and manifests missing')
 base=found[-1]
 manifests=json.loads((base/'sessions.json').read_text(encoding='utf-8'))
 data=pd.read_csv(base/'benign_windows_development_candidate.csv')
 if len(manifests)<5 or not {'session_id','label','split'}.issubset(data.columns):die('Development session manifest incomplete')
 if not data['label'].eq('BENIGN').all() or not data['split'].eq('development_candidate').all():die('Invalid local labels')
 ids={str(m['session_id']) for m in manifests}
 if len(ids)!=len(manifests) or ids!=set(data.session_id.astype(str)):die('Session ID mismatch')
 for m in manifests:
  p=Path(m['pcap'])
  if not p.is_file() or sha(p)!=m['pcap_sha256']:die('Local PCAP missing/changed: '+str(p))
  part=data[data.session_id.astype(str)==str(m['session_id'])]
  if len(part)!=int(m['windows_of_10']) or part.pcap_sha256.nunique()!=1 or part.pcap_sha256.iloc[0]!=m['pcap_sha256']:
   die('Local window manifest does not match PCAP')
 ids=sorted(ids)
 # Fixed explicit split: last two sessions are never used in the fit.
 fit=set(ids[:-2]);guard=set(ids[-2:])
 train=data[data.session_id.astype(str).isin(fit)]
 dev=data[data.session_id.astype(str).isin(guard)]
 if not len(train) or not len(dev):die('Empty local session split')
 return get_raw(train,cols,scaler), get_raw(dev,cols,scaler), {'batch':str(base),'fit_sessions':sorted(fit),'guard_sessions':sorted(guard),'fit_windows':len(train),'guard_windows':len(dev),'already_researched':True}
def raw_subtypes(root,cols,scaler,net,candidate,ref_threshold,t,rows):
 r=next((p for p in [root/'data/CICIoT2023/raw',root/'DATA/CICIoT2023/raw'] if p.is_dir()),None)
 if r is None:return {'note':'Raw CSV directory missing; cannot clear subtype gate'}
 allcsv=list(r.rglob('*.csv'));out={}
 for label,aliases in SUBTYPES.items():
  candidates=[f for f in allcsv if any(v in norm(f.stem+' '+f.parent.name) for v in aliases)]
  if not candidates:
   out[label]={'status':'missing'};continue
  f=sorted(candidates)[0]
  try:d=pd.read_csv(f,usecols=cols,nrows=rows,low_memory=False)
  except Exception as exc:out[label]={'status':'read_error','error':str(exc)[:150]};continue
  raw=d[cols].apply(pd.to_numeric,errors='coerce').to_numpy(dtype=np.float64)
  raw=raw[np.isfinite(raw).all(axis=1)]
  if not len(raw):out[label]={'status':'no_finite_rows'};continue
  z=scaler.transform(raw).astype(np.float32)
  old=original_scores(net,z);new=candidate.predict_proba(z)[:,1]
  out[label]={'status':'retrospective_raw_not_untouched','n':len(z),'source':str(f),
              'original_recall':float(np.mean(old>=ref_threshold)),
              'challenger_recall':float(np.mean(new>=t))}
 return out

def main():
 parser=argparse.ArgumentParser()
 parser.add_argument('--normal-pid',default='26620')
 parser.add_argument('--train-per-class',type=int,default=65000)
 parser.add_argument('--test-per-class',type=int,default=15000)
 parser.add_argument('--subtype-rows',type=int,default=4000)
 a=parser.parse_args()
 if min(a.train_per_class,a.test_per_class,a.subtype_rows)<500:die('Sample-size limits too small')
 root=Path.cwd()
 if not (root/'src/ciciot2023_inference.py').is_file():die('Run from D:\\AI INTRUSION SYSTEM')
 sys.path.insert(0,str(root/'src'))
 from ciciot2023_inference import CICIoT2023Inference
 from sklearn.ensemble import HistGradientBoostingClassifier
 from sklearn.metrics import average_precision_score
 import joblib, torch
 torch.set_num_threads(min(torch.get_num_threads(),4))
 rng=np.random.default_rng(SEED)
 inf=CICIoT2023Inference(project_dir=root,device='cpu')
 cols=list(inf.feature_columns);t_old=float(inf.threshold)
 if len(cols)!=39 or not 0<t_old<1:die('39-feature inference contract invalid')
 original_file=root/'results/CICIoT2023/MLP/best_mlp.pt';orig_sha=sha(original_file)
 processed=next((p for p in [root/'data/CICIoT2023/processed',root/'DATA/CICIoT2023/processed'] if (p/'X_train.npy').is_file()),None)
 if processed is None:die('X_train.npy missing')
 paths={k:processed/f'{k}.npy' for k in ('X_train','y_train','X_test','y_test')}
 if not all(p.is_file() for p in paths.values()):die('Train/test arrays missing')
 Xtr=np.load(paths['X_train'],mmap_mode='r',allow_pickle=False)
 ytr=np.load(paths['y_train'],mmap_mode='r',allow_pickle=False).reshape(-1)
 Xte=np.load(paths['X_test'],mmap_mode='r',allow_pickle=False)
 yte=np.load(paths['y_test'],mmap_mode='r',allow_pickle=False).reshape(-1)
 for x,y in [(Xtr,ytr),(Xte,yte)]:
  if x.ndim!=2 or x.shape[1]!=39 or len(x)!=len(y) or not set(np.unique(y)).issubset({0,1}):die('Invalid saved arrays or labels')
 Xlocal_fit,Xlocal_guard,local_meta=local_records(root,cols,inf.scaler)
 # Original TRAIN only. Draw disjoint fit / development guard, never fit on TEST.
 fit=[];guard=[]
 for c in (0,1):
  idx=np.flatnonzero(ytr==c)
  if len(idx)<a.train_per_class+3000:die('Not enough original TRAIN rows in class '+str(c))
  chosen=rng.choice(idx,a.train_per_class+3000,replace=False)
  fit.append(chosen[:a.train_per_class]);guard.append(chosen[a.train_per_class:])
 fitidx=np.concatenate(fit);guardidx=np.concatenate(guard)
 XX=np.asarray(Xtr[fitidx],dtype=np.float32); yy=np.asarray(ytr[fitidx],dtype=np.int32)
 G=np.asarray(Xtr[guardidx],dtype=np.float32);gy=np.asarray(ytr[guardidx],dtype=np.int32)
 if not np.isfinite(XX).all() or not np.isfinite(G).all():die('Invalid original TRAIN data')
 # Local samples are a separate domain. Finite per-row weights, not tens of thousands of duplicates.
 Xfit=np.concatenate([XX,Xlocal_fit]); yfit=np.concatenate([yy,np.zeros(len(Xlocal_fit),dtype=np.int32)])
 weights=np.concatenate([np.ones(len(XX),dtype=np.float64),np.full(len(Xlocal_fit),30.0,dtype=np.float64)])
 print('NIDPS MODEL REPAIR — TABULAR CHALLENGER / NOT A DEPLOYMENT',flush=True)
 print('Fitting HGB on original TRAIN + weighted lab development sessions; TEST never used to fit or select.')
 challenger=HistGradientBoostingClassifier(loss='log_loss',learning_rate=0.06,max_iter=150,
     max_leaf_nodes=15,min_samples_leaf=30,l2_regularization=10.0,early_stopping=False,random_state=SEED)
 challenger.fit(Xfit,yfit,sample_weight=weights)
 baseG=original_scores(inf.model,G);candG=challenger.predict_proba(G)[:,1]
 baseL=original_scores(inf.model,Xlocal_guard);candL=challenger.predict_proba(Xlocal_guard)[:,1]
 original_guard=metrics(gy,baseG,t_old)
 # Select threshold on original TRAIN guard + local dev guard only, NOT TEST.
 trials=[]
 for thresh in np.linspace(0.05,0.95,91):
  gm=metrics(gy,candG,float(thresh)); lf=float(np.mean(candL>=thresh))
  # Strict guard constraint: no more than 1pp recall decline, 0.5pp more benign FPR.
  feasible=(gm['attack_recall']>=original_guard['attack_recall']-0.01 and
            gm['benign_fpr']<=original_guard['benign_fpr']+0.005)
  trials.append((not feasible,lf,gm['benign_fpr'],-gm['attack_recall'],float(thresh)))
 trials.sort();picked=trials[0];selected=picked[-1];guard_eligible=not picked[0]
 testix=[]
 for c in (0,1):
  choices=np.flatnonzero(yte==c)
  testix.append(rng.choice(choices,min(a.test_per_class,len(choices)),replace=False))
 testix=np.concatenate(testix)
 testx=np.asarray(Xte[testix],dtype=np.float32);testy=np.asarray(yte[testix],dtype=np.int32)
 if not np.isfinite(testx).all():die('Invalid TEST features')
 old_test=metrics(testy,original_scores(inf.model,testx),t_old)
 new_test=metrics(testy,challenger.predict_proba(testx)[:,1],selected)
 old_guard=metrics(gy,baseG,t_old)
 new_guard=metrics(gy,candG,selected)
 local={'original_dev_fpr':float(np.mean(baseL>=t_old)),'challenger_dev_fpr':float(np.mean(candL>=selected))}
 # Prior observed live HTTP windows; useful regression, NOT an untouched independent gate.
 source=root/f'outputs/ciciot_live_diagnostics/live_features_{a.normal_pid}.jsonl'
 http=None
 if source.is_file():
  rec=[]
  for line in source.read_text(encoding='utf-8-sig').splitlines():
   if line.strip():
    v=json.loads(line)
    if isinstance(v.get('features'),dict):rec.append(v['features'])
  if rec:
   z=get_raw(pd.DataFrame(rec),cols,inf.scaler)
   http={'n':len(z),'original_alerts':int((original_scores(inf.model,z)>=t_old).sum()),
         'challenger_alerts':int((challenger.predict_proba(z)[:,1]>=selected).sum()),
         'status':'previously_inspected_known_benign_lab_session'}
 subtypes=raw_subtypes(root,cols,inf.scaler,inf.model,challenger,t_old,selected,a.subtype_rows)
 subtype_ok=all(isinstance(v,dict) and v.get('status')=='retrospective_raw_not_untouched' and
                v['challenger_recall']>=v['original_recall']-0.02 for v in subtypes.values())
 # This is a RESEARCH gate only, NOT an independent or sufficient deployment gate.
 research_pass=(guard_eligible and new_test['attack_recall']>=old_test['attack_recall']-0.01 and
  new_test['benign_fpr']<=old_test['benign_fpr']+0.005 and local['challenger_dev_fpr']<=0.20 and subtype_ok)
 out=root/'results/local_generalization/model_repair_challenger'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
 out.mkdir(parents=True,exist_ok=False)
 record={'status':'RESEARCH_ONLY_NO_DEPLOYMENT','original_model_sha256':orig_sha,'threshold_original':t_old,
         'threshold_challenger_selected_on_train_dev_only':selected,'train_fit_rows':len(XX),
         'local_dev':local_meta,'original_train_guard':old_guard,'challenger_train_guard':new_guard,
         'saved_TEST_retrospective_original':old_test,'saved_TEST_retrospective_challenger':new_test,
         'local_dev_comparison':local,'previously_observed_http':http,'raw_subtype_diagnostics':subtypes,
         'train_dev_guard_eligible':guard_eligible,'research_gate_passed':research_pass,
         'deployment_approved':False,'no_independent_full_network_validation':True,
         'limitations':['Saved original TEST was already inspected in previous experiments; retrospective.',
            'Local development sessions already influenced earlier experiments.',
            'Raw subtype CSV files may overlap training; not independent.',
            'SSH/UDP/SYN/ICMP behavioral rules are separate from this binary model.',
            'No model is error-free and this test cannot establish live-network generalization.']}
 (out/'metrics.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
 # Save research challenger even if it fails; never overwrite live checkpoint.
 joblib.dump({'model':challenger,'feature_columns':cols,'selected_threshold':selected,
              'research_only':True,'DO_NOT_DEPLOY':True,'base_model_sha256':orig_sha},out/'challenger_RESEARCH_ONLY.joblib')
 if sha(original_file)!=orig_sha:die('Original checkpoint unexpectedly changed')
 print('\nORIGINAL TEST [RETROSPECTIVE]   FPR={:.2%} Recall={:.2%}'.format(old_test['benign_fpr'],old_test['attack_recall']))
 print('CHALLENGER TEST [RETROSPECTIVE] FPR={:.2%} Recall={:.2%}'.format(new_test['benign_fpr'],new_test['attack_recall']))
 print('LOCAL DEV FPR: original {:.2%} | challenger {:.2%}'.format(local['original_dev_fpr'],local['challenger_dev_fpr']))
 if http:print('OLD LIVE HTTP: original {}/{} | challenger {}/{} false alerts'.format(http['original_alerts'],http['n'],http['challenger_alerts'],http['n']))
 for name,m in subtypes.items():
  if 'original_recall' in m:print('{} [RETRO]: original {:.2%} | challenger {:.2%}'.format(name,m['original_recall'],m['challenger_recall']))
  else:print(name,m.get('status'))
 print('RESEARCH_GUARD_PASSED:',research_pass,'| DEPLOYMENT_APPROVED: False')
 print('REPORT:',out/'metrics.json')
 print('Original model/scaler/threshold/live code/firewall unchanged. DRY_RUN ONLY.')

if __name__=='__main__':main()
