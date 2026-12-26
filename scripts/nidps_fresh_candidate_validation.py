"""Research-only fresh local BENIGN validation of original vs experimental NIDPS MLP.

Captures three NEW controlled benign sessions using the prior working lab collector.
Evaluates both checkpoints, and reports an older CICIoT2023 held-out attack check
explicitly as RETROSPECTIVE (not newly captured independent attacks).

Never trains, deploys, changes threshold, dashboard, firewall or NIDPS engine.
Run from D:\\AI INTRUSION SYSTEM with the project's .venv. DRY_RUN only.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
HOST = '192.168.56.1'
TARGET = '192.168.56.101'
PORT = 8765
KEY = Path.home() / '.ssh' / 'nidps_lab_ed25519'
# Profiles not used in the prior development batch, but same isolated host/port.
PROFILES = [
    {'name': 'fresh_small_spaced', 'count': 13, 'request_bytes': 192, 'response_bytes': 320, 'pause': 0.85},
    {'name': 'fresh_upload_heavy', 'count': 11, 'request_bytes': 6144, 'response_bytes': 512, 'pause': 0.33},
    {'name': 'fresh_download_heavy', 'count': 10, 'request_bytes': 384, 'response_bytes': 6144, 'pause': 0.55},
]


def fail(message):
    raise SystemExit('ERROR: ' + message)


def sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk)
    return h.hexdigest()


def score(model, X, threshold, batch=4096):
    model.eval()
    pieces=[]
    with torch.inference_mode():
        for start in range(0,len(X),batch):
            logits=model(torch.from_numpy(np.asarray(X[start:start+batch],dtype=np.float32)))
            pieces.append(torch.sigmoid(logits.reshape(-1)).numpy())
    p=np.concatenate(pieces).astype(float)
    return p, p>=threshold


def get_collector():
    path=ROOT/'scripts'/'collect_diverse_benign_sessions.py'
    if not path.is_file():
        fail('Missing earlier working collector: '+str(path))
    spec=importlib.util.spec_from_file_location('nidps_existing_benign_collector',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if any(getattr(module,k,None)!=v for k,v in [('HOST',HOST),('TARGET',TARGET),('PORT',PORT)]):
        fail('Existing collector lab endpoints differ; no capture started')
    return module


def preflight():
    for path in [ROOT/'src'/'ciciot2023_inference.py',ROOT/'src'/'ciciot2023_live_features.py',KEY]:
        if not path.is_file(): fail('Missing required file: '+str(path))
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        try: s.bind((HOST,PORT))
        except OSError as e: fail('Lab server port unavailable: '+str(e))
    cmd=['ssh','-T','-i',str(KEY),'-o','BatchMode=yes',
         '-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8',
         f'idsuser@{TARGET}','true']
    try:
        result=subprocess.run(cmd,text=True,capture_output=True,timeout=15)
    except (subprocess.TimeoutExpired,OSError) as e:
        fail('SSH preflight failed: '+str(e))
    if result.returncode: fail('Ubuntu Target SSH not ready: '+result.stderr[-300:])


def main():
    if not (ROOT/'scripts').is_dir(): fail('Run from your NIDPS project root')
    torch.set_num_threads(min(4,torch.get_num_threads()))
    print('NIDPS FRESH BENIGN VALIDATION — RESEARCH ONLY')
    print('NO TRAINING, MODEL REPLACEMENT, FIREWALL OR ENGINE CHANGES. DRY_RUN ONLY.')
    preflight()
    sys.path.insert(0,str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    model=CICIoT2023Inference(project_dir=ROOT,device='cpu')
    columns=list(model.feature_columns)
    if len(columns)!=39: fail('Feature contract is not 39')
    threshold=float(model.threshold)
    original=model.model.cpu().eval()

    candidates=sorted((ROOT/'results'/'local_generalization'/'research_candidates').glob('*/candidate_mlp_research_only.pt'))
    if not candidates: fail('Research candidate checkpoint not found')
    checkpoint=candidates[-1]
    data=torch.load(checkpoint,map_location='cpu',weights_only=True)
    if not isinstance(data,dict) or data.get('research_only') is not True or data.get('DO_NOT_DEPLOY') is not True:
        fail('Candidate metadata invalid or missing research-only marker')
    original_path=ROOT/'results'/'CICIoT2023'/'MLP'/'best_mlp.pt'
    if data.get('base_model_sha256')!=sha256(original_path):
        fail('Original model checksum changed since fine-tuning')
    if list(data.get('feature_columns',[]))!=columns: fail('Candidate feature schema differs')
    import copy
    candidate=copy.deepcopy(original)
    candidate.load_state_dict(data['model_state_dict'],strict=True)
    candidate.eval()

    collector=get_collector()
    out=ROOT/'results'/'local_generalization'/'fresh_validation'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    manifests=[]
    records=[]
    # Saved PCAPs are separate sessions; all windows from a session stay together.
    for profile in PROFILES:
        print('\n=== '+profile['name']+' ===',flush=True)
        manifest,packets=collector.capture_one(profile)
        if manifest['label']!='BENIGN' or manifest['split']!='evaluation_only':
            fail('Unexpected capture label; refusing scoring')
        if manifest['pcap_sha256']!=sha256(manifest['pcap']): fail('Fresh capture checksum mismatch')
        manifests.append(manifest)
        for k in range(len(packets)//10):
            window=packets[k*10:(k+1)*10]
            prev=None if k==0 else float(packets[k*10-1].time)
            features=extract_ciciot2023_live_features(window,previous_packet_timestamp=prev)
            if set(features)!=set(columns): fail('Extracted feature columns do not match original model')
            records.append({'session_id':manifest['session_id'],'profile':profile['name'],
                            'window_index':k+1,'label':'BENIGN',**features})
        print(f"CAPTURED: packets={len(packets)}, windows={len(packets)//10}",flush=True)
    if len(manifests)!=3 or not records: fail('Incomplete fresh captures')
    df=pd.DataFrame(records)
    Xraw=df[columns].apply(pd.to_numeric,errors='coerce').to_numpy(dtype=np.float64,copy=True)
    if not np.isfinite(Xraw).all(): fail('Non-finite extracted features')
    X=model.scaler.transform(Xraw).astype(np.float32)
    if not np.isfinite(X).all(): fail('Non-finite scaled features')
    p_old,old_flag=score(original,X,threshold)
    p_new,new_flag=score(candidate,X,threshold)
    scores=df[['session_id','profile','window_index','label']].copy()
    scores['original_p_attack']=p_old
    scores['candidate_p_attack']=p_new
    scores['original_pred']=np.where(old_flag,'ATTACK','BENIGN')
    scores['candidate_pred']=np.where(new_flag,'ATTACK','BENIGN')
    scores.to_csv(out/'fresh_benign_windows.csv',index=False)
    sessions=[]
    print('\n========== FRESH BENIGN SESSION COMPARISON ==========')
    for sid,g in scores.groupby('session_id',sort=False):
        a=int(g.original_pred.eq('ATTACK').sum())
        b=int(g.candidate_pred.eq('ATTACK').sum())
        sessions.append({'session_id':sid,'profile':str(g.profile.iloc[0]),'windows':len(g),
                         'original_false_alerts':a,'candidate_false_alerts':b,
                         'original_any_alert':bool(a),'candidate_any_alert':bool(b)})
        print(f'{g.profile.iloc[0]}: original {a}/{len(g)}, candidate {b}/{len(g)} false alerts')
    pd.DataFrame(sessions).to_csv(out/'fresh_benign_sessions.csv',index=False)
    print(f'TOTAL: original {int(old_flag.sum())}/{len(df)} ({old_flag.mean():.1%}), '
          f'candidate {int(new_flag.sum())}/{len(df)} ({new_flag.mean():.1%})')

    # Existing original-domain held-out TEST data were consulted during model
    # development. They are only a RETROSPECTIVE regression check, not an
    # untouched independent attack evaluation or a local attack test.
    arrays=ROOT/'data'/'CICIoT2023'/'processed'
    x_path=arrays/'X_test.npy'; y_path=arrays/'y_test.npy'
    regression={'available':False,'classification':'retrospective_original_domain_only'}
    if x_path.is_file() and y_path.is_file():
        Xte=np.load(x_path,mmap_mode='r',allow_pickle=False)
        yte=np.load(y_path,mmap_mode='r',allow_pickle=False).reshape(-1)
        if Xte.ndim!=2 or Xte.shape[1]!=39 or len(yte)!=len(Xte): fail('Invalid original test arrays')
        # Fixed deterministic sample distinct from random runs but NOT independent.
        rng=np.random.default_rng(20261224)
        ix=[]
        for label in (0,1):
            pool=np.flatnonzero(yte==label)
            if not len(pool): fail('Missing class in original test set')
            ix.append(rng.choice(pool,min(20000,len(pool)),replace=False))
        ix=np.concatenate(ix)
        xx=np.asarray(Xte[ix],dtype=np.float32)
        if not np.isfinite(xx).all(): fail('Non-finite original-domain test input')
        yy=np.asarray(yte[ix],dtype=np.int32)
        _, ob=score(original,xx,threshold)
        _, cb=score(candidate,xx,threshold)
        regression={'available':True,'classification':'RETROSPECTIVE only: previously inspected original heldout domain',
                    'original_benign_false_alert_fraction':float(ob[yy==0].mean()),
                    'candidate_benign_false_alert_fraction':float(cb[yy==0].mean()),
                    'original_attack_recall':float(ob[yy==1].mean()),
                    'candidate_attack_recall':float(cb[yy==1].mean()),
                    'n_benign':int((yy==0).sum()),'n_attack':int((yy==1).sum())}
        print('\n========== OLD-DOMAIN REGRESSION CHECK (NOT INDEPENDENT) ==========')
        print(f"Attack recall: original {regression['original_attack_recall']:.2%}, "
              f"candidate {regression['candidate_attack_recall']:.2%}")
        print(f"Benign FPR: original {regression['original_benign_false_alert_fraction']:.2%}, "
              f"candidate {regression['candidate_benign_false_alert_fraction']:.2%}")

    summary={'candidate_checkpoint':str(checkpoint),'original_checkpoint':str(original_path),
             'threshold_unchanged':threshold,'fresh_benign_sessions':len(sessions),
             'fresh_benign_windows':len(df),'original_false_alert_fraction':float(old_flag.mean()),
             'candidate_false_alert_fraction':float(new_flag.mean()),
             'session_summaries':sessions,'original_domain_regression':regression,
             'limitations':['These newly captured BENIGN sessions were not used for model fitting, but use the same host pair, port and scripted generator family.',
                            'The held-out original dataset has already been inspected in earlier research and is NOT an untouched independent attack test.',
                            'No NEW locally labeled attack sessions were captured. No production performance or adoption claim is supported.',
                            'This fresh validation is now observed: do not tune on it and later claim it is an untouched holdout.'],
             'decision':'RESEARCH ONLY - NOT APPROVED FOR DEPLOYMENT',
             'safety':'DRY_RUN ONLY - existing lab port filtering unchanged'}
    (out/'report.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    (out/'sessions.json').write_text(json.dumps(manifests,indent=2),encoding='utf-8')
    print('\nREPORT:',out/'report.json')
    print('NEXT: independent, authorized locally labeled attack-session evaluation before any adoption decision.')
    print('NO TRAINING OR LIVE MODEL / ENGINE / FIREWALL MODIFICATIONS. DRY_RUN ONLY.')

if __name__=='__main__':
    main()
