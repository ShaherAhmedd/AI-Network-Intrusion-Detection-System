"""Read-only check of HTTPS/protocol confounding in original CICIoT2023 MLP.

Scores raw, labeled CSV records without modifying any input. Uses the deployed
original inference pipeline and its existing training-time scaler and threshold.
The raw data may overlap training; numbers are diagnostics, not held-out metrics.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
import numpy as np
import pandas as pd
import torch


def die(msg):
    raise SystemExit('ERROR: '+msg)


def label_name(p):
    return (p.parent.name + '/' + p.stem).lower().replace('-', '').replace('_','').replace(' ', '')


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--pid', default='26620')
    p.add_argument('--rows',type=int,default=12000,help='Max raw rows loaded per selected CSV')
    a=p.parse_args()
    if a.rows<100: die('--rows must be >=100')
    root=Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file(): die('Run from project root')
    sys.path.insert(0,str(root/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    engine=CICIoT2023Inference(project_dir=root,device='cpu')
    cols=list(engine.feature_columns)
    rawroot=next((v for v in [root/'DATA/CICIoT2023/raw',root/'data/CICIoT2023/raw'] if v.is_dir()),None)
    if rawroot is None: die('raw CICIoT2023 CSV directory not found')
    csvs=sorted(rawroot.rglob('*.csv'))
    chosen={}
    terms={'BENIGN':('benigntraffic','benign'), 'RECON_PORTSCAN':('reconportscan','portscan'), 'DNS_SPOOFING':('dnsspoofing',)}
    for group,patterns in terms.items():
        chosen[group]=next((f for f in csvs if any(term in label_name(f) for term in patterns)),None)
    if not chosen['BENIGN']: die('No raw benign CSV found')
    model=engine.model.cpu().eval()
    threshold=float(engine.threshold)
    torch.set_num_threads(min(torch.get_num_threads(),4))

    def score(x):
        z=engine.scaler.transform(x).astype(np.float32)
        with torch.inference_mode():
            return torch.sigmoid(model(torch.as_tensor(z))).reshape(-1).cpu().numpy()

    print('CICIoT2023 PROTOCOL BIAS CHECK | READ ONLY')
    print('THRESHOLD=',f'{threshold:.6f}','| RAW ROWS PER CATEGORY LIMIT=',a.rows)
    print('NOTE: raw sample may include training rows. Not held-out validation.')
    for group,f in chosen.items():
        if f is None:
            print(group,'FILE NOT FOUND');continue
        try:
            d=pd.read_csv(f,usecols=cols,nrows=a.rows,low_memory=False)
        except Exception as e:
            print(group,'READ ERROR',type(e).__name__,str(e)[:180]);continue
        for c in cols: d[c]=pd.to_numeric(d[c], errors='coerce')
        d=d.replace([np.inf,-np.inf],np.nan).dropna(subset=cols)
        if d.empty:
            print(group,'NO FINITE ROWS');continue
        pred=score(d[cols].to_numpy(dtype=np.float64))
        print(f'\n{group} | source={f.name} | N={len(d)}')
        for title,sel in [('ALL',np.ones(len(d),dtype=bool)),('HTTPS=0',np.isclose(d['HTTPS'].to_numpy(),0)),('HTTPS>0',d['HTTPS'].to_numpy()>0),('TCP>0',d['TCP'].to_numpy()>0),('UDP>0',d['UDP'].to_numpy()>0)]:
            if not np.any(sel): print(f' {title:10s} n=0');continue
            v=pred[sel]
            print(f' {title:10s} n={len(v):6d} flagged={int((v>=threshold).sum()):6d} rate={100*np.mean(v>=threshold):6.2f}% mean_score={np.mean(v):.4f}')
    f=root/f'outputs/ciciot_live_diagnostics/live_features_{a.pid}.jsonl'
    if f.exists():
        import json
        v=[]
        for line in f.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip():continue
            obj=json.loads(line)
            if isinstance(obj,dict) and isinstance(obj.get('features'),dict):v.append(obj['features'])
        if v:
            d=pd.DataFrame(v)
            for c in cols:d[c]=pd.to_numeric(d[c],errors='coerce')
            d=d.replace([np.inf,-np.inf],np.nan).dropna(subset=cols)
            if not d.empty:
                pr=score(d[cols].to_numpy(dtype=np.float64))
                print(f'\nLIVE HTTP SESSION {a.pid} | N={len(d)} | attack_predictions={(pr>=threshold).sum()} | HTTPS unique={sorted(d.HTTPS.unique().tolist())} | syn_flag_number median={d.syn_flag_number.median():.4f}')
    print('\nDIAGNOSTIC ONLY; no pipeline, model, threshold or firewall modifications. DRY_RUN only.')

if __name__=='__main__': main()
