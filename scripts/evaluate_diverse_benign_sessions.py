"""Read-only baseline evaluation of collected, evaluation-only NIDPS lab sessions.

Run from NIDPS project root using .venv. Uses saved CSV; never starts VMs,
network traffic, training, threshold tuning, or prevention. Reads newest batch
unless a batch folder is passed on the command line.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
SRC = ROOT / 'outputs' / 'local_benign_sessions'


def main() -> int:
    if not (ROOT / 'src' / 'ciciot2023_inference.py').exists():
        raise SystemExit('Run this from D:\\AI INTRUSION SYSTEM')
    if len(sys.argv) > 1:
        batch = Path(sys.argv[1]).resolve()
    else:
        options = sorted(
            (p for p in SRC.glob('batch_*')
             if (p/'sessions.json').is_file() and (p/'benign_windows_evaluation_only.csv').is_file()),
            key=lambda p: p.name,
        )
        if not options:
            raise SystemExit(f'No completed evaluation batches under {SRC}')
        batch = options[-1]
    if not batch.is_dir() or not (batch/'sessions.json').is_file():
        raise SystemExit(f'Batch folder invalid: {batch}')
    manifest = json.loads((batch/'sessions.json').read_text(encoding='utf-8'))
    if not isinstance(manifest, list) or not manifest:
        raise SystemExit('Invalid session manifest')
    expected = {}
    for entry in manifest:
        sid = str(entry.get('session_id', ''))
        if not sid or sid in expected:
            raise SystemExit('Empty or repeated session ID')
        if entry.get('label') != 'BENIGN' or entry.get('split') != 'evaluation_only':
            raise SystemExit(f'Unexpected label/split for {sid}; refusing evaluation')
        pcap = Path(entry['pcap'])
        if not pcap.is_file():
            raise SystemExit(f'Missing PCAP for {sid}: {pcap}')
        actual = hashlib.sha256(pcap.read_bytes()).hexdigest()
        if actual.lower() != entry['pcap_sha256'].lower():
            raise SystemExit(f'PCAP checksum mismatch for {sid}')
        expected[sid] = entry

    data = pd.read_csv(batch/'benign_windows_evaluation_only.csv')
    if data.empty:
        raise SystemExit('No windows in CSV')
    mandatory = {'session_id','pcap_sha256','window_index','label','split','profile'}
    if missing := mandatory-set(data.columns):
        raise SystemExit(f'Missing CSV fields: {sorted(missing)}')
    if not data.label.eq('BENIGN').all() or not data.split.eq('evaluation_only').all():
        raise SystemExit('Unexpected label/split in CSV; refusing evaluation')
    if set(data.session_id.astype(str)) != set(expected):
        raise SystemExit('Session IDs in CSV do not match manifest')
    for sid, group in data.groupby('session_id'):
        entry = expected[str(sid)]
        if len(group) != int(entry['windows_of_10']):
            raise SystemExit(f'Wrong window count for {sid}')
        if group['pcap_sha256'].nunique()!=1 or str(group['pcap_sha256'].iloc[0]) != entry['pcap_sha256']:
            raise SystemExit(f'PCAP hash mismatch in CSV for {sid}')
        if group['profile'].nunique()!=1 or str(group['profile'].iloc[0]) != entry['profile']['name']:
            raise SystemExit(f'Profile mismatch in CSV for {sid}')
        if sorted(group.window_index.astype(int).tolist()) != list(range(1, len(group)+1)):
            raise SystemExit(f'Window indices invalid for {sid}')

    sys.path.insert(0,str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    model = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    columns = list(model.feature_columns)
    if len(columns)!=39 or (missing := set(columns)-set(data.columns)):
        raise SystemExit(f'Feature schema mismatch: {sorted(missing) if len(columns)==39 else len(columns)}')
    x = data[columns].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64,copy=True)
    if not np.isfinite(x).all():
        raise SystemExit('Non-finite features; refusing silent imputation')
    scaled = model.scaler.transform(x).astype(np.float32)
    if not np.isfinite(scaled).all():
        raise SystemExit('Non-finite scaled features')
    with torch.inference_mode():
        logits=model.model(torch.from_numpy(scaled).to(model.device)).reshape(-1)
        scores=torch.sigmoid(logits).cpu().numpy().astype(float)
    threshold=float(model.threshold)
    flags=scores>=threshold
    rows=data[['session_id','profile','window_index','label','split','pcap_sha256']].copy()
    rows['attack_probability']=scores
    rows['prediction']=np.where(flags,'ATTACK','BENIGN')
    sessions=[]
    for sid, frame in rows.groupby('session_id',sort=True):
        fp=int(frame.prediction.eq('ATTACK').sum()); n=len(frame)
        sessions.append({'session_id':sid,'profile':str(frame.profile.iloc[0]),
                         'windows':n,'false_positive_windows':fp,
                         'window_fp_fraction':fp/n,'any_false_alert':bool(fp),
                         'median_p_attack':float(frame.attack_probability.median()),
                         'min_p_attack':float(frame.attack_probability.min()),
                         'max_p_attack':float(frame.attack_probability.max())})
    out=ROOT/'results'/'local_generalization'/'diverse_baseline'/batch.name
    out.mkdir(parents=True,exist_ok=True)
    rows.to_csv(out/'window_scores.csv',index=False)
    pd.DataFrame(sessions).to_csv(out/'session_scores.csv',index=False)
    summary={'generated_utc':datetime.now(timezone.utc).isoformat(),
             'source_batch':str(batch), 'threshold':threshold,
             'sessions':len(sessions),'windows':len(rows),
             'false_positive_windows':int(flags.sum()),
             'window_fp_fraction':float(flags.mean()),
             'sessions_with_any_false_alert':sum(bool(s['any_false_alert']) for s in sessions),
             'evaluation_only':True,
             'caution':'3 scripted profiles from same host pair and port; correlated windows. Not independent production FPR or attack recall.',
             'prevention':'DRY_RUN ONLY'}
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print('========== DIVERSE BENIGN BASELINE (READ ONLY) ==========')
    print('Batch:',batch)
    print(f'Threshold: {threshold:.9f}')
    print(f'False-positive windows: {int(flags.sum())}/{len(rows)} ({flags.mean():.1%})')
    print(f'Sessions with false alerts: {summary["sessions_with_any_false_alert"]}/{len(sessions)}')
    for s in sessions:
        print(f'  {s["profile"]}: {s["false_positive_windows"]}/{s["windows"]} ATTACK, median P={s["median_p_attack"]:.6f}')
    print('Reports:',out)
    print('CAUTION: Same hosts and port, scripted traffic; these are evaluation-only correlated captures.')
    print('NO TRAINING, NO NETWORK, NO MODEL/ENGINE/FIREWALL CHANGES. DRY_RUN ONLY.')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
