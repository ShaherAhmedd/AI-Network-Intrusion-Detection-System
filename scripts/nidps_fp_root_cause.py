"""Read-only investigation: which live features most influence false ATTACK alerts?

Uses one explicitly named known-benign lab session (default 26620) and the
original CICIoT2023 MLP. Compares feature scales against a benign reference CSV,
then runs one-feature-at-a-time counterfactual substitutions to benign medians.
Substitution is diagnostic only: it may create unrealistic feature combinations.
No model, threshold, capture, dashboard, or firewall changes.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import pandas as pd
import torch


def die(message):
    raise SystemExit('ERROR: ' + message)


def fingerprint(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda: f.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()


def norm(text):
    return str(text).lower().replace('-', '').replace('_', '').replace(' ', '')


def load_jsonl(p):
    raw = p.read_text(encoding='utf-8-sig').replace('}\\n{', '}\n{')
    out = []
    for i, s in enumerate(raw.splitlines(), 1):
        if not s.strip():
            continue
        try:
            obj = json.loads(s)
        except ValueError as e:
            die(f'{p.name} line {i}: {e}')
        if isinstance(obj, dict) and isinstance(obj.get('features'), dict):
            out.append(obj['features'])
    return out


def predict(model, z):
    model.eval()
    with torch.inference_mode():
        return torch.sigmoid(model(torch.from_numpy(np.asarray(z, dtype=np.float32))).reshape(-1)).cpu().numpy()


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('--pid', default='26620', help='Explicitly known benign HTTP session id')
    arg.add_argument('--reference-rows', type=int, default=5000)
    opts = arg.parse_args()
    if not opts.pid.isdigit() or opts.reference_rows < 100:
        die('Provide numeric --pid and --reference-rows >= 100')
    root = Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file():
        die('Run from D:\\AI INTRUSION SYSTEM')
    source = root/f'outputs/ciciot_live_diagnostics/live_features_{opts.pid}.jsonl'
    if not source.is_file():
        die(f'No saved live features: {source}')
    rawroots = [root/'DATA/CICIoT2023/raw', root/'data/CICIoT2023/raw']
    rawroot = next((p for p in rawroots if p.is_dir()), None)
    if rawroot is None:
        die('Original CICIoT2023 raw CSV folder absent; no reference can be computed')
    allcsv = list(rawroot.rglob('*.csv'))
    benign = next((p for p in allcsv if norm(p.parent.name) in {'benign','benigntraffic'} or norm(p.stem).startswith(('benigntraffic','benign'))), None)
    if benign is None:
        die('Benign reference CSV not found under DATA/CICIoT2023/raw')
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    sys.path.insert(0, str(root/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    inference = CICIoT2023Inference(project_dir=root, device='cpu')
    cols = list(inference.feature_columns)
    if len(cols) != 39:
        die('Expected original 39 feature contract')
    records = load_jsonl(source)
    if not records:
        die('No feature windows in saved session')
    missing = [(i + 1, [c for c in cols if c not in r]) for i, r in enumerate(records)]
    if any(x[1] for x in missing):
        die(f'Missing feature columns: {next(x for x in missing if x[1])}')
    live = pd.DataFrame(records)[cols].apply(pd.to_numeric, errors='raise').to_numpy(dtype=np.float64)
    benign_df = pd.read_csv(benign, usecols=cols, nrows=opts.reference_rows, low_memory=False)
    reference = benign_df[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64)
    reference = reference[np.isfinite(reference).all(axis=1)]
    if len(reference) < 100 or not np.isfinite(live).all():
        die('Too few finite reference rows or nonfinite live features')
    z_live = inference.scaler.transform(live).astype(np.float32)
    z_ref = inference.scaler.transform(reference).astype(np.float32)
    if not np.isfinite(z_live).all() or not np.isfinite(z_ref).all():
        die('Nonfinite standardized features')
    model = inference.model.cpu().eval()
    base = predict(model, z_live)
    threshold = float(inference.threshold)
    ref_median = np.median(z_ref, axis=0)
    ref_q1, ref_q3 = np.quantile(z_ref, [0.25, 0.75], axis=0)
    rows = []
    for j, feature in enumerate(cols):
        changed = z_live.copy()
        changed[:, j] = ref_median[j]
        changed_prob = predict(model, changed)
        reduction = base - changed_prob
        abnormal = np.median(np.abs(z_live[:, j] - ref_median[j])) / max(float(ref_q3[j] - ref_q1[j]), 1e-5)
        rows.append({
            'feature': feature,
            'median_live_scaled': round(float(np.median(z_live[:, j])), 6),
            'median_benign_reference_scaled': round(float(ref_median[j]), 6),
            'reference_IQR_scaled': round(float(ref_q3[j] - ref_q1[j]), 6),
            'normalized_median_difference': round(float(abnormal), 4),
            'mean_probability_change_when_replaced': round(float(np.mean(reduction)), 6),
            'original_flagged_windows': int((base >= threshold).sum()),
            'counterfactual_flagged_windows': int((changed_prob >= threshold).sum()),
        })
    rows.sort(key=lambda r: r['mean_probability_change_when_replaced'], reverse=True)
    output = root/'results/local_generalization/fp_root_cause'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output.mkdir(parents=True, exist_ok=False)
    with (output/'feature_diagnostics.csv').open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader(); w.writerows(rows)
    meta = {
        'purpose': 'Exploratory false-positive root-cause analysis only',
        'known_benign_label': 'User-initiated normal HTTP lab scenario; not externally verified',
        'source_file': str(source), 'source_sha256': fingerprint(source),
        'reference_file': str(benign), 'reference_rows_used': len(reference),
        'window_count': len(live), 'original_threshold': threshold,
        'original_probabilities': [round(float(v), 8) for v in base],
        'original_flagged_count': int((base >= threshold).sum()),
        'warning': 'Counterfactual single-feature substitution can break correlations and does NOT establish causality or safe production correction. Reference may overlap training.',
        'changes': 'NONE to models, thresholds, network, dashboard, detection engine, firewall',
    }
    (output/'manifest.json').write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'BENIGN_HTTP_SESSION={opts.pid} | WINDOWS={len(base)} | ORIGINAL_ATTACK={int((base >= threshold).sum())}/{len(base)}')
    print(f'BENIGN_REFERENCE_ROWS={len(reference)} | THRESHOLD={threshold:.6f}')
    print('\nTOP FEATURES THAT INCREASE ORIGINAL ATTACK SCORE (ONE-AT-A-TIME EXPLORATION)')
    print('feature | avg_probability_drop | flagged_after_swap | benign_distribution_shift')
    for row in rows[:12]:
        print(f"{row['feature']} | {row['mean_probability_change_when_replaced']:+.4f} | {row['counterfactual_flagged_windows']}/{len(base)} | {row['normalized_median_difference']:.2f}")
    print('\nNOTE: Negative probability drop means the substitution made scores HIGHER.')
    print('NOTE: This is NOT a validated fix. Do NOT modify live features, threshold, or firewall based on this alone.')
    print('REPORT:', output/'feature_diagnostics.csv')
    print('READ ONLY / DRY_RUN / NO LIVE CHANGES')

if __name__ == '__main__':
    main()
