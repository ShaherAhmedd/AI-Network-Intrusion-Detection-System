"""NIDPS research-only attack-type regression; no traffic, training, firewall or engine writes.

Reads available CICIoT2023 raw CSV feature rows by class, uses unchanged scaler,
threshold, and original + research-candidate MLP. Retrospective domain diagnostic only.
Run from the project root: .\\.venv\\Scripts\\python.exe .\\scripts\\nidps_attack_type_regression.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
MAX_PER_CLASS = 5000
BATCH = 2048
# All matching paths are confined to the dataset's raw directory.
CLASSES = {
    'Benign': ('Benign', 'BenignTraffic'),
    'DDoS_SYN_Flood': ('DDoS-SYN_Flood', 'DDoS_SYN_Flood'),
    'DoS_SYN_Flood': ('DoS-SYN_Flood', 'DoS_SYN_Flood'),
    'Recon_PortScan': ('Recon-PortScan', 'Recon_PortScan', 'PortScan'),
    'DNS_Spoofing': ('DNS_Spoofing', 'DNS-Spoofing'),
}


def fail(message):
    raise SystemExit('ERROR: ' + message)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def get_raw_root():
    for root in (ROOT/'data'/'CICIoT2023'/'raw', ROOT/'DATA'/'CICIoT2023'/'raw'):
        if root.is_dir():
            return root
    fail('Cannot locate data/CICIoT2023/raw; no changes made.')


def get_csv(root: Path, aliases: tuple[str, ...]):
    files = sorted(p for p in root.rglob('*.csv') if p.is_file())
    for alias in aliases:
        token = alias.lower().replace('-', '').replace('_', '')
        matches = [p for p in files if (p.parent.name.lower().replace('-', '').replace('_', '') == token or p.name.lower().replace('-', '').replace('_', '').startswith(token))]
        if matches:
            return matches[0]
    return None


def predict(model, data, threshold):
    model.eval()
    outputs = []
    with torch.inference_mode():
        for start in range(0, len(data), BATCH):
            x = torch.from_numpy(np.asarray(data[start:start+BATCH], dtype=np.float32))
            outputs.append(torch.sigmoid(model(x).reshape(-1)).cpu().numpy())
    result = np.concatenate(outputs).astype(np.float64)
    return result, result >= threshold


def main():
    print('NIDPS ATTACK-TYPE REGRESSION — RETROSPECTIVE, READ ONLY')
    print('NO CAPTURE, TRAINING, THRESHOLD, MODEL, ENGINE OR FIREWALL CHANGES. DRY_RUN ONLY.')
    torch.set_num_threads(min(4, torch.get_num_threads()))
    sys.path.insert(0, str(ROOT/'src'))
    try:
        from ciciot2023_inference import CICIoT2023Inference
    except ImportError as exc:
        fail(f'Inference module unavailable: {exc}')
    inf = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    features = list(inf.feature_columns)
    if len(features) != 39:
        fail('Feature count differs from expected 39.')
    threshold = float(inf.threshold)
    original = inf.model.cpu().eval()
    model_file = ROOT/'results'/'CICIoT2023'/'MLP'/'best_mlp.pt'
    candidates = sorted((ROOT/'results'/'local_generalization'/'research_candidates').glob('*/candidate_mlp_research_only.pt'))
    if not candidates:
        fail('No research candidate checkpoint found.')
    candidate_file = candidates[-1]
    meta = torch.load(candidate_file, map_location='cpu', weights_only=True)
    if not isinstance(meta, dict) or meta.get('research_only') is not True or meta.get('DO_NOT_DEPLOY') is not True:
        fail('Candidate research-only safety markers missing.')
    if meta.get('base_model_sha256') != digest(model_file):
        fail('Original model has changed since candidate creation.')
    if list(meta.get('feature_columns', [])) != features:
        fail('Feature ordering differs between models.')
    candidate = copy.deepcopy(original)
    candidate.load_state_dict(meta['model_state_dict'], strict=True)
    candidate.eval()

    raw_root = get_raw_root()
    results = []
    for label, aliases in CLASSES.items():
        path = get_csv(raw_root, aliases)
        if path is None:
            print(f'SKIP {label}: no matching raw CSV in {raw_root}')
            continue
        try:
            frame = pd.read_csv(path, usecols=features, nrows=MAX_PER_CLASS, low_memory=False)
        except (ValueError, OSError, pd.errors.ParserError) as exc:
            print(f'SKIP {label}: failed to read required features ({exc})')
            continue
        if len(frame) == 0:
            print(f'SKIP {label}: empty CSV')
            continue
        raw = frame[features].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
        # Match the established inference preprocessing; drop unparseable rows instead of inventing labels/values.
        valid = np.isfinite(raw).all(axis=1)
        removed = int((~valid).sum())
        raw = raw[valid]
        if len(raw) == 0:
            print(f'SKIP {label}: no finite rows')
            continue
        scaled = inf.scaler.transform(raw).astype(np.float32)
        if not np.isfinite(scaled).all():
            fail(f'Non-finite scaled data for {label}')
        p_old, f_old = predict(original, scaled, threshold)
        p_new, f_new = predict(candidate, scaled, threshold)
        results.append({
            'class': label,
            'n': len(scaled),
            'original_attack_fraction': float(f_old.mean()),
            'candidate_attack_fraction': float(f_new.mean()),
            'difference_percentage_points': float((f_new.mean()-f_old.mean())*100),
            'original_median_attack_probability': float(np.median(p_old)),
            'candidate_median_attack_probability': float(np.median(p_new)),
            'invalid_rows_skipped': removed,
            'raw_csv': str(path),
        })
        name = 'FPR' if label == 'Benign' else 'Recall on class'
        print(f'{label}: n={len(scaled)} | {name}: original {f_old.mean():.2%} | candidate {f_new.mean():.2%} | delta {(f_new.mean()-f_old.mean())*100:+.2f} pp')
    if not results:
        fail('No compatible CSV data found; no outputs saved.')
    output = ROOT/'results'/'local_generalization'/'attack_type_regression'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output.mkdir(parents=True, exist_ok=False)
    pd.DataFrame(results).to_csv(output/'per_class_scores.csv', index=False)
    report = {
        'purpose': 'RETROSPECTIVE class-wise comparison only; raw dataset may overlap training and is not an independent holdout',
        'max_rows_per_class': MAX_PER_CLASS,
        'raw_root': str(raw_root),
        'candidate_checkpoint': str(candidate_file),
        'candidate_sha256': digest(candidate_file),
        'original_checkpoint_sha256': digest(model_file),
        'threshold_unchanged': threshold,
        'class_metrics': results,
        'caveats': [
            'Raw CSV rows may be in training data: do not claim independent validation.',
            'Only found and compatible class CSVs were evaluated.',
            'Per-class support is restricted to the first 5000 rows per file, not a random sample.',
            'PortScan in local lab was evaluated separately and does not establish performance on other attacks.',
            'Candidate must remain research-only; experimental prevention stays DRY_RUN.'
        ]
    }
    (output/'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('REPORT:', output)
    print('NO TRAINING OR DEPLOYMENT. DRY_RUN ONLY.')


if __name__ == '__main__':
    main()
