"""Read-only shadow comparison of Original and V1 on logged CICIoT2023 live feature windows.

Never controls prevention, never changes model/threshold, never changes capture.
Uses existing outputs/ciciot_live_diagnostics/live_features_*.jsonl only.
The latest file may be from an OLD session; check its timestamp before interpreting.
"""
from __future__ import annotations
import argparse
import copy
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def records_from_file(path: Path):
    """Read regular JSONL, with compatibility for old files containing literal \\n."""
    s = path.read_text(encoding='utf-8-sig').replace('}\\n{', '}\n{')
    result = []
    for number, line in enumerate(s.splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f'Invalid JSON at {path.name}:{number}: {exc}') from exc
        if not isinstance(value, dict) or not isinstance(value.get('features'), dict):
            continue
        result.append(value)
    return result


def probs(model, values):
    model.eval()
    with torch.inference_mode():
        arr = torch.from_numpy(values)
        logits = model(arr).reshape(-1)
        return torch.sigmoid(logits).cpu().numpy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--all', action='store_true', help='Score all saved live diagnostics, instead of most recent file')
    args = parser.parse_args()
    root = Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file():
        parser.error('Run from your NIDPS project root')
    diag = root/'outputs/ciciot_live_diagnostics'
    paths = sorted(diag.glob('live_features_*.jsonl'), key=lambda p: p.stat().st_mtime)
    if not paths:
        parser.error('No existing live diagnostic windows. No new capture is started.')
    selected = paths if args.all else paths[-1:]
    sys.path.insert(0, str(root/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    infer = CICIoT2023Inference(project_dir=root, device='cpu')
    cols = list(infer.feature_columns)
    if len(cols) != 39:
        raise RuntimeError('Expected 39 features')
    threshold = float(infer.threshold)
    original_path = root/'results/CICIoT2023/MLP/best_mlp.pt'
    research = root/'results/local_generalization/research_candidates'
    matches = sorted(research.glob('*/candidate_mlp_research_only.pt'))
    if not matches:
        raise RuntimeError('V1 candidate checkpoint not found')
    candidate_path = matches[-1]
    c = torch.load(candidate_path, map_location='cpu', weights_only=True)
    if c.get('research_only') is not True or c.get('DO_NOT_DEPLOY') is not True:
        raise RuntimeError('V1 checkpoint lacks research-only safety flags')
    if c.get('base_model_sha256') != sha256(original_path):
        raise RuntimeError('V1 checkpoint was trained from a different original model')
    if list(c.get('feature_columns', [])) != cols:
        raise RuntimeError('V1 feature order mismatch')
    original = infer.model.cpu().eval()
    candidate = copy.deepcopy(original)
    candidate.load_state_dict(c['model_state_dict'], strict=True)
    candidate.eval()
    scored = []
    for path in selected:
        records = records_from_file(path)
        for i, rec in enumerate(records, 1):
            raw = pd.DataFrame([rec['features']], columns=cols)
            if raw.isna().any().any():
                raise RuntimeError(f'Missing features: {path.name} window {i}')
            x = raw.apply(pd.to_numeric, errors='raise').to_numpy(dtype=np.float64, copy=True)
            if not np.isfinite(x).all():
                raise RuntimeError(f'Non-finite features in {path.name}, window {i}')
            x = infer.scaler.transform(x).astype(np.float32)
            a = float(probs(original, x)[0])
            b = float(probs(candidate, x)[0])
            scored.append({
                'diagnostic_file': path.name,
                'diagnostic_mtime': datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
                'window_index_in_file': i,
                'original_probability': a,
                'v1_probability': b,
                'original_label': 'ATTACK' if a >= threshold else 'BENIGN',
                'v1_label': 'ATTACK' if b >= threshold else 'BENIGN',
                'disagree': int((a >= threshold) != (b >= threshold)),
            })
    if not scored:
        parser.error('Selected diagnostic file contains no feature windows')
    output = root/'results/local_generalization/shadow_review'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output.mkdir(parents=True, exist_ok=False)
    out_csv = output/'paired_live_window_scores.csv'
    with out_csv.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(scored[0]))
        writer.writeheader()
        writer.writerows(scored)
    manifest = {
        'purpose': 'research-only shadow comparison on previously captured live feature windows',
        'cannot_infer_ground_truth': True,
        'no_model_or_threshold_changes': True,
        'no_engine_or_firewall_changes': True,
        'threshold': threshold,
        'original_sha256': sha256(original_path),
        'candidate_v1_sha256': sha256(candidate_path),
        'source_files': [{'path': str(p), 'sha256': sha256(p)} for p in selected],
    }
    (output/'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print('========== ORIGINAL vs V1: SAVED LIVE WINDOWS ==========')
    print('SOURCE:', ', '.join(p.name for p in selected))
    print('NOTE: These may be OLD sessions, and have no verified ground-truth labels.')
    print('THRESHOLD:', threshold)
    for r in scored[-25:]:
        print(f"{r['diagnostic_file']} #{r['window_index_in_file']}: "
              f"Original {r['original_probability']:.6f} {r['original_label']} | "
              f"V1 {r['v1_probability']:.6f} {r['v1_label']}")
    print('WINDOWS:', len(scored), '| DISAGREEMENTS:', sum(r['disagree'] for r in scored))
    print('REPORT:', out_csv)
    print('RESEARCH-ONLY. NO NEW CAPTURE, TRAINING, LIVE MODEL OR FIREWALL CHANGES. DRY_RUN ONLY.')


if __name__ == '__main__':
    main()
