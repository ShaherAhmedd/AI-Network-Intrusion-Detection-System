"""NIDPS: READ-ONLY disagreement and safety-gate study for Original vs V1.

Uses stored paired lab scores and retrospective raw CSVs. This is NOT a new
independent evaluation or deployment policy. Does not modify deployed code,
checkpoints, thresholds, capture setup, or firewall.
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
RESEARCH = ROOT / 'results/local_generalization/research_candidates'
PROFILES = {
    'Benign': ('Benign', 'BenignTraffic'),
    'DDoS_SYN_Flood': ('DDoS-SYN_Flood', 'DDoS_SYN_Flood'),
    'DoS_SYN_Flood': ('DoS-SYN_Flood', 'DoS_SYN_Flood'),
    'Recon_PortScan': ('Recon-PortScan', 'Recon_PortScan', 'PortScan'),
    'DNS_Spoofing': ('DNS_Spoofing', 'DNS-Spoofing'),
}
POLICIES = {
    'Original': lambda o, v, t: o >= t,
    'V1': lambda o, v, t: v >= t,
    # Fixed *illustrative* disagreement guardrails, not chosen by fitting tests.
    'Guard_A': lambda o, v, t: (v >= t) | ((o >= .99) & (v >= .20)),
    'Guard_B': lambda o, v, t: (v >= t) | ((o >= .95) & (v >= .35)),
    'Guard_C': lambda o, v, t: (v >= t) | ((o >= .90) & (v >= .40)),
    'Either_flags': lambda o, v, t: (o >= t) | (v >= t),
}


def require(cond, msg):
    if not cond:
        raise SystemExit('ERROR: ' + msg)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def norm(text):
    return str(text).lower().replace('-', '').replace('_', '')


def locate_csv(root, aliases):
    files = sorted(root.rglob('*.csv'))
    for alias in aliases:
        for f in files:
            if norm(f.parent.name) == norm(alias) or norm(f.stem).startswith(norm(alias)):
                return f
    return None


def probabilities(model, x):
    outputs = []
    model.eval()
    with torch.inference_mode():
        for i in range(0, len(x), 2048):
            z = torch.from_numpy(x[i:i+2048])
            outputs.append(torch.sigmoid(model(z).reshape(-1)).cpu().numpy())
    return np.concatenate(outputs)


def summarize(scores, source, profile, label, threshold):
    o = scores['Original_p'].to_numpy(dtype=float)
    v = scores['V1_p'].to_numpy(dtype=float)
    require(np.isfinite(o).all() and np.isfinite(v).all(), 'non-finite model probabilities')
    require(np.all((0 <= o) & (o <= 1)) and np.all((0 <= v) & (v <= 1)), 'probabilities out of range')
    rows = []
    for name, fn in POLICIES.items():
        pred = fn(o, v, threshold)
        rows.append({'source': source, 'profile': profile, 'actual_label': label,
                     'policy': name, 'n_windows': len(pred),
                     'flagged': int(pred.sum()), 'flagged_fraction': float(pred.mean())})
    return rows


def main():
    print('NIDPS ORIGINAL/V1 DISAGREEMENT STUDY — READ ONLY')
    print('No network, training, model, engine, dashboard, threshold or firewall changes. DRY_RUN ONLY.')
    require((ROOT/'src/ciciot2023_inference.py').is_file(), 'run from D:\\AI INTRUSION SYSTEM')
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    sys.path.insert(0, str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    infer = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    cols = list(infer.feature_columns)
    require(len(cols) == 39, '39 feature contract required')
    threshold = float(infer.threshold)
    base = ROOT/'results/CICIoT2023/MLP/best_mlp.pt'
    require(base.is_file(), 'original checkpoint missing')
    v1_matches = sorted(RESEARCH.glob('*/candidate_mlp_research_only.pt'))
    require(bool(v1_matches), 'V1 checkpoint missing')
    v1_path = v1_matches[-1]
    checkpoint = torch.load(v1_path, map_location='cpu', weights_only=True)
    require(checkpoint.get('research_only') is True and checkpoint.get('DO_NOT_DEPLOY') is True,
            'V1 research safety metadata missing')
    require(checkpoint.get('base_model_sha256') == sha(base), 'V1 base checkpoint hash mismatch')
    require(list(checkpoint.get('feature_columns', [])) == cols, 'V1 feature order mismatch')
    original = infer.model.cpu().eval()
    v1 = copy.deepcopy(original)
    v1.load_state_dict(checkpoint['model_state_dict'], strict=True)
    v1.eval()

    paths = sorted((ROOT/'results/local_generalization/new_session_gate').glob('*/paired_window_scores.csv'))
    require(bool(paths), 'new-session paired_window_scores.csv not found')
    lab_file = paths[-1]
    lab = pd.read_csv(lab_file)
    required = {'session_id', 'label', 'Original_p', 'V1_p'}
    require(required <= set(lab.columns), f'paired scores missing columns: {required-set(lab.columns)}')
    out_rows = []
    for sid, part in lab.groupby('session_id', sort=False):
        label = str(part['label'].iloc[0]).upper()
        require(label in {'BENIGN', 'ATTACK'} and part['label'].nunique() == 1, 'invalid session label')
        out_rows += summarize(part, 'RECENT_LAB_ALREADY_OBSERVED', str(sid), label, threshold)

    raw_root = next((p for p in [ROOT/'DATA/CICIoT2023/raw', ROOT/'data/CICIoT2023/raw'] if p.is_dir()), None)
    require(raw_root is not None, 'CICIoT2023 raw CSV directory missing')
    raw_files = {}
    for name, aliases in PROFILES.items():
        file = locate_csv(raw_root, aliases)
        if file is None:
            print('SKIP raw profile:', name, '(file unavailable)')
            continue
        raw_files[name] = {'path': str(file), 'note': 'first 5000 rows read; full file not hashed'}
        data = pd.read_csv(file, usecols=cols, nrows=5000, low_memory=False)
        arr = data[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
        arr = arr[np.isfinite(arr).all(axis=1)]
        if not len(arr):
            print('SKIP raw profile:', name, '(no finite rows)')
            continue
        x = infer.scaler.transform(arr).astype(np.float32)
        require(np.isfinite(x).all(), 'non-finite scaled features in '+name)
        scores = pd.DataFrame({'Original_p': probabilities(original, x), 'V1_p': probabilities(v1, x)})
        out_rows += summarize(scores, 'RETROSPECTIVE_RAW_CSV', name,
                              'BENIGN' if name=='Benign' else 'ATTACK', threshold)

    table = pd.DataFrame(out_rows)
    out = ROOT/'results/local_generalization/disagreement_study'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out.mkdir(parents=True, exist_ok=False)
    table.to_csv(out/'policy_metrics.csv', index=False)
    print('\nATTACK-FLAGGED FRACTION (BENIGN=FALSE ALERT; ATTACK=RECALL)')
    pivot = table.pivot_table(index=['source','profile','actual_label'], columns='policy', values='flagged_fraction')
    order = [x for x in POLICIES if x in pivot.columns]
    print(pivot[order].to_string(float_format=lambda x: f'{x*100:.1f}%'))
    print('\nNOTE: Guard_A/B/C are ILLUSTRATIVE policy trade-offs only; NOT calibrated or approved for deployment.')
    print('Lab sessions share host, port, and traffic family. Raw CSVs may overlap model training.')
    print('A favorable retrospective row is NOT independent validation. No policy or checkpoint is deployed.')
    manifest = {
        'purpose': 'research-only score disagreement sensitivity',
        'model_sha256': {'Original': sha(base), 'V1': sha(v1_path)},
        'model_paths': {'Original': str(base), 'V1': str(v1_path)},
        'source_paired_scores': {'path': str(lab_file), 'sha256': sha(lab_file)},
        'raw_sources': raw_files,
        'threshold_unchanged': threshold,
        'policy_formulas': {
            'Guard_A': 'V1>=threshold OR (Original>=0.99 AND V1>=0.20)',
            'Guard_B': 'V1>=threshold OR (Original>=0.95 AND V1>=0.35)',
            'Guard_C': 'V1>=threshold OR (Original>=0.90 AND V1>=0.40)',
            'Either_flags': 'Original>=threshold OR V1>=threshold',
        },
        'limitations': [
            'Retrospective and previously observed data, not a new independent test',
            'Local captures from a shared host pair and scripted traffic',
            'Raw class CSVs may overlap training; results not a valid model selection gate',
            'Only a score-level research study, not real-time detection or prevention',
        ],
        'deployment_decision': 'NO_DEPLOY', 'prevention': 'DRY_RUN_ONLY'
    }
    (out/'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print('\nREPORT:', out/'policy_metrics.csv')
    print('NO TRAINING, ENGINE, FIREWALL, CHECKPOINT OR CONFIGURATION MODIFICATIONS.')

if __name__ == '__main__':
    main()
