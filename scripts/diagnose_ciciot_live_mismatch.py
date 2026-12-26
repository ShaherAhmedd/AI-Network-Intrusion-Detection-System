"""Read-only CICIoT2023 live inference sensitivity check.

A counterfactual replacement using training CSV medians is diagnostic ONLY.
Do not use the replacement values in live inference, and do not infer accuracy
from these what-if experiments.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'src'))
from ciciot2023_inference import CICIoT2023Inference

RAW = ROOT / 'DATA/CICIoT2023/raw/Benign/BenignTraffic.pcap.csv'
DIAG_DIR = ROOT / 'outputs/ciciot_live_diagnostics'
if not RAW.is_file():
    raise SystemExit(f'Missing CICIoT benign CSV: {RAW}')
files = sorted(DIAG_DIR.glob('live_features_*.jsonl'), key=lambda p: p.stat().st_mtime, reverse=True)
if not files:
    raise SystemExit('No live feature diagnostic files. Monitoring must generate at least one window.')

# Read both corrected JSONL and earlier accidentally concatenated JSON records.
text = files[0].read_text(encoding='utf-8')
decoder = json.JSONDecoder()
pos = 0
records = []
while pos < len(text):
    while pos < len(text) and (text[pos].isspace() or text.startswith('\\n', pos)):
        pos += 2 if text.startswith('\\n', pos) else 1
    if pos >= len(text):
        break
    rec, pos = decoder.raw_decode(text, pos)
    if isinstance(rec, dict) and isinstance(rec.get('features'), dict):
        records.append(rec)
if not records:
    raise SystemExit('No valid saved diagnostic feature vectors.')

model = CICIoT2023Inference(project_dir=ROOT)
names = model.feature_columns
csv = pd.read_csv(RAW, usecols=names, nrows=20000, low_memory=False)
ref = csv.apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan)
median = ref.median().fillna(0)
p01 = ref.quantile(.01)
p99 = ref.quantile(.99)

rows = []
for j, record in enumerate(records[-10:]):
    features = record['features']
    missing = set(names) - features.keys()
    if missing:
        raise SystemExit('Incomplete diagnostic record: ' + ', '.join(sorted(missing)))
    row = pd.DataFrame([{n: float(features[n]) for n in names}], columns=names)
    baseline = float(model.predict(row).iloc[0]['attack_probability'])
    tests = []
    for name in names:
        trial = row.copy()
        trial.loc[0, name] = float(median[name])
        prob = float(model.predict(trial).iloc[0]['attack_probability'])
        value = float(row.loc[0, name])
        tests.append({
            'feature': name, 'live': value, 'benign_median': float(median[name]),
            'benign_p01': float(p01[name]), 'benign_p99': float(p99[name]),
            'outside_benign_p01_p99': bool(value < p01[name] or value > p99[name]),
            'baseline_attack_probability': baseline,
            'substituted_probability': prob,
            'probability_change': prob - baseline,
        })
    rows += [{**d, 'window_index': j + 1} for d in tests]

report = pd.DataFrame(rows)
output = ROOT / 'results/attack_coverage/ciciot_live_feature_sensitivity.csv'
output.parent.mkdir(parents=True, exist_ok=True)
report.to_csv(output, index=False)

print('SOURCE:', files[0].name)
print('WINDOWS ANALYZED:', min(len(records), 10))
print('BENIGN REFERENCE ROWS:', len(ref))
print('MODEL:', type(model.model).__name__, 'THRESHOLD:', model.threshold)
print('\nLARGEST SINGLE-FEATURE COUNTERFACTUAL CHANGES:')
view = report.groupby('feature', as_index=False).agg(
    average_probability_change=('probability_change', 'mean'),
    outside_reference_fraction=('outside_benign_p01_p99', 'mean'),
)
view['absolute_change'] = view['average_probability_change'].abs()
view = view.sort_values('absolute_change', ascending=False)
print(view[['feature','average_probability_change','outside_reference_fraction']].head(20).to_string(index=False))
print('\nREPORT:', output)
print('IMPORTANT: What-if replacements are NOT a feature extraction fix or a valid accuracy test.')
