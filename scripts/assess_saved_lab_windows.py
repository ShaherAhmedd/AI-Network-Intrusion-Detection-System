"""CICIoT2023 read-only multi-window lab audit, based on ALREADY captured packets.

Run in D:\\AI INTRUSION SYSTEM:
  .\\.venv\\Scripts\\python.exe .\\scripts\\assess_saved_lab_windows.py

No network traffic, model updates, training, or firewall actions. Uses the original
CICIoT2023 producer (from the previous equivalence lab) without modifying it.
"""
from __future__ import annotations

import csv
import math
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from scapy.all import rdpcap

ROOT = Path.cwd()
SYS = ROOT / 'src'
if not (SYS / 'ciciot2023_inference.py').is_file():
    raise SystemExit('Run from the NIDPS project root (D:\\AI INTRUSION SYSTEM).')
sys.path.insert(0, str(SYS))
from ciciot2023_inference import CICIoT2023Inference
from ciciot2023_live_features import extract_ciciot2023_live_features

BASE = ROOT / 'outputs' / 'ciciot_equivalence'
valid = sorted([p for p in BASE.glob('*/all_lab_tcp.pcap') if p.is_file()],
               key=lambda p: p.stat().st_mtime, reverse=True)
if not valid:
    raise SystemExit('Missing prior all_lab_tcp.pcap. No new capture was started.')
# The original generator is the user's already installed, untouched source.
PRODUCER = ROOT / 'equivalence_lab' / 'nidps_equivalence_package' / 'official_source'
if not (PRODUCER / 'Feature_extraction.py').is_file():
    raise SystemExit('Official producer not found in equivalence_lab/nidps_equivalence_package/official_source.')

PCAP = valid[0]
packets = list(rdpcap(str(PCAP)))
if len(packets) < 20:
    raise SystemExit(f'Only {len(packets)} saved packets; need at least 20 for cross-window check.')
if len(packets) > 10000:
    raise SystemExit('Unexpectedly large PCAP: refusing automatic processing.')
full_window_count = len(packets) // 10
print('========== SAVED LAB MULTI-WINDOW REPLAY ==========')
print('PCAP:', PCAP)
print('Captured frames:', len(packets))
print('Full 10-packet windows:', full_window_count)
print('Trailing packets (not evaluated):', len(packets) % 10)

OUT = ROOT / 'results' / 'attack_coverage' / ('saved_lab_windows_' + datetime.now().strftime('%Y%m%d_%H%M%S'))
OUT.mkdir(parents=True, exist_ok=False)

wrapper = ('import sys\n'
           'sys.path.insert(0,sys.argv[1])\n'
           'from Feature_extraction import Feature_extraction\n'
           'Feature_extraction().pcap_evaluation(sys.argv[2],sys.argv[3])\n')
process = subprocess.run(
    [sys.executable, '-c', wrapper, str(PRODUCER), str(PCAP), str(OUT / 'official_all')],
    cwd=str(OUT), capture_output=True, text=True, timeout=120,
)
(OUT / 'official_stdout.txt').write_text(process.stdout, encoding='utf-8')
(OUT / 'official_stderr.txt').write_text(process.stderr, encoding='utf-8')
if process.returncode:
    raise SystemExit('Official generator failed; see: ' + str(OUT / 'official_stderr.txt'))

original = pd.read_csv(OUT / 'official_all.csv')
if len(original) < full_window_count:
    raise SystemExit('Official generator returned fewer windows than expected.')
engine = CICIoT2023Inference(project_dir=ROOT)
cols = list(engine.feature_columns)
missing = [c for c in cols if c not in original.columns]
if missing:
    raise SystemExit('Original CSV missing columns: ' + ', '.join(missing))


def score(df: pd.DataFrame):
    x = df.reindex(columns=cols).to_numpy(dtype=np.float64, copy=True)
    x[~np.isfinite(x)] = np.nan
    rows, col_ids = np.where(np.isnan(x))
    x[rows, col_ids] = engine.scaler.mean_[col_ids]
    scaled = engine.scaler.transform(x).astype(np.float32)
    if not np.isfinite(scaled).all():
        raise RuntimeError('Nonfinite model input after scaling')
    with torch.inference_mode():
        logits = engine.model(torch.from_numpy(scaled).to(engine.device)).reshape(-1)
        probabilities = torch.sigmoid(logits)
    return logits.cpu().numpy(), probabilities.cpu().numpy()

live_rows = [extract_ciciot2023_live_features(packets[i * 10 : (i+1) * 10])
             for i in range(full_window_count)]
live_df = pd.DataFrame(live_rows)
original = original.iloc[:full_window_count].reset_index(drop=True)
original_logits, original_p = score(original)
live_logits, live_p = score(live_df)

rows = []
mismatch_totals = {}
for i in range(full_window_count):
    mismatches = []
    for col in cols:
        a = float(original.loc[i, col]); b = float(live_df.loc[i, col])
        if not math.isclose(a, b, rel_tol=1e-5, abs_tol=1e-5):
            mismatches.append(col)
            mismatch_totals[col] = mismatch_totals.get(col, 0) + 1
    rows.append({
        'window': i+1,
        'packet_start': i*10+1,
        'packet_end': (i+1)*10,
        'feature_matches': len(cols) - len(mismatches),
        'feature_mismatches': ';'.join(mismatches),
        'official_probability': float(original_p[i]),
        'live_probability': float(live_p[i]),
        'official_label': 'ATTACK' if float(original_p[i]) >= engine.threshold else 'BENIGN',
        'live_label': 'ATTACK' if float(live_p[i]) >= engine.threshold else 'BENIGN',
        'official_logit': float(original_logits[i]),
        'live_logit': float(live_logits[i]),
    })

summary_file = OUT / 'window_comparison.csv'
with summary_file.open('w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)

print('\nWINDOW | MATCHED FEATURES | OFFICIAL P(attack) | LIVE P(attack) | OFFICIAL LABEL | LIVE LABEL')
for row in rows:
    print(f"{row['window']:>6} | {row['feature_matches']:>2}/39            | "
          f"{row['official_probability']:>18.6f} | {row['live_probability']:>14.6f} | "
          f"{row['official_label']:<14} | {row['live_label']}")
print('\nOFFICIAL attack classifications:', sum(r['official_label'] == 'ATTACK' for r in rows), '/', len(rows))
print('LIVE attack classifications:', sum(r['live_label'] == 'ATTACK' for r in rows), '/', len(rows))
print('Window feature mismatches:', sum(r['feature_matches'] < len(cols) for r in rows), '/', len(rows))
print('Mismatch counts per feature:', mismatch_totals or 'NONE')
print('Report:', summary_file)
print('\nInterpretation: All windows are from one known-normal local HTTP session, NOT')
print('independent samples or a validated production false-positive estimate.')
print('This test does NOT prove generalization and does NOT change the model, engine or firewall.')
print('Prevention remains DRY_RUN ONLY.')
