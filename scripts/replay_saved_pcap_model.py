"""Read-only CICIoT2023 MLP replay on previously saved 10-packet lab PCAP.
Run from project root. Does not capture, train, block, or alter the engine.
"""
from pathlib import Path
import sys
import json
import math

import numpy as np
import pandas as pd
import torch
from scapy.all import rdpcap

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'src'))
from ciciot2023_live_features import extract_ciciot2023_live_features
from ciciot2023_inference import CICIoT2023Inference

DIR = ROOT / 'outputs' / 'ciciot_equivalence' / '20261223_195728'
PCAP = DIR / 'first_10_packets.pcap'
OFFICIAL = DIR / 'official_10.csv'

for path in [PCAP, OFFICIAL]:
    if not path.is_file():
        raise SystemExit(f'Missing saved file: {path}')

packets = list(rdpcap(str(PCAP)))
if len(packets) != 10:
    raise SystemExit(f'Expected exactly 10 replay packets; found {len(packets)}')

live = extract_ciciot2023_live_features(packets)
official = pd.read_csv(OFFICIAL)
if len(official) != 1:
    raise SystemExit(f'Expected one official window, found {len(official)}')

engine = CICIoT2023Inference(project_dir=ROOT)
cols = engine.feature_columns


def score(name, values):
    df = pd.DataFrame([values]).reindex(columns=cols)
    if df.isna().all(axis=None):
        raise RuntimeError('Missing feature data')
    x = df.to_numpy(dtype=np.float64, copy=True)
    x[~np.isfinite(x)] = np.nan
    row, col = np.where(np.isnan(x))
    x[row, col] = engine.scaler.mean_[col]
    x = engine.scaler.transform(x).astype(np.float32)
    if not np.isfinite(x).all():
        raise RuntimeError('Nonfinite preprocessed model input')
    with torch.inference_mode():
        logits = engine.model(torch.from_numpy(x).to(engine.device))
        logit = float(logits.reshape(-1)[0].item())
        probability = float(torch.sigmoid(logits).reshape(-1)[0].item())
    label = 'ATTACK' if probability >= engine.threshold else 'BENIGN'
    print(f'{name:<20}  logit={logit:>12.6f}  P(attack)={probability:.9f}  {label}')
    return logit, probability, label

pairs = []
for key in cols:
    if key not in official.columns or key not in live:
        raise SystemExit(f'Missing feature column: {key}')
    a = float(official.iloc[0][key]); b = float(live[key])
    pairs.append((key, a, b, math.isclose(a, b, rel_tol=1e-5, abs_tol=1e-5)))

print('========== SAVED PCAP MODEL REPLAY ==========')
print('PCAP:', PCAP)
print('Packets:', len(packets))
print('Threshold:', engine.threshold)
print('Feature equivalence:', sum(x[3] for x in pairs), '/', len(pairs))
for name, a, b, matched in pairs:
    if not matched:
        print(f'MISMATCH {name}: official={a:.12g}, live={b:.12g}')
print('\n========== MODEL OUTPUT (SAME SAVED PACKETS) ==========')
a = score('OFFICIAL 10', official.iloc[0].to_dict())
b = score('LIVE EXTRACTOR 10', live)
print('\nSame predicted label:', a[2] == b[2])
print('Absolute logit difference:', abs(a[0] - b[0]))
print('Absolute probability difference:', abs(a[1] - b[1]))
print('\nNOTE: This is a replay of a separately recorded window, NOT the same')
print('window the dashboard scored in its earlier live session.')
print('No capture, engine, model, prevention or firewall changes were made.')
