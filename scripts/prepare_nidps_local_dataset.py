"""Build a provenance-preserving, session-grouped local CICIoT2023 evaluation inventory.

No capture, changes to the NIDPS engine, model, firewall, or preprocessing.
Existing known-normal lab PCAPs are *evaluation-only* (never training labels).
Rows from the same PCAP must remain in a single group for future splits.
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'src'))
try:
    from scapy.all import PcapReader
    from ciciot2023_live_features import extract_ciciot2023_live_features, FEATURE_NAMES
except ImportError as exc:
    raise SystemExit(f'Missing dependency: {exc}. Run with the project .venv.')

BASE = ROOT / 'outputs' / 'ciciot_equivalence'
OUT = ROOT / 'results' / 'local_generalization' / 'inventory'
OUT.mkdir(parents=True, exist_ok=True)

# one file per separately recorded capture session; do not double-count first_10_packets.pcap
pcaps = sorted(BASE.glob('*/all_lab_tcp.pcap'))
if not pcaps:
    raise SystemExit('No existing all_lab_tcp.pcap files found. No data changed.')

fields = ['session_id', 'pcap_sha256', 'window_index', 'label', 'split',
          'packets', 'feature_generator', 'source_pcap', *FEATURE_NAMES]
rows, sessions = [], []
for pcap in pcaps:
    digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
    session_id = pcap.parent.name
    packets = []
    try:
        with PcapReader(str(pcap)) as reader:
            for packet in reader:
                packets.append(packet)
    except Exception as exc:
        print(f'SKIPPED (cannot read): {pcap}: {exc}')
        continue
    valid_windows = 0
    for i in range(len(packets) // 10):
        subset = packets[i*10:(i+1)*10]
        try:
            prev = float(packets[i*10 - 1].time) if i else None
            features = extract_ciciot2023_live_features(
                subset, previous_packet_timestamp=prev)
        except Exception as exc:
            print(f'SKIPPED WINDOW {session_id}:{i+1}: {exc}')
            continue
        row = {'session_id': session_id, 'pcap_sha256': digest,
               'window_index': i+1, 'label': 'BENIGN',
               'split': 'evaluation_only', 'packets': len(subset),
               'feature_generator': 'source_aligned_live_extractor',
               'source_pcap': str(pcap.relative_to(ROOT)),
               **{k: features[k] for k in FEATURE_NAMES}}
        rows.append(row)
        valid_windows += 1
    sessions.append({'session_id': session_id,
                     'pcap_sha256': digest, 'packets': len(packets),
                     'windows': valid_windows,
                     'trailing_packets': len(packets) % 10,
                     'label': 'BENIGN (known-normal scripted lab traffic)',
                     'role': 'evaluation_only',
                     'pcap': str(pcap.relative_to(ROOT))})

# Inventory is intentionally *not* a training dataset. Prevent train/test leakage.
with (OUT / 'benign_windows_evaluation_only.csv').open('w', newline='', encoding='utf-8') as fh:
    writer = csv.DictWriter(fh, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)
metadata = {
    'generated_at_utc': datetime.now(timezone.utc).isoformat(),
    'purpose': 'Known-normal lab evaluation inventory; NOT independent validation',
    'label_policy': 'Only scripted HTTP sessions known to be normal. No assumed attacks.',
    'split_policy': 'Never split windows from the same session across train/test.',
    'privacy': 'Source PCAPs may include lab payloads; inventory CSV excludes payload bytes.',
    'scope': 'Captured TCP port 8765 lab traffic; not production network traffic.',
    'sessions': sessions,
}
(OUT / 'sessions.json').write_text(json.dumps(metadata, indent=2), encoding='utf-8')
print('========== LOCAL GENERALIZATION INVENTORY ==========')
print('PCAP sessions:', len(sessions))
print('Known-normal windows:', len(rows))
for s in sessions:
    print(f"  {s['session_id']}: {s['packets']} packets, {s['windows']} windows")
print('CSV:', OUT / 'benign_windows_evaluation_only.csv')
print('Manifest:', OUT / 'sessions.json')
print('NO MODEL TRAINING. NO ENGINE/FIREWALL CHANGES. DRY_RUN ONLY.')
print('NEXT: capture additional independent, diverse labeled sessions before fine-tuning.')
