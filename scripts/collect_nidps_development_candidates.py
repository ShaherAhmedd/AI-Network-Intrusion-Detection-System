"""Collect separate development-only BENIGN lab sessions for CICIoT2023 research.

Does not modify NIDPS model, threshold, engine, prevention, or firewall.
Reuses the previously proven isolated SSH/server/PCAP collector; previously held-out
'evaluation_only' captures are never read or changed. No training is performed.
Run from D:\\AI INTRUSION SYSTEM with the project .venv, SSH VM running.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.cwd()
SRC = ROOT / 'scripts' / 'collect_diverse_benign_sessions.py'
OUT = ROOT / 'outputs' / 'local_benign_development'
# Distinct sessions; diversity within current restricted TCP lab, NOT representative of other protocols.
PROFILES = [
    {'name':'tiny_burst', 'count':24, 'request_bytes':48, 'response_bytes':96, 'pause':0.04},
    {'name':'short_spaced', 'count':18, 'request_bytes':128, 'response_bytes':256, 'pause':0.9},
    {'name':'asymmetric_upload', 'count':16, 'request_bytes':2048, 'response_bytes':64, 'pause':0.2},
    {'name':'asymmetric_download', 'count':16, 'request_bytes':64, 'response_bytes':4096, 'pause':0.25},
    {'name':'medium_spaced', 'count':14, 'request_bytes':1024, 'response_bytes':1024, 'pause':1.0},
    {'name':'bulk_exchange', 'count':12, 'request_bytes':8192, 'response_bytes':12288, 'pause':0.35},
]


def main() -> int:
    print('NIDPS BENIGN DEVELOPMENT CANDIDATES — ISOLATED LAB, NO TRAINING')
    print('Previously collected evaluation_only sessions remain untouched.')
    print('DRY_RUN ONLY. No model, threshold, engine, dashboard, or firewall changes.')
    if not SRC.is_file():
        raise SystemExit('Missing proven collector: ' + str(SRC))
    if not (ROOT / 'src' / 'ciciot2023_live_features.py').is_file():
        raise SystemExit('Run from the NIDPS project root.')
    spec = importlib.util.spec_from_file_location('nidps_existing_collector', SRC)
    if not spec or not spec.loader:
        raise SystemExit('Cannot load the existing proven collector.')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.OUTBASE = OUT

    # Fail before capture if infrastructure is unavailable.
    if not module.SSH_KEY.is_file():
        raise SystemExit('SSH key missing: ' + str(module.SSH_KEY))
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((module.HOST, module.PORT))
        except OSError as e:
            raise SystemExit(f'Lab port unavailable; close listener on {module.HOST}:{module.PORT}: {e}')
    import subprocess
    sshcheck = subprocess.run(
        ['ssh','-T','-i',str(module.SSH_KEY),'-o','BatchMode=yes',
         '-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8',
         f'idsuser@{module.TARGET}','true'],
        text=True, capture_output=True, timeout=15
    )
    if sshcheck.returncode:
        raise SystemExit('Target SSH unavailable: ' + sshcheck.stderr[-400:])
    from scapy.all import TCP  # noqa: F401
    sys.path.insert(0, str(ROOT / 'src'))
    from ciciot2023_live_features import extract_ciciot2023_live_features

    manifests, features_rows = [], []
    OUT.mkdir(parents=True, exist_ok=True)
    for profile in PROFILES:
        print(f'\n=== {profile["name"]} ===', flush=True)
        try:
            manifest, packets = module.capture_one(profile)
            # The reused collector defaults to evaluation-only. Set the new capture's
            # explicit development partition, without touching old evaluation captures.
            manifest['split'] = 'development_candidate'
            manifest['purpose'] = 'Possible future training after QA; not valid independent validation data'
            manifest['limitations'] += ' Scripted behavior and same lab hosts/port; correlated sessions.'
            manifest_path = Path(manifest['pcap']).parent / 'manifest.json'
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
            for idx in range(len(packets)//10):
                w = packets[idx*10:(idx+1)*10]
                prev = None if idx == 0 else float(packets[idx*10-1].time)
                feats = extract_ciciot2023_live_features(w, previous_packet_timestamp=prev)
                features_rows.append({
                    'session_id':manifest['session_id'],
                    'profile': profile['name'],
                    'pcap_sha256': manifest['pcap_sha256'],
                    'window_index':idx+1,
                    'label':'BENIGN',
                    'split':'development_candidate',
                    **feats
                })
            manifests.append(manifest)
            print(f'SAVED {len(packets)} packets, {len(packets)//10} windows, DEVELOPMENT ONLY', flush=True)
        except Exception as exc:
            print('CAPTURE FAILED:', repr(exc), file=sys.stderr)
            break

    if manifests:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        folder = OUT / ('batch_' + stamp)
        folder.mkdir(exist_ok=False)
        (folder/'sessions.json').write_text(json.dumps(manifests, indent=2), encoding='utf-8')
        csv_path = folder/'benign_windows_development_candidate.csv'
        with csv_path.open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=list(features_rows[0].keys()))
            writer.writeheader()
            writer.writerows(features_rows)
        print('\nBATCH:', folder)
        print(f'Sessions: {len(manifests)}/{len(PROFILES)} | Development-candidate windows: {len(features_rows)}')
        print('NO TRAINING OR VALIDATION PERFORMED; prior evaluation-only sessions untouched.')
    return 0 if len(manifests) == len(PROFILES) else 2

if __name__ == '__main__':
    raise SystemExit(main())
