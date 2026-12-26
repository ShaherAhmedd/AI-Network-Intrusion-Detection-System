"""Collect three labeled, isolated benign TCP sessions for NIDPS research.

Run from project root with NIDPS venv. Requires Scapy and working authorized lab SSH.
Capture contains full test payloads; no NIDPS engine, model, firewall or prevention changes.
Never train on sessions marked evaluation_only.
"""
from __future__ import annotations

import csv
import hashlib
import json
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path.cwd()
HOST = '192.168.56.1'
TARGET = '192.168.56.101'
PORT = 8765
IFACE = 'Ethernet 2'
SSH_KEY = Path.home() / '.ssh' / 'nidps_lab_ed25519'
OUTBASE = ROOT / 'outputs' / 'local_benign_sessions'
PROFILES = [
    {'name': 'short_text', 'count': 14, 'request_bytes': 96, 'response_bytes': 192, 'pause': 0.15},
    {'name': 'medium_exchange', 'count': 12, 'request_bytes': 768, 'response_bytes': 1536, 'pause': 0.4},
    {'name': 'large_exchange', 'count': 8, 'request_bytes': 4096, 'response_bytes': 8192, 'pause': 0.7},
]


def remote_source(profile: dict) -> str:
    # Python is passed over stdin to avoid PowerShell/SSH quoting problems.
    return f'''import socket,time
HOST={HOST!r}; PORT={PORT}; COUNT={profile['count']}; N={profile['request_bytes']}; PAUSE={profile['pause']}
for i in range(COUNT):
    payload=(b'NIDPS_BENIGN_REQUEST_' + bytes(str(i), 'ascii') + b'_')
    request=(payload * ((N//len(payload))+1))[:N]
    with socket.create_connection((HOST, PORT), timeout=6) as conn:
        conn.settimeout(8)
        conn.sendall(request)
        received=0
        while True:
            chunk=conn.recv(16384)
            if not chunk: break
            received+=len(chunk)
    if received != {profile['response_bytes']}:
        raise RuntimeError(f'Unexpected response length: {{received}}')
    print(f'OK {{i+1}}/{{COUNT}} sent={{len(request)}} received={{received}}',flush=True)
    time.sleep(PAUSE)
'''


def start_server(profile: dict, ready: threading.Event, stop: threading.Event, results: dict) -> None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((HOST, PORT))
            server.listen(16)
            server.settimeout(0.5)
            ready.set()
            cutoff = time.monotonic() + 100
            while results['connections'] < profile['count'] and time.monotonic() < cutoff and not stop.is_set():
                try:
                    conn, addr = server.accept()
                except socket.timeout:
                    continue
                with conn:
                    conn.settimeout(7)
                    received = bytearray()
                    while len(received) < profile['request_bytes']:
                        chunk = conn.recv(min(16384, profile['request_bytes'] - len(received)))
                        if not chunk:
                            break
                        received.extend(chunk)
                    if addr[0] != TARGET or len(received) != profile['request_bytes']:
                        results['errors'].append(f'Invalid peer/data: {addr[0]}, {len(received)} bytes')
                        continue
                    conn.sendall(b'B' * profile['response_bytes'])
                    results['connections'] += 1
                    results['received_bytes'] += len(received)
    except Exception as exc:
        results['errors'].append(repr(exc))
        ready.set()


def capture_one(profile: dict):
    from scapy.all import AsyncSniffer, wrpcap
    name = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '_' + profile['name']
    folder = OUTBASE / name
    folder.mkdir(parents=True, exist_ok=False)
    ready, stop = threading.Event(), threading.Event()
    results = {'connections': 0, 'received_bytes': 0, 'errors': []}
    server_thread = threading.Thread(target=start_server, args=(profile, ready, stop, results), daemon=True)
    server_thread.start()
    if not ready.wait(5) or results['errors']:
        stop.set()
        raise RuntimeError(f'Server start failed: {results["errors"]}')
    bpf = f'tcp and host {HOST} and host {TARGET} and port {PORT}'
    sniffer = AsyncSniffer(iface=IFACE, filter=bpf, store=True)
    try:
        sniffer.start()
        time.sleep(1.0)
        remote = subprocess.run(
            ['ssh', '-T', '-i', str(SSH_KEY), '-o', 'BatchMode=yes',
             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8',
             f'idsuser@{TARGET}', 'python3 -'],
            input=remote_source(profile), text=True, capture_output=True, timeout=100)
        time.sleep(0.7)
        print(remote.stdout.strip())
        if remote.returncode:
            raise RuntimeError('Remote benign generator failed: ' + remote.stderr[-1500:])
    finally:
        stop.set()
        try:
            packets = list(sniffer.stop())
        except Exception as exc:
            packets = []
            results['errors'].append(f'Capture stop: {exc!r}')
        server_thread.join(timeout=2)
        pcap = folder / 'lab_traffic.pcap'
        if packets:
            wrpcap(str(pcap), packets)
    if results['errors'] or results['connections'] != profile['count'] or not packets:
        raise RuntimeError(f'Incomplete profile {profile["name"]}; {results}, packets={len(packets)}')
    digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
    manifest = {
        'session_id': name,
        'created_at_utc': datetime.now(timezone.utc).isoformat(),
        'label': 'BENIGN', 'split': 'evaluation_only',
        'label_basis': 'Controlled local scripted TCP request-response; no attacks generated',
        'profile': profile, 'host': HOST, 'target': TARGET,
        'interface': IFACE, 'port': PORT,
        'packet_count': len(packets), 'windows_of_10': len(packets) // 10,
        'trailing_packets': len(packets) % 10,
        'connections': results['connections'], 'pcap_sha256': digest,
        'pcap': str(pcap),
        'limitations': 'Same lab host pair and port across profiles; not representative of real network benign diversity.'
    }
    (folder / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    return manifest, packets


def main() -> int:
    print('NIDPS DIVERSE BENIGN LAB SESSIONS — CAPTURE ONLY; NO TRAINING')
    print('Prevention must remain DRY_RUN. This tool does not alter firewall/model/engine.')
    if not SSH_KEY.is_file():
        raise SystemExit('SSH key missing: ' + str(SSH_KEY))
    if not (ROOT / 'src' / 'ciciot2023_live_features.py').is_file():
        raise SystemExit('Run this script from D:\\AI INTRUSION SYSTEM')
    # Fail fast before collecting any data if TCP server port already occupied.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test:
        try:
            test.bind((HOST, PORT))
        except OSError as exc:
            raise SystemExit(f'Port {HOST}:{PORT} unavailable: {exc}. Close other lab server first.')
    # Ensure VM is accessible using existing pinned host-key/auth configuration.
    ping = subprocess.run(['ssh','-T','-i',str(SSH_KEY),'-o','BatchMode=yes',
                           '-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8',
                           f'idsuser@{TARGET}', 'true'], capture_output=True, text=True, timeout=15)
    if ping.returncode:
        raise SystemExit('Ubuntu Target SSH unavailable; start IDS-Ubuntu-Target first. '+ping.stderr[-300:])
    root = OUTBASE
    root.mkdir(parents=True, exist_ok=True)
    from scapy.all import IP, TCP  # noqa: F401; check dependency before first capture
    sys.path.insert(0, str(ROOT / 'src'))
    from ciciot2023_live_features import extract_ciciot2023_live_features
    all_records = []
    collected = []
    for profile in PROFILES:
        print(f'\n=== {profile["name"]} ===', flush=True)
        try:
            manifest, packets = capture_one(profile)
            for i in range(len(packets)//10):
                window = packets[i*10:(i+1)*10]
                previous = None if i==0 else float(packets[i*10-1].time)
                features = extract_ciciot2023_live_features(window, previous_packet_timestamp=previous)
                all_records.append({
                    'session_id': manifest['session_id'], 'profile': profile['name'],
                    'pcap_sha256': manifest['pcap_sha256'], 'window_index': i+1,
                    'label': 'BENIGN', 'split': 'evaluation_only', **features
                })
            collected.append(manifest)
            print(f'SAVED: {manifest["pcap"]} | packets={len(packets)} | windows={len(packets)//10}', flush=True)
        except Exception as exc:
            print('COLLECTION STOPPED: '+repr(exc), file=sys.stderr)
            break
    if collected:
        batch = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        folder = root / ('batch_'+batch)
        folder.mkdir(parents=True,exist_ok=False)
        (folder/'sessions.json').write_text(json.dumps(collected,indent=2),encoding='utf-8')
        if all_records:
            with (folder/'benign_windows_evaluation_only.csv').open('w',newline='',encoding='utf-8') as handle:
                writer=csv.DictWriter(handle,fieldnames=list(all_records[0]))
                writer.writeheader();writer.writerows(all_records)
        print(f'\nBATCH: {folder}')
        print(f'Sessions completed: {len(collected)}/{len(PROFILES)}; Windows saved: {len(all_records)}')
        print('Evaluation-only: DO NOT train or tune on these samples.')
    return 0 if len(collected)==len(PROFILES) else 2

if __name__=='__main__':
    raise SystemExit(main())
