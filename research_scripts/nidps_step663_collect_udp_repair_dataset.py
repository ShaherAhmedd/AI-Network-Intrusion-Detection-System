"""STEP 663: collect labeled benign UDP repair sessions in the existing host-only lab."""
import argparse
import hashlib
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

HOST, VM, IFACE, PORT = '192.168.56.1', '192.168.56.101', 'Ethernet 2', 8798


def require(ok, msg):
    if not ok:
        raise SystemExit('ERROR: ' + msg)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    args = ap.parse_args()
    root = Path(args.root).resolve()
    require((root / 'src/ciciot2023_live_features.py').is_file(), 'Run from NIDPS project root.')
    key = Path.home() / '.ssh/nidps_lab_ed25519'
    require(key.is_file(), 'Lab SSH key missing.')
    from scapy.all import AsyncSniffer, IP, UDP, get_if_addr, wrpcap
    require(get_if_addr(IFACE) == HOST, 'Wrong host-only interface/address.')
    ssh = ['ssh', '-T', '-i', str(key), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8', f'idsuser@{VM}']
    pre = subprocess.run(ssh + ['true'], capture_output=True, text=True, timeout=15)
    require(pre.returncode == 0, 'Ubuntu SSH not ready: ' + pre.stderr[-350:])
    # Each profile is a separate session; validation is never included in training.
    profiles = [
        ('train_fixed_48_2pps', 'train', 40, .5, [48]),
        ('train_fixed_96_5pps', 'train', 40, .2, [96]),
        ('train_fixed_192_10pps', 'train', 40, .1, [192]),
        ('train_fixed_384_5pps', 'train', 40, .2, [384]),
        ('train_mixed_2pps', 'train', 40, .5, [20, 56, 112, 224, 448]),
        ('train_mixed_10pps', 'train', 40, .1, [24, 72, 144, 288, 512]),
        ('val_fixed_80_1pps', 'validation', 30, 1., [80]),
        ('val_fixed_320_5pps', 'validation', 30, .2, [320]),
        ('val_mixed_4pps', 'validation', 30, .25, [36, 108, 216, 432, 600]),
    ]
    out = root / 'results/local_generalization/udp_repair_dataset' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True, exist_ok=False)
    print('=== STEP 663: UDP BENIGN REPAIR DATA COLLECTION ===', flush=True)
    print('Fixed host-only endpoints; normal UDP only; separate train/validation captures. No training, deployment or firewall changes.', flush=True)
    manifest = {'research_only': True, 'deployment_approved': False, 'scope': 'operator-generated benign UDP, isolated host-only lab', 'sessions': []}
    for name, split, count, pause, sizes in profiles:
        print('START', name, flush=True)
        source = f"import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nsizes={sizes!r}\nfor k in range({count}):\n n=sizes[k%len(sizes)]\n message=(f'{name}:'+str(k)+':').encode(); message=(message+b'x'*n)[:n]\n s.sendto(message,('{HOST}',{PORT}))\n time.sleep({pause})\ns.close()\nprint('GENERATED:{count}',flush=True)"
        sniffer = AsyncSniffer(iface=IFACE, filter=f'udp and src host {VM} and dst host {HOST} and dst port {PORT}', store=True)
        sniffer.start()
        try:
            time.sleep(1)
            require(sniffer.running, 'Npcap capture not running.')
            run = subprocess.run(ssh + ['python3 -'], input=source, text=True, capture_output=True, timeout=90)
            require(run.returncode == 0 and f'GENERATED:{count}' in run.stdout, 'UDP generator failed: ' + run.stderr[-350:])
            time.sleep(1)
        finally:
            captured = list(sniffer.stop()) if sniffer.running else list(getattr(sniffer, 'results', []) or [])
        packets = [q for q in captured if IP in q and UDP in q and str(q[IP].src) == VM and str(q[IP].dst) == HOST and int(q[UDP].dport) == PORT]
        require(len(packets) == count, f'{name}: expected {count} matching packets, got {len(packets)}; dataset incomplete, do not train.')
        observed = [len(bytes(q[UDP].payload)) for q in packets]
        require(observed == [sizes[k%len(sizes)] for k in range(count)], f'{name}: unexpected packet payload lengths; dataset invalid.')
        path = out / (name + '.pcap')
        wrpcap(str(path), packets)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest['sessions'].append({'name': name, 'split': split, 'label': 'BENIGN_UDP', 'pcap': str(path), 'sha256': digest, 'packets': len(packets), 'windows': len(packets)//10, 'interval_seconds': pause, 'payload_sizes': sizes})
        print(f'  PASS: {len(packets)} packets, {len(packets)//10} windows, {split}', flush=True)
    require(len({x['sha256'] for x in manifest['sessions']}) == len(profiles), 'Duplicate PCAP hash.')
    counts = {split: sum(x['windows'] for x in manifest['sessions'] if x['split']==split) for split in ['train','validation']}
    manifest['counts'] = counts
    manifest['complete'] = True
    manifest['limitations'] = ['Small correlated windows within captures.', 'Same host-only environment as earlier development; not independent external validation.', 'No attack samples collected or scored here.']
    report = out / 'manifest.json'
    report.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print('TRAIN UDP WINDOWS:', counts['train'], flush=True)
    print('VALIDATION UDP WINDOWS:', counts['validation'], flush=True)
    print('DATASET COMPLETE:', report, flush=True)
    print('No training, model replacement or firewall changes.', flush=True)


if __name__ == '__main__':
    main()
