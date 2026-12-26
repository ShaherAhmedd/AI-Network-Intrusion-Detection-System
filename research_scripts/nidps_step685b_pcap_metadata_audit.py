"""Read-only offline PCAP integrity and source-boundary audit."""
import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path


FILES = {
    'BenignTraffic.pcap': ('Benign', 'corresponding CSV already used'),
    'BenignTraffic1.pcap': ('Benign', 'corresponding CSV already used'),
    'BenignTraffic2.pcap': ('Benign', 'additional file; session independence unverified'),
    'BenignTraffic3.pcap': ('Benign', 'additional file; session independence unverified'),
    'DNS_Spoofing.pcap': ('DNS-Spoofing', 'corresponding CSV already used'),
    'Recon-PortScan.pcap': ('Recon-PortScan', 'corresponding CSV already used'),
}
MAGICS = {
    b'\xd4\xc3\xb2\xa1': ('<', 1_000_000),
    b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
    b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000),
    b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000),
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def audit(path):
    stat = path.stat()
    total = stat.st_size
    h = hashlib.sha256()
    n = truncated = backwards = empty = exceeds_snaplen = max_incl = 0
    first = last = minimum = maximum = None
    next_progress = 1 << 30
    with path.open('rb', buffering=4 * 1024 * 1024) as f:
        gh = f.read(24)
        if len(gh) != 24 or gh[:4] not in MAGICS:
            raise ValueError(f'Unsupported or incomplete classic PCAP: {path.name}')
        endian, resolution = MAGICS[gh[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHIIII', gh[4:])
        if (major, minor) != (2, 4) or snaplen <= 0:
            raise ValueError(f'Unexpected PCAP header: {path.name}')
        record = struct.Struct(endian + 'IIII')
        h.update(gh)
        offset = 24
        while offset < total:
            hdr = f.read(16)
            if len(hdr) != 16:
                raise ValueError(f'Incomplete record header at byte {offset}: {path.name}')
            sec, frac, incl, orig = record.unpack(hdr)
            # Some source captures contain fully stored records larger than
            # their advertised global snaplen. Count this metadata inconsistency,
            # but still require valid timestamps, lengths and complete records.
            if frac >= resolution or incl > orig or incl > 16 * 1024 * 1024:
                raise ValueError(f'Invalid record metadata at byte {offset}: {path.name}')
            exceeds_snaplen += int(incl > snaplen)
            max_incl = max(max_incl, incl)
            payload = f.read(incl)
            if len(payload) != incl:
                raise ValueError(f'Truncated record payload at byte {offset}: {path.name}')
            stamp = sec * resolution + frac
            if first is None:
                first = minimum = maximum = stamp
            if last is not None and stamp < last:
                backwards += 1
            minimum = min(minimum, stamp)
            maximum = max(maximum, stamp)
            last = stamp
            n += 1
            truncated += int(incl < orig)
            empty += int(incl == 0)
            h.update(hdr)
            h.update(payload)
            offset += 16 + incl
            if offset >= next_progress:
                print(f'  {offset/total*100:.1f}% scanned | {n:,} packet records', flush=True)
                next_progress += 1 << 30
        if offset != total or n == 0 or path.stat().st_size != total or path.stat().st_mtime_ns != stat.st_mtime_ns:
            raise ValueError(f'Empty, inconsistent, or modified file: {path.name}')
    return {
        'file': str(path), 'bytes': total, 'sha256': h.hexdigest(),
        'packet_records': n, 'timestamp_resolution': resolution,
        'first_timestamp': first/resolution, 'last_timestamp': last/resolution,
        'minimum_timestamp': minimum/resolution, 'maximum_timestamp': maximum/resolution,
        'duration_s': (maximum-minimum)/resolution,
        'backwards_timestamps': backwards, 'snaplen_truncated_packets': truncated,
        'empty_packet_records': empty, 'pcap_linktype': linktype & 0xffff,
        'records_exceeding_advertised_snaplen': exceeds_snaplen,
        'maximum_captured_record_bytes': max_incl,
        'raw_linktype_field': linktype, 'snaplen': snaplen,
        'structurally_complete': True,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    ap.add_argument('--pcap-dir', default=str(Path.home()/'Downloads'))
    args = ap.parse_args()
    root = Path(args.root).resolve()
    folder = Path(args.pcap_dir).resolve()
    print('=== STEP 685B: RAW CICIoT2023 PCAP METADATA AUDIT ===', flush=True)
    print('Offline file reads only; no packet transmission, model training, or deployment.', flush=True)
    require((root/'DATA/CICIoT2023/processed/split_manifest_v2.csv').is_file(), 'Run inside project root')
    report = {'research_only': True, 'deployment_approved': False, 'files': [], 'capture_label_verified': False, 'independent_sessions_verified': False}
    for name, (category, history) in FILES.items():
        path = folder/name
        require(path.is_file(), 'Missing file: '+str(path))
        print(f'\nSTART {name} | {path.stat().st_size/(1024**3):.2f} GiB', flush=True)
        r = audit(path)
        r.update(category_hint=category, previous_data_relationship=history)
        report['files'].append(r)
        print(f'  RECORDS={r["packet_records"]:,} | duration={r["duration_s"]:.1f}s | linktype={r["pcap_linktype"]} | backwards={r["backwards_timestamps"]:,} | truncated={r["snaplen_truncated_packets"]:,}', flush=True)
        print(f'  advertised_snaplen={r["snaplen"]} | max_record={r["maximum_captured_record_bytes"]} | records_exceeding_snaplen={r["records_exceeding_advertised_snaplen"]:,}',flush=True)
        print('  SHA256:', r['sha256'], flush=True)
    require(len({r['sha256'] for r in report['files']}) == len(FILES), 'Duplicate capture content')
    print('\nSOURCE BOUNDARIES (timestamp overlap is NOT proof of duplicate or independent sessions)', flush=True)
    pairs = []
    for i,a in enumerate(report['files']):
        for b in report['files'][i+1:]:
            overlap = max(0.0,min(a['maximum_timestamp'],b['maximum_timestamp'])-max(a['minimum_timestamp'],b['minimum_timestamp']))
            if overlap > 0:
                p = {'a':Path(a['file']).name,'b':Path(b['file']).name,'overlap_seconds':overlap}
                pairs.append(p)
                print(f'  {p["a"]} / {p["b"]}: {overlap:.3f}s overlap', flush=True)
    if not pairs: print('  No positive timestamp interval overlaps found.', flush=True)
    report['timestamp_overlaps'] = pairs
    doc = folder/'README_PCAP.pdf'
    report['readme_present'] = doc.is_file()
    print('README_PCAP.pdf present:', report['readme_present'], flush=True)
    report['limitations'] = ['File names indicate capture scenarios, not verified per-packet or per-window ground truth.','Structural integrity and hashes only; no publisher checksums available here.','Records exceeding the global advertised snaplen are explicitly counted as capture metadata inconsistencies; structural completeness does not prove packet-level validity.','Existing DNS/Recon PCAP names correspond to previously used CSVs; cannot serve as fresh independent tests by default.','A distinct filename, timestamp range or file hash is not proof of independent collection.','No addresses, payloads or packet contents are emitted.']
    report['structural_pass'] = True
    report['total_bytes'] = sum(r['bytes'] for r in report['files'])
    report['total_records'] = sum(r['packet_records'] for r in report['files'])
    out = root/'results/local_generalization/step685b_pcap_metadata_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    rp = out/'report.json'
    rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('TOTAL RECORDS:', f'{report["total_records"]:,}', '| FILES:', len(report['files']), flush=True)
    print('RAW PCAP STRUCTURAL GATE: PASS WITH METADATA WARNINGS' if any(r['records_exceeding_advertised_snaplen'] for r in report['files']) else 'RAW PCAP STRUCTURAL GATE: PASS', flush=True)
    print('Label/split validation still pending.',flush=True)
    print('REPORT:', rp, flush=True)
    print('No PCAP modified. No training, threshold, engine or firewall changes.', flush=True)


if __name__ == '__main__':
    main()
