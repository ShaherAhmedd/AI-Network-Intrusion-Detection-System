"""Read-only audit of latest NIDPS CICIoT2023 live packet windows and predictions.

Run from NIDPS project root. No Scapy, Torch, packet capture, firewall, or training.
Use --pid 26620 for the known dashboard session, or omit for latest trace.
"""
from __future__ import annotations
import argparse
import csv
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def load_jsonl(path):
    if not path.exists():
        return []
    result = []
    for line_number, line in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise RuntimeError(f'Invalid JSON in {path.name}:{line_number}: {exc}') from exc
        if isinstance(obj, dict):
            result.append(obj)
    return result


def canonical_flow(p):
    src = (str(p.get('src_ip', '')), str(p.get('src_port', '')))
    dst = (str(p.get('dst_ip', '')), str(p.get('dst_port', '')))
    return (tuple(sorted((src, dst))), str(p.get('ip_protocol', '')))


def audit(trace, features):
    analyzed = []
    for idx, window in enumerate(trace, 1):
        packets = window.get('packets', [])
        counts = Counter(canonical_flow(p) for p in packets)
        proto = Counter(str(p.get('ip_protocol', '')) for p in packets)
        flags = [str(p.get('tcp_flags', '')).upper() for p in packets]
        payloads = [int(p.get('transport_payload_bytes') or 0) for p in packets]
        srcs = {str(p.get('src_ip')) for p in packets}
        dsts = {str(p.get('dst_ip')) for p in packets}
        http = sum(1 for p in packets if str(p.get('src_port')) == '8765' or str(p.get('dst_port')) == '8765')
        num_connections = len(counts)
        row = {
            'window': int(window.get('window_number') or idx),
            'packets': len(packets),
            'flows_distinct_bidirectional_5tuple': num_connections,
            'mixed_connections': int(num_connections > 1),
            'http_port_8765_packets': http,
            'payload_packets': sum(n > 0 for n in payloads),
            'payload_bytes_total': sum(payloads),
            'syn_without_ack_packets': sum('S' in f and 'A' not in f for f in flags),
            'syn_ack_packets': sum('S' in f and 'A' in f for f in flags),
            'rst_packets': sum('R' in f for f in flags),
            'unique_ips': len(srcs | dsts),
            'protocols': ';'.join(f'{p}:{c}' for p,c in sorted(proto.items())),
            'connections': ';'.join(f'{v}pkts' for v in sorted(counts.values(), reverse=True)),
            'original_logged_probability': '',
            'original_logged_label': '',
            'max_abs_training_z': '',
            'highest_deviation_feature': '',
        }
        if idx <= len(features):
            record = features[idx - 1]
            prob = record.get('attack_probability')
            if prob is not None:
                row['original_logged_probability'] = prob
            row['original_logged_label'] = record.get('classification', '')
            deviations = record.get('top_training_deviations') or {}
            if isinstance(deviations, dict) and deviations:
                name, z = max(deviations.items(), key=lambda x: float(x[1]))
                row['highest_deviation_feature'] = name
                row['max_abs_training_z'] = z
        analyzed.append(row)
    return analyzed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid', help='Filename suffix of the session, e.g. 26620 (recommended for known test)')
    parser.add_argument('--project-root', default='.', help='Project directory')
    args = parser.parse_args()
    root = Path(args.project_root).resolve()
    folder = root / 'outputs' / 'ciciot_live_diagnostics'
    if args.pid:
        if not args.pid.isdecimal():
            parser.error('--pid must be an integer suffix')
        trace_path = folder / f'packet_windows_{args.pid}.jsonl'
        if not trace_path.exists():
            parser.error(f'Trace not found: {trace_path}')
    else:
        traces = list(folder.glob('packet_windows_*.jsonl'))
        if not traces:
            parser.error(f'No packet_windows_*.jsonl in {folder}')
        trace_path = max(traces, key=lambda p: p.stat().st_mtime)
    suffix = trace_path.stem.removeprefix('packet_windows_')
    features_path = folder / f'live_features_{suffix}.jsonl'
    trace = load_jsonl(trace_path)
    features = load_jsonl(features_path)
    rows = audit(trace, features)
    if not rows:
        parser.error('Selected trace file has zero windows')
    if features and len(features) != len(rows):
        print(f'WARNING: Feature/trace count mismatch ({len(features)} vs {len(rows)}); matching by line order is not guaranteed.')
    unique_ips = {tuple(sorted({str(p.get('src_ip')), str(p.get('dst_ip'))})) for rec in trace for p in rec.get('packets', [])}
    total = len(rows)
    multi = sum(r['mixed_connections'] for r in rows)
    payload = sum(r['payload_packets'] > 0 for r in rows)
    all_http = sum(r['http_port_8765_packets'] == r['packets'] and r['packets'] > 0 for r in rows)
    attack = sum(r['original_logged_label'] == 'ATTACK' for r in rows)
    print('\n========== CICIoT2023 LIVE WINDOW AUDIT (READ-ONLY) ==========')
    print('TRACE:', trace_path)
    print('FEATURES:', features_path if features_path.exists() else 'MISSING')
    print(f'WINDOWS={total} | COMPLETE_10_PACKET={sum(r["packets"] == 10 for r in rows)}')
    print(f'MIXED_TCP_CONNECTIONS={multi}/{total} | PAYLOAD_WINDOWS={payload}/{total}')
    print(f'ALL_HTTP_8765_WINDOWS={all_http}/{total} | LOGGED_ORIGINAL_ATTACK={attack}/{total}')
    print(f'IP_PAIR_COUNTS={len(unique_ips)} | UNIQUE_IP_PAIRS={list(sorted(unique_ips))[:5]}')
    print('\nWindow | Packets | Flows | Payload pkts | Payload bytes | SYN-only | Original p | Max |z|')
    for r in rows:
        z = r['max_abs_training_z']
        zdisp = f'{float(z):.2f}' if z != '' else 'N/A'
        p = r['original_logged_probability']
        pdisp = f'{float(p):.4f}' if p != '' else 'N/A'
        print(f'{r["window"]:>6} | {r["packets"]:>7} | {r["flows_distinct_bidirectional_5tuple"]:>5} | '
              f'{r["payload_packets"]:>12} | {r["payload_bytes_total"]:>13} | '
              f'{r["syn_without_ack_packets"]:>8} | {pdisp:>10} | {zdisp:>7}')
    outdir = root / 'results' / 'local_generalization' / 'window_audit' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    outdir.mkdir(parents=True, exist_ok=True)
    with (outdir / 'window_audit.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    summary = {
        'mode': 'READ_ONLY_RESEARCH', 'trace_file': str(trace_path),
        'feature_file': str(features_path) if features_path.exists() else None,
        'windows': total, 'mixed_tcp_connection_windows': multi,
        'payload_windows': payload, 'http_only_windows': all_http,
        'original_logged_attack_windows': attack,
        'caveat': '10-packet group boundaries can span TCP connections; this alone is not proof of a feature extraction bug. Snapshot lacks complete training context and packet timestamps.',
        'no_changes_to': ['model', 'threshold', 'live_detection', 'dashboard', 'capture', 'prevention', 'firewall'],
    }
    (outdir / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print('\nINTERPRETATION: Mixed TCP connections in a 10-packet window are expected from the current IP-pair grouping;')
    print('they do NOT alone prove that the model extractor is incorrect. Evaluate calibration/domain shift separately.')
    print('REPORT:', outdir / 'window_audit.csv')
    print('READ-ONLY; NO NEW TRAFFIC, MODEL/TRAINING/FIREWALL CHANGES. DRY_RUN ONLY.')


if __name__ == '__main__':
    main()
