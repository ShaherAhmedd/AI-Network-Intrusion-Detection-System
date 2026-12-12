from pathlib import Path
from collections import defaultdict
import sys
import json
import math

import numpy as np
from scapy.all import PcapReader, IP, IPv6, TCP, UDP

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from feature_extraction import (
    BinaryFlagCompatibilityTracker,
    TCPFlagStats,
    packet_to_tracker_input_v2
)

PCAP = ROOT / "captures/portscan_attack.pcap"
BASELINE = (
    ROOT /
    "experiments/deep_learning/step113_training_feature_distributions.json"
)
OUT = ROOT / "experiments/deep_learning"

if not PCAP.exists():
    raise FileNotFoundError(PCAP)

if not BASELINE.exists():
    raise FileNotFoundError(BASELINE)

training_report = json.loads(
    BASELINE.read_text(encoding="utf-8")
)

training_stats = {
    item["feature"]: item
    for item in training_report["distributions"]
}

flows = defaultdict(list)
skipped = 0

with PcapReader(str(PCAP)) as reader:
    for packet in reader:
        fields = packet_to_tracker_input_v2(packet)

        if fields is None:
            skipped += 1
            continue

        src = (fields["src_ip"], fields["src_port"])
        dst = (fields["dst_ip"], fields["dst_port"])

        endpoints = tuple(sorted((src, dst)))

        key = (
            fields["protocol"],
            endpoints
        )

        flows[key].append((packet, fields))

feature_rows = []
failed_flows = []


def tcp_flag_map(flag_string):
    flag_letters = {
        "FIN": "F",
        "SYN": "S",
        "RST": "R",
        "PSH": "P",
        "ACK": "A",
        "URG": "U",
        "ECE": "E",
        "CWR": "C",
    }

    return {
        flag: letter in flag_string
        for flag, letter in flag_letters.items()
        if flag in TCPFlagStats.FLAG_FEATURE_MAP
    }


for index, (key, records) in enumerate(flows.items()):
    tracker = BinaryFlagCompatibilityTracker()

    first = records[0][1]
    origin = (first["src_ip"], first["src_port"])

    try:
        for packet, fields in records:
            sender = (
                fields["src_ip"],
                fields["src_port"]
            )

            direction = (
                "Forward"
                if sender == origin
                else "Backward"
            )

            flags = tcp_flag_map(
                fields["tcp_flags"] or ""
            )

            tracker.update(
                direction=direction,
                packet_length=fields["packet_length"],
                timestamp=fields["timestamp"],
                protocol=fields["protocol"],
                tcp_flags=flags,
                header_length=fields["header_length"],
                tcp_payload_length=fields["tcp_payload_length"],
                tcp_window_size=fields["tcp_window_size"]
            )

        features = tracker.get_features()
        feature_rows.append(features)

    except Exception as exc:
        failed_flows.append({
            "flow_index": index,
            "error": f"{type(exc).__name__}: {exc}"
        })

print("=" * 72)
print("STEP 114 - PCAP FEATURE DISTRIBUTION COMPARISON")
print("=" * 72)

print("PCAP flows:", len(flows))
print("Successfully extracted:", len(feature_rows))
print("Failed:", len(failed_flows))
print("Skipped packets:", skipped)

if not feature_rows:
    raise RuntimeError("No flow features extracted.")

comparisons = []

for feature, train in training_stats.items():
    values = []

    for row in feature_rows:
        value = row.get(feature)

        if isinstance(value, (int, float)):
            if math.isfinite(value):
                values.append(float(value))

    if not values:
        continue

    array = np.asarray(values)

    train_p99 = float(train["p99"])
    train_p01 = float(train["p01"])

    comparisons.append({
        "feature": feature,
        "pcap_median": float(np.median(array)),
        "pcap_p95": float(np.quantile(array, 0.95)),
        "pcap_max": float(np.max(array)),
        "training_median": float(train["median"]),
        "training_p99": train_p99,
        "fraction_above_training_p99": float(
            np.mean(array > train_p99)
        ),
        "fraction_below_training_p01": float(
            np.mean(array < train_p01)
        )
    })

comparisons.sort(
    key=lambda item: item["fraction_above_training_p99"],
    reverse=True
)

print("\nTOP FEATURES EXCEEDING TRAINING P99")
print("-" * 72)

for item in comparisons[:20]:
    print(
        f"{item['feature']}: "
        f"PCAP median={item['pcap_median']:.4f}, "
        f"training median={item['training_median']:.4f}, "
        f"above P99={item['fraction_above_training_p99']:.2%}"
    )

report = {
    "step": 114,
    "pcap_flows": len(flows),
    "extracted_flows": len(feature_rows),
    "failed_flows": failed_flows[:10],
    "comparisons": comparisons,
    "production_modified": False
}

report_path = OUT / "step114_pcap_feature_comparison.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 114 COMPLETE")
print("Report:", report_path)
print("Production files modified: NO")
