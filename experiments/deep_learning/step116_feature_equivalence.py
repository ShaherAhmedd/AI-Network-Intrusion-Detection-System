from pathlib import Path
from collections import defaultdict
from unittest.mock import patch
import sys
import json
import math

from scapy.all import PcapReader

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

from feature_extraction import (
    BinaryFlagCompatibilityTracker,
    TCPFlagStats,
    packet_to_tracker_input_v2
)

PCAP = ROOT / "captures/portscan_attack.pcap"
SCHEMA = ROOT / "models/feature_schema.json"
OUT = ROOT / "experiments/deep_learning"

OUT.mkdir(parents=True, exist_ok=True)

schema = json.loads(
    SCHEMA.read_text(encoding="utf-8-sig")
)

if isinstance(schema, list):
    features = schema
else:
    features = next(
        (
            schema[key]
            for key in (
                "feature_names",
                "features",
                "columns",
                "feature_columns"
            )
            if isinstance(schema.get(key), list)
        ),
        None
    )

if not features or len(features) != 63:
    raise RuntimeError("Expected exactly 63 model features.")

flows = defaultdict(list)
skipped = 0

with PcapReader(str(PCAP)) as reader:
    for packet in reader:
        data = packet_to_tracker_input_v2(packet)

        if data is None:
            skipped += 1
            continue

        src = (data["src_ip"], data["src_port"])
        dst = (data["dst_ip"], data["dst_port"])

        key = (
            data["protocol"],
            tuple(sorted((src, dst)))
        )

        flows[key].append(packet)

flag_symbols = {
    "FIN": "F",
    "SYN": "S",
    "RST": "R",
    "PSH": "P",
    "ACK": "A",
    "URG": "U",
    "ECE": "E",
    "CWE": "C"
}

supported_flags = set(TCPFlagStats.FLAG_FEATURE_MAP)

def independent_features(packets):
    tracker = BinaryFlagCompatibilityTracker()
    first = packet_to_tracker_input_v2(packets[0])

    origin = (
        first["src_ip"],
        first["src_port"]
    )

    for packet in packets:
        data = packet_to_tracker_input_v2(packet)

        sender = (
            data["src_ip"],
            data["src_port"]
        )

        direction = (
            "Forward"
            if sender == origin
            else "Backward"
        )

        flag_string = data["tcp_flags"] or ""

        flags = {
            flag: symbol in flag_string
            for flag, symbol in flag_symbols.items()
            if flag in supported_flags
        }

        tracker.update(
            direction=direction,
            packet_length=data["packet_length"],
            timestamp=data["timestamp"],
            protocol=data["protocol"],
            tcp_flags=flags,
            header_length=data["header_length"],
            tcp_payload_length=data["tcp_payload_length"],
            tcp_window_size=data["tcp_window_size"]
        )

    return tracker.get_features()

captured = []

def fake_inference(feature_dict):
    captured.append(dict(feature_dict))

    return {
        "prediction": 0,
        "classification": "BENIGN",
        "attack_probability": 0.0,
        "model": "STEP116_MOCK"
    }

differences = []
checked = 0
failed = []

print("=" * 72)
print("STEP 116 - PRODUCTION FEATURE EQUIVALENCE")
print("=" * 72)

with patch.object(
    live_detection,
    "detect_network_flow",
    side_effect=fake_inference
):
    for index, packets in enumerate(flows.values()):
        try:
            expected = independent_features(packets)

            before = len(captured)

            result = live_detection.analyze_packet_flow(
                packets
            )

            if len(captured) != before + 1:
                raise RuntimeError(
                    "Production inference did not receive "
                    "exactly one feature dictionary."
                )

            actual = captured[-1]

            if set(expected) != set(actual):
                raise RuntimeError(
                    "Feature dictionaries have different keys."
                )

            if set(features) - set(actual):
                raise RuntimeError(
                    "Missing model features."
                )

            for feature in features:
                a = float(expected[feature])
                b = float(actual[feature])

                if not (
                    math.isfinite(a)
                    and math.isfinite(b)
                ):
                    raise RuntimeError(
                        f"Nonfinite feature: {feature}"
                    )

                if not math.isclose(
                    a,
                    b,
                    rel_tol=1e-10,
                    abs_tol=1e-8
                ):
                    differences.append({
                        "flow_index": index,
                        "feature": feature,
                        "independent": a,
                        "production": b,
                        "absolute_difference": abs(a - b)
                    })

            checked += 1

        except Exception as exc:
            failed.append({
                "flow_index": index,
                "error": f"{type(exc).__name__}: {exc}"
            })

print("PCAP flows:", len(flows))
print("Successfully checked:", checked)
print("Failed flows:", len(failed))
print("Feature mismatches:", len(differences))
print("Skipped non-IP packets:", skipped)

if failed:
    print("\nFIRST EXTRACTION ERRORS")
    for item in failed[:5]:
        print(item)

if differences:
    print("\nFIRST FEATURE DIFFERENCES")
    for item in differences[:10]:
        print(item)

report = {
    "step": 116,
    "pcap_flows": len(flows),
    "checked_flows": checked,
    "failed_flows": len(failed),
    "feature_mismatches": len(differences),
    "first_errors": failed[:10],
    "first_differences": differences[:20],
    "production_modified": False,
    "model_inference_executed": False
}

report_path = (
    OUT / "step116_production_feature_equivalence.json"
)

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

if (
    checked == len(flows)
    and not failed
    and not differences
):
    print("\nSTEP 116 PASSED")
    print("All 63 features matched across every flow.")
else:
    print("\nSTEP 116 FAILED")
    raise SystemExit(1)

print("Report:", report_path)
print("Production files modified: NO")
print("Model inference executed: NO")
