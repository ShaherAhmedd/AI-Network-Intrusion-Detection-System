from pathlib import Path
import sys
import json
import math
from unittest.mock import patch

from scapy.all import IP, TCP, Raw

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def packet(payload, flags, timestamp, padding=b""):
    pkt = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags=flags)
        / Raw(load=payload)
    )
    decoded = IP(bytes(pkt) + padding)
    decoded.time = timestamp
    return decoded

normal = [
    packet(b"A" * 100, "S", 1.0),
    packet(b"B" * 200, "A", 2.0),
    packet(b"C" * 300, "PA", 3.0),
]

padding = [
    packet(b"A" * 100, "S", 1.0),
    packet(b"", "A", 2.0, b"\x0e\x4a\x00\x00\x00\x00"),
    packet(b"C" * 200, "PA", 3.0),
]

oversized = [
    packet(b"A" * 100, "S", 1.0),
    packet(b"B" * 28640, "A", 2.0),
    packet(b"C" * 200, "PA", 3.0),
]

captured = []

def fake_predict(features):
    captured.append(dict(features))
    return {
        "prediction": "BENIGN",
        "probability": 0.01
    }

results = {}

with patch.object(
    live_detection,
    "detect_network_flow",
    side_effect=fake_predict
):
    for name, packets in (
        ("normal", normal),
        ("padding", padding),
        ("oversized", oversized)
    ):
        before = len(captured)

        result = live_detection.analyze_packet_flow(packets)

        assert len(captured) == before + 1, (
            name,
            "Model prediction was not called exactly once."
        )

        features = captured[-1]

        assert len(features) == 63, (
            name,
            len(features)
        )

        assert all(
            isinstance(value, (int, float))
            and math.isfinite(value)
            for value in features.values()
        ), name

        if name == "padding":
            corrected = packet_to_tracker_input_v2(packets[1])
            assert corrected["packet_length"] == 0
            assert corrected["tcp_payload_length"] == 0

        if name == "oversized":
            corrected = packet_to_tracker_input_v2(packets[1])
            assert corrected["packet_length"] == 28640

        results[name] = {
            "feature_count": len(features),
            "prediction_called": True,
            "result_type": type(result).__name__
        }

        print(
            f"PASS: {name} | "
            f"63 features | "
            f"prediction called"
        )

path = OUT / "step129_end_to_end_validation.json"

path.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\nSTEP 129 COMPLETE")
print("End-to-end feature processing: PASS")
print("Report:", path)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
