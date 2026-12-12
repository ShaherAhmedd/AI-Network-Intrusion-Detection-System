from pathlib import Path
import sys
import json
from unittest.mock import patch

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

OUTPUT = ROOT / "experiments/deep_learning/step139_flow_lifecycle_validation.json"

class FakePacket:
    def __init__(self, timestamp, flags="A"):
        self.time = timestamp
        self.flags = flags

def fake_adapter(packet):
    return {
        "timestamp": float(packet.time),
        "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.20",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": 6,
        "tcp_flags": packet.flags,
        "packet_length": 0,
        "tcp_payload_length": 0,
        "header_length": 20,
        "tcp_window_size": 1024,
    }

def run_scenario(name, packet_specs):
    manager = live_detection.AutoDetectionFlowManager(
        inactivity_timeout=5.0
    )

    key = None

    with patch.object(
        live_detection,
        "packet_to_tracker_input_v2",
        side_effect=fake_adapter
    ):
        for timestamp, flags in packet_specs:
            key = manager.add_packet(
                FakePacket(timestamp, flags)
            )

    return {
        "scenario": name,
        "flow_count": manager.get_flow_count(),
        "packets_in_flow": len(manager.flows[key]),
        "timestamps": [
            float(packet.time)
            for packet in manager.flows[key]
        ],
        "flags": [
            packet.flags
            for packet in manager.flows[key]
        ],
    }

scenarios = [
    run_scenario(
        "normal_within_timeout",
        [
            (0.0, "S"),
            (0.1, "A"),
            (1.0, "PA"),
        ]
    ),
    run_scenario(
        "late_packet_before_worker_expiration",
        [
            (0.0, "S"),
            (0.1, "A"),
            (10.0, "S"),
        ]
    ),
    run_scenario(
        "new_syn_same_flow_key",
        [
            (0.0, "S"),
            (0.1, "FA"),
            (0.2, "A"),
            (0.3, "S"),
        ]
    ),
]

print("=" * 76)
print("STEP 139 - FLOW LIFECYCLE VALIDATION")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Flow count:", result["flow_count"])
    print("Packets in flow:", result["packets_in_flow"])
    print("Timestamps:", result["timestamps"])
    print("TCP flags:", result["flags"])

late = scenarios[1]
syn_reuse = scenarios[2]

print("\nFINDINGS")
print("-" * 76)

if late["packets_in_flow"] == 3:
    print(
        "CONFIRMED: A packet arriving after the timeout "
        "can join the previous flow before worker expiration."
    )

if syn_reuse["packets_in_flow"] == 4:
    print(
        "CONFIRMED: A new SYN on the same flow key "
        "does not automatically create a new flow."
    )

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps({
        "step": 139,
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 139 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
