from pathlib import Path
from collections import deque
from unittest.mock import patch
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

OUTPUT = ROOT / "experiments/deep_learning/step140_lifecycle_fix_prototype.json"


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


class CandidateFlowManager(live_detection.AutoDetectionFlowManager):

    def __init__(self, inactivity_timeout=5.0):
        super().__init__(
            inactivity_timeout=inactivity_timeout
        )
        self.detached_flows = deque()

    def detach_existing(self, key, reason):
        packets = self.flows.pop(key, None)

        if packets:
            self.detached_flows.append({
                "reason": reason,
                "packets": list(packets),
            })

        self.last_seen.pop(key, None)

    def add_packet(self, packet):
        data = live_detection.packet_to_tracker_input_v2(
            packet
        )

        if data is None:
            return None

        key = self.get_flow_key(data)
        timestamp = float(packet.time)

        flags = str(data.get("tcp_flags", ""))

        if key in self.flows:

            last_seen = self.last_seen.get(key)

            if (
                last_seen is not None
                and timestamp - last_seen
                >= self.inactivity_timeout
            ):
                self.detach_existing(
                    key,
                    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
                )

            elif (
                data.get("protocol") == 6
                and "S" in flags
                and "A" not in flags
            ):
                self.detach_existing(
                    key,
                    "NEW_TCP_SYN"
                )

        self.flows[key].append(packet)
        self.last_seen[key] = timestamp

        return key


def run_scenario(name, packet_specs):
    manager = CandidateFlowManager(
        inactivity_timeout=5.0
    )

    with patch.object(
        live_detection,
        "packet_to_tracker_input_v2",
        side_effect=fake_adapter
    ):
        for timestamp, flags in packet_specs:
            manager.add_packet(
                FakePacket(timestamp, flags)
            )

    active = [
        [float(packet.time) for packet in packets]
        for packets in manager.flows.values()
    ]

    detached = [
        {
            "reason": item["reason"],
            "timestamps": [
                float(packet.time)
                for packet in item["packets"]
            ],
        }
        for item in manager.detached_flows
    ]

    return {
        "scenario": name,
        "active_flows": active,
        "detached_flows": detached,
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
print("STEP 140 - LIFECYCLE FIX PROTOTYPE")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Active flows:", result["active_flows"])
    print("Detached flows:", result["detached_flows"])


normal = scenarios[0]
late = scenarios[1]
syn = scenarios[2]

assert normal["active_flows"] == [
    [0.0, 0.1, 1.0]
]
assert normal["detached_flows"] == []

assert late["active_flows"] == [[10.0]]
assert late["detached_flows"][0]["timestamps"] == [
    0.0, 0.1
]
assert late["detached_flows"][0]["reason"] == (
    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
)

assert syn["active_flows"] == [[0.3]]
assert syn["detached_flows"][0]["timestamps"] == [
    0.0, 0.1, 0.2
]
assert syn["detached_flows"][0]["reason"] == (
    "NEW_TCP_SYN"
)

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps({
        "step": 140,
        "status": "PASS",
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 140 PASSED")
print("All three lifecycle scenarios validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
