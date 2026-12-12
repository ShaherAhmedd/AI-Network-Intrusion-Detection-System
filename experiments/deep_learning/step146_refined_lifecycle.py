from pathlib import Path
from scapy.all import IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2

OUTPUT = ROOT / "experiments/deep_learning/step146_refined_lifecycle.json"


class CandidateFlowManagerV2(live_detection.AutoDetectionFlowManager):

    def __init__(self, inactivity_timeout=5.0):
        super().__init__(
            inactivity_timeout=inactivity_timeout,
            termination_aware=False
        )
        self.initial_syn = {}

    def _detach_one(self, key, reason):
        super()._detach_one(key, reason)
        self.initial_syn.pop(key, None)

    def add_packet(self, packet):
        data = packet_to_tracker_input_v2(packet)

        if data is None:
            return None

        key = self.get_flow_key(data)
        timestamp = float(packet.time)

        if key in self.flows:
            last = self.last_seen.get(key)

            if (
                last is not None
                and timestamp - last >= self.inactivity_timeout
            ):
                self._detach_one(
                    key,
                    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
                )

        if TCP in packet:
            tcp = packet[TCP]
            flags = int(tcp.flags)

            is_initial_syn = (
                bool(flags & 0x02)
                and not bool(flags & 0x10)
            )

            if is_initial_syn:
                sender = (
                    data["src_ip"],
                    data["src_port"]
                )

                signature = (
                    sender,
                    int(tcp.seq)
                )

                previous = self.initial_syn.get(key)

                if key in self.flows:
                    if previous is None:
                        self._detach_one(
                            key,
                            "INITIAL_SYN_AFTER_MIDSTREAM"
                        )
                    elif signature != previous:
                        self._detach_one(
                            key,
                            "NEW_TCP_SYN_SEQUENCE"
                        )

                self.initial_syn.setdefault(
                    key,
                    signature
                )

        self.flows[key].append(packet)

        self.last_seen[key] = max(
            self.last_seen.get(key, timestamp),
            timestamp
        )

        return key


def make_packet(timestamp, flags, seq, reverse=False):
    if reverse:
        src, dst = "192.168.1.20", "192.168.1.10"
        sport, dport = 443, 50000
    else:
        src, dst = "192.168.1.10", "192.168.1.20"
        sport, dport = 50000, 443

    pkt = IP(src=src, dst=dst) / TCP(
        sport=sport,
        dport=dport,
        flags=flags,
        seq=seq,
        window=1024
    )

    pkt = IP(bytes(pkt))
    pkt.time = timestamp

    return pkt


def run_case(name, specs):
    manager = CandidateFlowManagerV2(
        inactivity_timeout=5.0
    )

    for spec in specs:
        manager.add_packet(make_packet(**spec))

    active = [
        [float(p.time) for p in packets]
        for packets in manager.flows.values()
    ]

    detached = [
        {
            "reason": reason,
            "timestamps": [float(p.time) for p in packets]
        }
        for _, packets, reason in manager.ready_flows
    ]

    return {
        "scenario": name,
        "active": active,
        "detached": detached,
        "last_seen": list(manager.last_seen.values()),
    }


scenarios = [
    run_case(
        "out_of_order_timestamps",
        [
            {"timestamp": 10.0, "flags": "S", "seq": 100},
            {"timestamp": 9.0, "flags": "A", "seq": 101},
            {"timestamp": 14.5, "flags": "A", "seq": 102},
        ]
    ),
    run_case(
        "repeated_identical_syn",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {"timestamp": 0.1, "flags": "S", "seq": 100},
            {"timestamp": 0.2, "flags": "S", "seq": 100},
        ]
    ),
    run_case(
        "opposite_direction_syn",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {
                "timestamp": 0.1,
                "flags": "S",
                "seq": 900,
                "reverse": True
            },
        ]
    ),
    run_case(
        "midstream_then_syn",
        [
            {"timestamp": 0.0, "flags": "A", "seq": 101},
            {"timestamp": 0.1, "flags": "PA", "seq": 102},
            {"timestamp": 0.2, "flags": "S", "seq": 500},
        ]
    ),
    run_case(
        "normal_connection",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {"timestamp": 0.1, "flags": "A", "seq": 101},
            {"timestamp": 1.0, "flags": "PA", "seq": 102},
        ]
    ),
]

print("=" * 76)
print("STEP 146 - REFINED LIFECYCLE PROTOTYPE")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Active:", result["active"])
    print("Detached:", result["detached"])
    print("Last seen:", result["last_seen"])

out_of_order, retransmission, opposite, midstream, normal = scenarios

assert out_of_order["active"] == [[10.0, 9.0, 14.5]]
assert out_of_order["detached"] == []
assert out_of_order["last_seen"] == [14.5]

assert retransmission["active"] == [[0.0, 0.1, 0.2]]
assert retransmission["detached"] == []

assert opposite["active"] == [[0.1]]
assert opposite["detached"][0]["reason"] == (
    "NEW_TCP_SYN_SEQUENCE"
)

assert midstream["active"] == [[0.2]]
assert midstream["detached"][0]["reason"] == (
    "INITIAL_SYN_AFTER_MIDSTREAM"
)

assert normal["active"] == [[0.0, 0.1, 1.0]]
assert normal["detached"] == []

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 146,
        "status": "PASS",
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 146 PASSED")
print("Refined lifecycle behavior validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
