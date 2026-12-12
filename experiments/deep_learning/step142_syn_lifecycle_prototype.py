from pathlib import Path
from scapy.all import IP, TCP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import AutoDetectionFlowManager

OUTPUT = ROOT / "experiments/deep_learning/step142_syn_lifecycle_prototype.json"


class CandidateFlowManager(AutoDetectionFlowManager):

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
        from feature_extraction import packet_to_tracker_input_v2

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

                if (
                    key in self.flows
                    and previous is not None
                    and signature != previous
                ):
                    self._detach_one(
                        key,
                        "NEW_TCP_SYN_SEQUENCE"
                    )

                self.initial_syn.setdefault(
                    key,
                    signature
                )

        self.flows[key].append(packet)
        self.last_seen[key] = timestamp

        return key


def packet(timestamp, flags, seq):
    pkt = (
        IP(
            src="192.168.1.10",
            dst="192.168.1.20"
        )
        /
        TCP(
            sport=50000,
            dport=443,
            flags=flags,
            seq=seq,
            window=1024
        )
    )

    # Serialize and reconstruct the synthetic packet so Scapy
    # populates IP.len, IP.ihl, and TCP.dataofs.
    pkt = IP(bytes(pkt))
    pkt.time = timestamp
    return pkt


def run_scenario(name, specifications):
    manager = CandidateFlowManager()

    for timestamp, flags, seq in specifications:
        manager.add_packet(
            packet(timestamp, flags, seq)
        )

    active = [
        [float(pkt.time) for pkt in packets]
        for packets in manager.flows.values()
    ]

    detached = [
        {
            "reason": reason,
            "timestamps": [
                float(pkt.time)
                for pkt in packets
            ]
        }
        for _, packets, reason in manager.ready_flows
    ]

    return {
        "scenario": name,
        "active": active,
        "detached": detached
    }


scenarios = [
    run_scenario(
        "normal_connection",
        [
            (0.0, "S", 100),
            (0.1, "A", 101),
            (1.0, "PA", 101)
        ]
    ),
    run_scenario(
        "syn_retransmission",
        [
            (0.0, "S", 100),
            (0.1, "S", 100),
            (0.2, "A", 101)
        ]
    ),
    run_scenario(
        "new_syn_different_sequence",
        [
            (0.0, "S", 100),
            (0.1, "FA", 101),
            (0.2, "S", 500)
        ]
    ),
    run_scenario(
        "expired_flow_before_append",
        [
            (0.0, "S", 100),
            (0.1, "A", 101),
            (10.0, "S", 500)
        ]
    ),
]

print("=" * 76)
print("STEP 142 - RETRANSMISSION-AWARE LIFECYCLE PROTOTYPE")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Active:", result["active"])
    print("Detached:", result["detached"])


normal, retransmission, new_syn, expired = scenarios

assert normal["active"] == [[0.0, 0.1, 1.0]]
assert normal["detached"] == []

assert retransmission["active"] == [[0.0, 0.1, 0.2]]
assert retransmission["detached"] == []

assert new_syn["active"] == [[0.2]]
assert new_syn["detached"][0]["reason"] == (
    "NEW_TCP_SYN_SEQUENCE"
)

assert expired["active"] == [[10.0]]
assert expired["detached"][0]["reason"] == (
    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
)

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps({
        "step": 142,
        "status": "PASS",
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 142 PASSED")
print("All four lifecycle scenarios validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
