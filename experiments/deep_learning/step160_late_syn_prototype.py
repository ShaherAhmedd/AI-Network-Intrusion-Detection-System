from pathlib import Path
from collections import deque, Counter
from scapy.all import PcapReader, IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2

SOURCE = ROOT / "experiments/deep_learning/step158_v3_prototype.py"
OUTPUT = ROOT / "experiments/deep_learning/step160_late_syn_prototype.json"
PCAP = ROOT / "captures/ids_lab_capture.pcap"

source = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(source)

node = next(
    n for n in tree.body
    if isinstance(n, ast.ClassDef)
    and n.name == "CandidateFlowManagerV3"
)

namespace = {
    "live_detection": live_detection,
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "IP": IP,
    "TCP": TCP,
}

exec(ast.get_source_segment(source, node), namespace)
V3 = namespace["CandidateFlowManagerV3"]


class CandidateFlowManagerV4(V3):
    """
    Experimental late-SYN quarantine.

    Quarantined packets are preserved separately,
    not included in active ML flow features.
    """

    def __init__(
        self,
        inactivity_timeout=5.0,
        max_syn_history=16,
        max_quarantine=128
    ):
        super().__init__(
            inactivity_timeout=inactivity_timeout
        )

        self.max_syn_history = max_syn_history
        self.max_quarantine = max_quarantine

        self.syn_order = {}
        self.quarantine = deque()
        self.quarantine_overflow = 0

    def _detach_one(self, key, reason):
        super()._detach_one(key, reason)

        if reason == "INACTIVITY_TIMEOUT_BEFORE_APPEND":
            self.syn_order.pop(key, None)

    def add_packet(self, packet):
        data = packet_to_tracker_input_v2(packet)
        key = self.get_flow_key(data)
        timestamp = float(packet.time)

        if key in self.flows:
            last = self.last_seen.get(key, timestamp)

            if timestamp - last >= self.inactivity_timeout:
                self._detach_one(
                    key,
                    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
                )

        is_initial_syn = (
            TCP in packet
            and bool(int(packet[TCP].flags) & 0x02)
            and not bool(int(packet[TCP].flags) & 0x10)
        )

        if is_initial_syn:
            signature = (
                packet[IP].src,
                int(packet[TCP].sport),
                int(packet[TCP].seq)
            )

            history = self.syn_history.setdefault(key, set())
            order = self.syn_order.setdefault(key, deque())

            current = self.current_syn.get(key)

            if (
                signature in history
                and current is not None
                and signature != current
            ):
                if len(self.quarantine) >= self.max_quarantine:
                    self.quarantine_overflow += 1
                    raise OverflowError(
                        "Late-SYN quarantine capacity exceeded; "
                        "packet was not accepted."
                    )

                self.quarantine.append({
                    "key": str(key),
                    "packet": packet,
                    "reason": "LATE_PREVIOUS_SYN"
                })
                return

            if signature not in history:
                if (
                    key in self.flows
                    and current is not None
                    and signature != current
                ):
                    self._detach_one(
                        key,
                        "NEW_TCP_SYN_SEQUENCE"
                    )

                self.current_syn[key] = signature
                history.add(signature)
                order.append(signature)

                while len(order) > self.max_syn_history:
                    oldest = order.popleft()
                    history.discard(oldest)

        live_detection.NetworkFlowManager.add_packet(
            self,
            packet
        )

        self.last_seen[key] = max(
            self.last_seen.get(key, timestamp),
            timestamp
        )


with PcapReader(str(PCAP)) as reader:
    packets = [
        p.copy()
        for p in reader
        if IP in p and TCP in p
    ]

assert packets

syn = next(
    p for p in packets
    if int(p[TCP].flags) & 0x02
    and not (int(p[TCP].flags) & 0x10)
)

key = live_detection.NetworkFlowManager().get_flow_key(
    packet_to_tracker_input_v2(syn)
)

response = next(
    p for p in packets
    if live_detection.NetworkFlowManager().get_flow_key(
        packet_to_tracker_input_v2(p)
    ) == key
    and not (
        int(p[TCP].flags) & 0x02
        and not (int(p[TCP].flags) & 0x10)
    )
)


def clone(packet, timestamp, seq_offset=0):
    pkt = IP(bytes(packet[IP]))

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if int(pkt[TCP].ack):
            pkt[TCP].ack = (
                int(pkt[TCP].ack) + seq_offset
            ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))

    pkt.time = float(timestamp)
    return pkt


def run_case(name, sequence, history_limit=16):
    manager = CandidateFlowManagerV4(
        inactivity_timeout=5.0,
        max_syn_history=history_limit,
        max_quarantine=128
    )

    for packet in sequence:
        manager.add_packet(packet)

    active = [
        [
            {
                "time": float(p.time),
                "seq": int(p[TCP].seq),
                "flags": str(p[TCP].flags)
            }
            for p in flow
        ]
        for flow in manager.flows.values()
    ]

    detached = [
        {
            "reason": reason,
            "packets": [
                {
                    "time": float(p.time),
                    "seq": int(p[TCP].seq),
                    "flags": str(p[TCP].flags)
                }
                for p in flow
            ]
        }
        for _, flow, reason in manager.ready_flows
    ]

    quarantine = [
        {
            "time": float(item["packet"].time),
            "seq": int(item["packet"][TCP].seq),
            "reason": item["reason"]
        }
        for item in manager.quarantine
    ]

    accounted = (
        sum(len(flow) for flow in active)
        + sum(len(item["packets"]) for item in detached)
        + len(quarantine)
    )

    assert accounted == len(sequence)

    return {
        "scenario": name,
        "input_packets": len(sequence),
        "active": active,
        "detached": detached,
        "quarantine": quarantine,
        "history_entries": sum(
            len(v) for v in manager.syn_history.values()
        ),
        "accounted_packets": accounted
    }


cases = [
    run_case(
        "late_old_syn",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, 100000),
            clone(syn, 0.3)
        ]
    ),
    run_case(
        "normal_retransmission",
        [
            clone(syn, 0.0),
            clone(syn, 0.1),
            clone(response, 0.2)
        ]
    ),
    run_case(
        "inactivity_reset",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 10.0, 100000)
        ]
    ),
    run_case(
        "bounded_history",
        [
            clone(syn, i * 0.1, i * 100000)
            for i in range(12)
        ],
        history_limit=4
    )
]

print("=" * 76)
print("STEP 160 - BOUNDED LATE-SYN QUARANTINE PROTOTYPE")
print("=" * 76)

for case in cases:
    print("\nSCENARIO:", case["scenario"])
    print("Input packets:", case["input_packets"])
    print("Active flows:", len(case["active"]))
    print("Detached flows:", len(case["detached"]))
    print("Quarantined packets:", case["quarantine"])
    print("SYN history entries:", case["history_entries"])
    print("Accounted packets:", case["accounted_packets"])

late = cases[0]

assert len(late["quarantine"]) == 1
assert late["quarantine"][0]["seq"] == int(syn[TCP].seq)

assert len(late["active"]) == 1
assert len(late["active"][0]) == 1
assert late["active"][0][0]["seq"] == (
    int(syn[TCP].seq) + 100000
) % (2 ** 32)

assert len(cases[1]["quarantine"]) == 0
assert cases[2]["history_entries"] == 1
assert cases[3]["history_entries"] <= 4

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(
    json.dumps({
        "step": 160,
        "status": "PASS",
        "scenarios": cases,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 160 PASSED")
print("Late SYN isolated from active flow features.")
print("SYN history bounded in tested scenario.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
