from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP
import importlib.util
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PROTOTYPE = ROOT / "experiments/deep_learning/step158_v3_prototype.py"
OUTPUT = ROOT / "experiments/deep_learning/step159_membership_audit.json"

# Load only the V3 class definition, without executing
# STEP 158's top-level experiment.
import ast

source = PROTOTYPE.read_text(encoding="utf-8-sig")
tree = ast.parse(source)

v3_node = next(
    node for node in tree.body
    if isinstance(node, ast.ClassDef)
    and node.name == "CandidateFlowManagerV3"
)

class_source = ast.get_source_segment(source, v3_node)

namespace = {
    "live_detection": live_detection,
}

from feature_extraction import packet_to_tracker_input_v2
from scapy.all import TCP, IP

namespace.update({
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "TCP": TCP,
    "IP": IP,
})

exec(class_source, namespace)

CandidateFlowManagerV3 = namespace["CandidateFlowManagerV3"]

with PcapReader(
    str(ROOT / "captures/ids_lab_capture.pcap")
) as reader:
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

from live_detection import NetworkFlowManager

key = NetworkFlowManager().get_flow_key(
    packet_to_tracker_input_v2(syn)
)

response = next(
    p for p in packets
    if NetworkFlowManager().get_flow_key(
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


def packet_info(packet):
    return {
        "timestamp": float(packet.time),
        "seq": int(packet[TCP].seq),
        "flags": str(packet[TCP].flags),
        "src": packet[IP].src,
        "dst": packet[IP].dst,
    }


def inspect(name, sequence):
    manager = CandidateFlowManagerV3(
        inactivity_timeout=5.0
    )

    for packet in sequence:
        manager.add_packet(packet)

    detached = [
        {
            "reason": reason,
            "packets": [
                packet_info(p)
                for p in flow_packets
            ],
        }
        for _, flow_packets, reason in manager.ready_flows
    ]

    active = [
        {
            "packets": [
                packet_info(p)
                for p in flow_packets
            ]
        }
        for flow_packets in manager.flows.values()
    ]

    preserved = (
        sum(len(x["packets"]) for x in detached)
        + sum(len(x["packets"]) for x in active)
    )

    assert preserved == len(sequence)

    return {
        "scenario": name,
        "input_packets": len(sequence),
        "detached": detached,
        "active": active,
        "syn_history_entries": sum(
            len(history)
            for history in manager.syn_history.values()
        ),
        "preserved_packets": preserved,
    }


scenarios = [
    inspect(
        "late_old_syn_after_new_syn",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, 100000),
            clone(syn, 0.3),
        ]
    ),
    inspect(
        "inactivity_resets_history",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 10.0, 100000),
        ]
    ),
    inspect(
        "repeated_syn_signature",
        [
            clone(syn, 0.0),
            clone(syn, 0.1),
            clone(syn, 0.2),
            clone(syn, 0.3),
        ]
    ),
]

print("=" * 76)
print("STEP 159 - V3 PACKET MEMBERSHIP AUDIT")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Input packets:", result["input_packets"])

    for index, flow in enumerate(result["detached"], 1):
        print(
            f"Detached flow {index}:",
            flow["reason"]
        )

        for packet in flow["packets"]:
            print(
                " ",
                packet["timestamp"],
                packet["flags"],
                packet["seq"]
            )

    for index, flow in enumerate(result["active"], 1):
        print(f"Active flow {index}:")

        for packet in flow["packets"]:
            print(
                " ",
                packet["timestamp"],
                packet["flags"],
                packet["seq"]
            )

    print(
        "SYN history entries:",
        result["syn_history_entries"]
    )

    print(
        "Preserved packets:",
        result["preserved_packets"]
    )


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 159,
        "status": "COMPLETE",
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 159 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
