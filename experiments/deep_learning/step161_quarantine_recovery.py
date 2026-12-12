from pathlib import Path
from collections import deque
from scapy.all import PcapReader, IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2

SOURCE = ROOT / "experiments/deep_learning/step160_late_syn_prototype.py"
PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = ROOT / "experiments/deep_learning/step161_quarantine_recovery.json"

source = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(source)

classes = {
    node.name: node
    for node in tree.body
    if isinstance(node, ast.ClassDef)
}

namespace = {
    "live_detection": live_detection,
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "IP": IP,
    "TCP": TCP,
    "deque": deque,
}

for name in [
    "CandidateFlowManagerV3",
    "CandidateFlowManagerV4"
]:
    node = classes.get(name)

    if node is None:
        raise RuntimeError(f"Missing prototype class: {name}")

    exec(
        ast.get_source_segment(source, node),
        namespace
    )

V4 = namespace["CandidateFlowManagerV4"]

with PcapReader(str(PCAP)) as reader:
    packets = [
        p.copy()
        for p in reader
        if IP in p and TCP in p
    ]

syn = next(
    p for p in packets
    if int(p[TCP].flags) & 0x02
    and not (int(p[TCP].flags) & 0x10)
)

def clone(packet, timestamp, seq_offset=0):
    pkt = IP(bytes(packet[IP]))

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))

    pkt.time = float(timestamp)
    return pkt


def accounted(manager):
    return (
        sum(len(p) for p in manager.flows.values())
        + sum(
            len(p)
            for _, p, _ in manager.ready_flows
        )
        + len(manager.quarantine)
    )


manager = V4(
    inactivity_timeout=5.0,
    max_syn_history=4,
    max_quarantine=2
)

# Establish three different SYN signatures.
initial = [
    clone(syn, 0.0, 0),
    clone(syn, 0.1, 100000),
    clone(syn, 0.2, 200000),
]

for packet in initial:
    manager.add_packet(packet)

assert accounted(manager) == 3

# Older signatures should enter quarantine.
late_1 = clone(syn, 0.3, 0)
late_2 = clone(syn, 0.4, 100000)
late_3 = clone(syn, 0.5, 0)

manager.add_packet(late_1)
manager.add_packet(late_2)

assert len(manager.quarantine) == 2
assert accounted(manager) == 5

overflow_detected = False

try:
    manager.add_packet(late_3)
except OverflowError as exc:
    overflow_detected = True
    overflow_message = str(exc)

assert overflow_detected
assert len(manager.quarantine) == 2
assert accounted(manager) == 5

# The rejected packet remains with the caller.
rejected_packet = late_3

# Simulate an external consumer draining quarantine.
drained = []

while manager.quarantine:
    drained.append(manager.quarantine.popleft())

assert len(drained) == 2
assert len(manager.quarantine) == 0

# Retry the previously rejected packet.
manager.add_packet(rejected_packet)

assert len(manager.quarantine) == 1

total_accounted = (
    accounted(manager) + len(drained)
)

assert total_accounted == 6

# Confirm that the retry did not alter active flow
# membership or create an extra detached flow.
assert len(manager.flows) == 1
assert len(manager.ready_flows) == 2

report = {
    "step": 161,
    "status": "PASS",
    "initial_packets": 3,
    "quarantine_capacity": 2,
    "overflow_detected": overflow_detected,
    "overflow_message": overflow_message,
    "drained_packets": len(drained),
    "retried_packets": 1,
    "remaining_quarantine": len(manager.quarantine),
    "active_flows": len(manager.flows),
    "detached_flows": len(manager.ready_flows),
    "total_accounted_packets": total_accounted,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("=" * 76)
print("STEP 161 - QUARANTINE OVERFLOW AND RECOVERY")
print("=" * 76)

for key, value in report.items():
    print(f"{key}: {value}")

print("\nSTEP 161 PASSED")
