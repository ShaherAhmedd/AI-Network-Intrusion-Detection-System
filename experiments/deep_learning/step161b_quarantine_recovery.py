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

EXPERIMENTS = ROOT / "experiments/deep_learning"
PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = EXPERIMENTS / "step161b_quarantine_recovery.json"


def load_class(filename, class_name, namespace):
    path = EXPERIMENTS / filename
    source = path.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)

    node = next(
        (
            node for node in tree.body
            if isinstance(node, ast.ClassDef)
            and node.name == class_name
        ),
        None
    )

    if node is None:
        raise RuntimeError(
            f"{class_name} not found in {filename}"
        )

    exec(
        compile(
            ast.Module(body=[node], type_ignores=[]),
            str(path),
            "exec"
        ),
        namespace
    )

    return namespace[class_name]


namespace = {
    "live_detection": live_detection,
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "IP": IP,
    "TCP": TCP,
    "deque": deque,
}

V3 = load_class(
    "step158_v3_prototype.py",
    "CandidateFlowManagerV3",
    namespace
)

namespace["V3"] = V3

V4 = load_class(
    "step160_late_syn_prototype.py",
    "CandidateFlowManagerV4",
    namespace
)

print("=" * 76)
print("STEP 161B - CORRECTED QUARANTINE OVERFLOW TEST")
print("=" * 76)
print("V3 loaded:", V3.__name__)
print("V4 loaded:", V4.__name__)


with PcapReader(str(PCAP)) as reader:
    packets = [
        packet.copy()
        for packet in reader
        if IP in packet and TCP in packet
    ]

syn = next(
    packet for packet in packets
    if int(packet[TCP].flags) & 0x02
    and not (int(packet[TCP].flags) & 0x10)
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

    assert IP in pkt and TCP in pkt
    return pkt


def accounted(manager):
    return (
        sum(
            len(flow)
            for flow in manager.flows.values()
        )
        + sum(
            len(flow)
            for _, flow, _ in manager.ready_flows
        )
        + len(manager.quarantine)
    )


manager = V4(
    inactivity_timeout=5.0,
    max_syn_history=4,
    max_quarantine=2
)

initial = [
    clone(syn, 0.0, 0),
    clone(syn, 0.1, 100000),
    clone(syn, 0.2, 200000),
]

for packet in initial:
    manager.add_packet(packet)

assert accounted(manager) == 3
assert len(manager.ready_flows) == 2

print("\nInitial SYN signatures: 3")
print("Detached flows:", len(manager.ready_flows))
print("Accounted packets:", accounted(manager))


late_packets = [
    clone(syn, 0.3, 0),
    clone(syn, 0.4, 100000),
    clone(syn, 0.5, 0),
]

manager.add_packet(late_packets[0])
manager.add_packet(late_packets[1])

assert len(manager.quarantine) == 2
assert accounted(manager) == 5

print("\nQuarantine filled:", len(manager.quarantine))


overflow_detected = False
overflow_message = None

try:
    manager.add_packet(late_packets[2])
except OverflowError as exc:
    overflow_detected = True
    overflow_message = str(exc)

assert overflow_detected
assert len(manager.quarantine) == 2
assert accounted(manager) == 5

print("Overflow detected: YES")
print("Overflow message:", overflow_message)
print("Rejected packet retained by caller: YES")


rejected_packet = late_packets[2]

drained = []

while manager.quarantine:
    drained.append(manager.quarantine.popleft())

assert len(drained) == 2
assert len(manager.quarantine) == 0

print("\nQuarantine drained:", len(drained))


manager.add_packet(rejected_packet)

assert len(manager.quarantine) == 1

total_accounted = accounted(manager) + len(drained)

assert total_accounted == 6
assert len(manager.flows) == 1
assert len(manager.ready_flows) == 2

assert sum(
    len(history)
    for history in manager.syn_history.values()
) <= 4

report = {
    "step": "161B",
    "status": "PASS",
    "initial_packets": 3,
    "late_packets": 3,
    "quarantine_capacity": 2,
    "overflow_detected": overflow_detected,
    "overflow_message": overflow_message,
    "drained_packets": len(drained),
    "retried_packets": 1,
    "remaining_quarantine": len(manager.quarantine),
    "active_flows": len(manager.flows),
    "detached_flows": len(manager.ready_flows),
    "history_entries": sum(
        len(history)
        for history in manager.syn_history.values()
    ),
    "total_accounted_packets": total_accounted,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 161B PASSED")
print("Overflow handling: PASS")
print("Rejected packet retry: PASS")
print("Packet accounting: PASS")
print("Total accounted packets:", total_accounted)
print("History limit: PASS")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
