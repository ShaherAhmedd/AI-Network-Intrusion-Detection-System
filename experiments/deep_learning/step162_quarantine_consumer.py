from pathlib import Path
from collections import deque
from scapy.all import PcapReader, IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2


def load_class(filename, name, namespace):
    path = EXP / filename
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))

    node = next(
        n for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == name
    )

    exec(
        compile(
            ast.Module(body=[node], type_ignores=[]),
            str(path),
            "exec"
        ),
        namespace
    )

    return namespace[name]


ns = {
    "live_detection": live_detection,
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "IP": IP,
    "TCP": TCP,
    "deque": deque,
}

V3 = load_class(
    "step158_v3_prototype.py",
    "CandidateFlowManagerV3",
    ns
)

ns["V3"] = V3

V4 = load_class(
    "step160_late_syn_prototype.py",
    "CandidateFlowManagerV4",
    ns
)


class AuditSink:
    def __init__(self):
        self.records = []
        self.fail_next = False

    def write(self, item):
        if self.fail_next:
            self.fail_next = False
            raise IOError("Simulated audit sink failure")

        self.records.append(item)


class ExperimentalAdapter:
    def __init__(self, capacity=2):
        self.manager = V4(
            inactivity_timeout=5.0,
            max_syn_history=16,
            max_quarantine=capacity
        )
        self.sink = AuditSink()
        self.rejected = deque()
        self.received = 0
        self.retried = 0
        self.sink_failures = 0

    def drain_one(self):
        if not self.manager.quarantine:
            return False

        # Peek first. Remove only after successful sink write.
        item = self.manager.quarantine[0]

        try:
            self.sink.write(item)
        except IOError:
            self.sink_failures += 1
            return False

        self.manager.quarantine.popleft()
        return True

    def accept(self, packet):
        self.received += 1

        try:
            self.manager.add_packet(packet)
        except OverflowError:
            self.rejected.append(packet)

    def recover(self):
        # First free capacity by delivering quarantine records.
        while self.manager.quarantine:
            if not self.drain_one():
                return False

        while self.rejected:
            packet = self.rejected[0]

            try:
                self.manager.add_packet(packet)
            except OverflowError:
                if not self.drain_one():
                    return False
                continue

            self.rejected.popleft()
            self.retried += 1

        while self.manager.quarantine:
            if not self.drain_one():
                return False

        return True

    def accounting(self):
        manager = self.manager

        active = sum(
            len(flow) for flow in manager.flows.values()
        )

        detached = sum(
            len(flow)
            for _, flow, _ in manager.ready_flows
        )

        return {
            "received": self.received,
            "active": active,
            "detached": detached,
            "quarantine": len(manager.quarantine),
            "rejected": len(self.rejected),
            "audit_sink": len(self.sink.records),
            "total_accounted": (
                active
                + detached
                + len(manager.quarantine)
                + len(self.rejected)
                + len(self.sink.records)
            )
        }


with PcapReader(
    str(ROOT / "captures/ids_lab_capture.pcap")
) as reader:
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


def clone(timestamp, offset=0):
    pkt = IP(bytes(syn[IP]))

    if offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + offset
        ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))

    pkt.time = float(timestamp)
    return pkt


adapter = ExperimentalAdapter(capacity=2)

sequence = [
    clone(0.0, 0),
    clone(0.1, 100000),
    clone(0.2, 200000),
    clone(0.3, 0),
    clone(0.4, 100000),
    clone(0.5, 0),
    clone(0.6, 100000),
]

for packet in sequence:
    adapter.accept(packet)

before = adapter.accounting()

assert before["received"] == 7
assert before["total_accounted"] == 7
assert before["quarantine"] == 2
assert before["rejected"] == 2

print("=" * 76)
print("STEP 162 - EXPERIMENTAL QUARANTINE CONSUMER")
print("=" * 76)

print("\nBEFORE RECOVERY")
print(before)

# Simulate a temporary failure in the audit sink.
adapter.sink.fail_next = True

first_recovery = adapter.recover()
after_failure = adapter.accounting()

assert first_recovery is False
assert after_failure["total_accounted"] == 7
assert after_failure["quarantine"] == 2
assert after_failure["rejected"] == 2
assert adapter.sink_failures == 1

print("\nAFTER SIMULATED SINK FAILURE")
print(after_failure)
print("Recovery paused safely: YES")

# Retry when sink is available.
second_recovery = adapter.recover()
after_recovery = adapter.accounting()

assert second_recovery is True
assert after_recovery["total_accounted"] == 7
assert after_recovery["quarantine"] == 0
assert after_recovery["rejected"] == 0
assert after_recovery["audit_sink"] == 4
assert adapter.retried == 2

print("\nAFTER SUCCESSFUL RECOVERY")
print(after_recovery)
print("Rejected packets retried:", adapter.retried)
print("Audit records delivered:", len(adapter.sink.records))

report = {
    "step": 162,
    "status": "PASS",
    "before_recovery": before,
    "after_sink_failure": after_failure,
    "after_recovery": after_recovery,
    "sink_failures": adapter.sink_failures,
    "retries": adapter.retried,
    "audit_records": [
        {
            "reason": item["reason"],
            "timestamp": float(item["packet"].time),
            "sequence": int(item["packet"][TCP].seq)
        }
        for item in adapter.sink.records
    ],
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

output = EXP / "step162_quarantine_consumer.json"

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 162 PASSED")
print("Packet conservation: PASS")
print("Sink failure handling: PASS")
print("Rejected packet recovery: PASS")
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
