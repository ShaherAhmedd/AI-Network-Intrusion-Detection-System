from pathlib import Path
from collections import deque
from unittest.mock import patch
from scapy.all import PcapReader, IP, TCP
import ast
import json
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2


def load_class(filename, class_name, namespace):
    path = EXP / filename
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))

    node = next(
        n for n in tree.body
        if isinstance(n, ast.ClassDef)
        and n.name == class_name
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


class AuditSink:
    def __init__(self):
        self.records = []
        self.fail_next = False

    def write(self, item):
        if self.fail_next:
            self.fail_next = False
            raise IOError("Simulated audit sink failure")

        self.records.append(item)


class EngineAdapter:
    def __init__(self):
        self.engine = live_detection.LiveDetectionEngine(
            inactivity_timeout=5.0,
            lifecycle_v2=False
        )

        self.engine.flow_manager = V4(
            inactivity_timeout=5.0,
            max_syn_history=16,
            max_quarantine=2
        )

        self.sink = AuditSink()
        self.rejected = deque()
        self.received = 0
        self.retried = 0
        self.sink_failures = 0

    def accept(self, packet):
        self.received += 1

        try:
            self.engine.process_packet(packet)
        except OverflowError:
            self.rejected.append(packet)

    def drain_one(self):
        manager = self.engine.flow_manager

        if not manager.quarantine:
            return False

        item = manager.quarantine[0]

        try:
            self.sink.write(item)
        except IOError:
            self.sink_failures += 1
            return False

        manager.quarantine.popleft()
        return True

    def recover(self):
        manager = self.engine.flow_manager

        while manager.quarantine:
            if not self.drain_one():
                return False

        while self.rejected:
            packet = self.rejected[0]

            try:
                self.engine.process_packet(packet)
            except OverflowError:
                if not self.drain_one():
                    return False
                continue

            self.rejected.popleft()
            self.retried += 1

        while manager.quarantine:
            if not self.drain_one():
                return False

        return True

    def accounting(self):
        manager = self.engine.flow_manager

        active = sum(
            len(flow)
            for flow in manager.flows.values()
        )

        detached = sum(
            len(flow)
            for _, flow, _ in manager.ready_flows
        )

        pending = sum(
            len(flow)
            for _, flow, _ in self.engine._pending_expired_flows
        )

        return {
            "received": self.received,
            "active": active,
            "detached": detached,
            "pending_inference": pending,
            "quarantine": len(manager.quarantine),
            "rejected": len(self.rejected),
            "audit_sink": len(self.sink.records),
            "total_accounted": (
                active
                + detached
                + pending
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


adapter = EngineAdapter()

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
print("STEP 165 - ENGINE + QUARANTINE INTEGRATION")
print("=" * 76)

print("\n[1] BEFORE RECOVERY")
print(before)


adapter.sink.fail_next = True

first_recovery = adapter.recover()
after_sink_failure = adapter.accounting()

assert first_recovery is False
assert after_sink_failure["total_accounted"] == 7
assert adapter.sink_failures == 1

print("\n[2] SIMULATED AUDIT FAILURE")
print(after_sink_failure)
print("Recovery paused safely: YES")


second_recovery = adapter.recover()
after_recovery = adapter.accounting()

assert second_recovery is True
assert after_recovery["total_accounted"] == 7
assert after_recovery["quarantine"] == 0
assert after_recovery["rejected"] == 0
assert after_recovery["audit_sink"] == 4

print("\n[3] AUDIT RECOVERY")
print(after_recovery)
print("Rejected packets retried:", adapter.retried)


# Make the remaining active flow eligible for expiration.
with adapter.engine.lock:
    manager = adapter.engine.flow_manager

    for key in list(manager.last_seen):
        manager.last_seen[key] = time.time() - 100.0


inference_calls = []
fail_once = {"value": True}


def mock_inference(flow_packets):
    inference_calls.append(len(flow_packets))

    if fail_once["value"]:
        fail_once["value"] = False
        raise RuntimeError("Simulated inference failure")

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


with patch.object(
    live_detection,
    "analyze_packet_flow",
    side_effect=mock_inference
):
    failure_detected = False

    try:
        adapter.engine.check_expired_flows()
    except RuntimeError:
        failure_detected = True

    assert failure_detected

    pending_after_failure = len(
        adapter.engine._pending_expired_flows
    )

    assert pending_after_failure == 3

    results = adapter.engine.check_expired_flows()

    assert len(results) == 3
    assert len(adapter.engine._pending_expired_flows) == 0


print("\n[4] INFERENCE RETRY")
print("Failure detected:", failure_detected)
print("Pending after failure:", pending_after_failure)
print("Recovered flow results:", len(results))
print("Inference calls:", inference_calls)


# After successful inference, packets are represented
# by completed results rather than active/pending flows.
completed_flow_packets = sum(inference_calls[1:])

final_accounted = (
    completed_flow_packets
    + len(adapter.sink.records)
)

assert final_accounted == 7

print("\n[5] FINAL ACCOUNTING")
print("Completed flow packets:", completed_flow_packets)
print("Audit sink packets:", len(adapter.sink.records))
print("Total accounted:", final_accounted)


report = {
    "step": 165,
    "status": "PASS",
    "before_recovery": before,
    "after_sink_failure": after_sink_failure,
    "after_audit_recovery": after_recovery,
    "inference_failure_detected": failure_detected,
    "pending_after_failure": pending_after_failure,
    "inference_calls": inference_calls,
    "completed_flow_results": len(results),
    "completed_flow_packets": completed_flow_packets,
    "audit_records": len(adapter.sink.records),
    "final_accounted_packets": final_accounted,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

output = EXP / "step165_engine_quarantine_integration.json"

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 165 PASSED")
print("Audit failure recovery: PASS")
print("Inference failure recovery: PASS")
print("Packet conservation: PASS")
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
