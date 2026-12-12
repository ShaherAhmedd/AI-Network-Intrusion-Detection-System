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
    source = path.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)

    node = next(
        (
            n for n in tree.body
            if isinstance(n, ast.ClassDef)
            and n.name == class_name
        ),
        None
    )

    if node is None:
        raise RuntimeError(
            f"{class_name} missing from {filename}"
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


def clone(timestamp, offset=0):
    packet = IP(bytes(syn[IP]))

    if offset:
        packet[TCP].seq = (
            int(packet[TCP].seq) + offset
        ) % (2 ** 32)

        if "chksum" in packet[IP].fields:
            del packet[IP].chksum

        if "chksum" in packet[TCP].fields:
            del packet[TCP].chksum

        packet = IP(bytes(packet))

    packet.time = float(timestamp)
    return packet


engine = live_detection.LiveDetectionEngine(
    inactivity_timeout=5.0,
    check_interval=1.0,
    termination_aware=False,
    lifecycle_v2=False
)

# Experimental injection only.
engine.flow_manager = V4(
    inactivity_timeout=5.0,
    max_syn_history=16,
    max_quarantine=4
)

sequence = [
    clone(0.0, 0),
    clone(0.1, 100000),
    clone(0.2, 200000),
    clone(0.3, 0),
    clone(0.4, 100000)
]

for packet in sequence:
    engine.process_packet(packet)

manager = engine.flow_manager

assert len(manager.ready_flows) == 2
assert len(manager.flows) == 1
assert len(manager.quarantine) == 2

print("=" * 76)
print("STEP 164 - ENGINE WORKER INTEGRATION TEST")
print("=" * 76)

print("\n[1] ENGINE PACKET INGESTION")
print("Input packets:", len(sequence))
print("Detached flows:", len(manager.ready_flows))
print("Active flows:", len(manager.flows))
print("Quarantined packets:", len(manager.quarantine))


# Use real engine expiration/retry code.
# Mock only the inference function.
calls = []
fail_first = {"value": True}


def fake_inference(flow_packets):
    calls.append(len(flow_packets))

    if fail_first["value"]:
        fail_first["value"] = False
        raise RuntimeError("Simulated inference failure")

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


# Make the synthetic active flow eligible for expiration.
# Detached flows from SYN boundaries are already queued.
with engine.lock:
    for key in list(manager.last_seen):
        manager.last_seen[key] = time.time() - 100.0

with patch.object(
    live_detection,
    "analyze_packet_flow",
    side_effect=fake_inference
):
    print("\n[2] FIRST INFERENCE ATTEMPT")

    first_failed = False

    try:
        engine.check_expired_flows()
    except RuntimeError as exc:
        first_failed = True
        print("Simulated failure caught:", exc)

    pending_after_failure = len(
        engine._pending_expired_flows
    )

    print("Inference failure detected:", first_failed)
    print("Pending retry flows:", pending_after_failure)

    assert first_failed
    assert pending_after_failure >= 1

    print("\n[3] RETRY RECOVERY")

    results = engine.check_expired_flows()

    pending_after_retry = len(
        engine._pending_expired_flows
    )

    print("Results returned:", len(results))
    print("Pending retry flows:", pending_after_retry)
    print("Inference calls:", calls)

    assert pending_after_retry == 0
    assert len(results) == 3


print("\n[4] QUARANTINE ACCOUNTING")

quarantined = len(manager.quarantine)

print("Quarantined packets:", quarantined)
print("Inference results:", len(results))

assert quarantined == 2

# Quarantine is not processed by the engine worker.
print("Quarantine automatically processed: NO")

report = {
    "step": 164,
    "status": "PASS",
    "input_packets": len(sequence),
    "inference_failure_detected": first_failed,
    "pending_after_failure": pending_after_failure,
    "pending_after_retry": pending_after_retry,
    "inference_calls": calls,
    "successful_flow_results": len(results),
    "quarantined_packets": quarantined,
    "quarantine_processed_by_worker": False,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

output = EXP / "step164_worker_integration.json"

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 164 PASSED")
print("Engine inference retry: PASS")
print("Quarantine isolation: CONFIRMED")
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
