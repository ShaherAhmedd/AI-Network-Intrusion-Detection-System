from pathlib import Path
from collections import Counter
from threading import Lock
from unittest.mock import patch
from scapy.all import PcapReader, IP, TCP
import json
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = EXP / "step169_repeated_failure_recovery.json"

with PcapReader(str(PCAP)) as reader:
    tcp_packets = [
        packet.copy()
        for packet in reader
        if IP in packet and TCP in packet
    ]

syn = next(
    packet for packet in tcp_packets
    if int(packet[TCP].flags) & 0x02
    and not (int(packet[TCP].flags) & 0x10)
)


def make_packet(index):
    packet = IP(bytes(syn[IP]))
    packet[TCP].sport = 30000 + index
    packet[TCP].seq = (
        int(packet[TCP].seq) + index * 100
    ) % (2 ** 32)

    for layer in (packet[IP], packet[TCP]):
        if "chksum" in layer.fields:
            del layer.chksum

    packet = IP(bytes(packet))
    packet.time = time.time()
    packet._audit_id = index

    return packet


engine = live_detection.LiveDetectionEngine(
    inactivity_timeout=0.2,
    check_interval=0.05,
    termination_aware=False,
    lifecycle_v2=False
)

lock = Lock()
attempt_ids = []
successful_ids = []
failure_count = 3
total_packets = 12


def mock_inference(flow_packets):
    ids = [packet._audit_id for packet in flow_packets]

    with lock:
        attempt_ids.extend(ids)

        if len(attempt_ids) <= failure_count:
            raise RuntimeError(
                "Simulated repeated inference failure"
            )

        successful_ids.extend(ids)

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


print("=" * 76)
print("STEP 169 - REPEATED FAILURE AND RETRY ORDER")
print("=" * 76)

# Submit all flows before starting the worker.
# This makes initial flow order deterministic.
for index in range(total_packets):
    engine.process_packet(make_packet(index))

print("\n[1] INITIAL STATE")
print("Submitted packets:", total_packets)
print("Active flows:", engine.get_active_flow_count())

assert engine.get_active_flow_count() == total_packets

# Ensure all flows are eligible for expiration.
with engine.lock:
    for key in list(engine.flow_manager.last_seen):
        engine.flow_manager.last_seen[key] = (
            time.time() - 100
        )

timed_out = False
stop_exception = None
worker_alive_after_stop = None

with patch.object(
    live_detection,
    "analyze_packet_flow",
    side_effect=mock_inference
):
    engine.start()

    try:
        deadline = time.monotonic() + 8.0

        while time.monotonic() < deadline:
            with lock:
                completed = len(successful_ids)

            if completed == total_packets:
                break

            time.sleep(0.05)
        else:
            timed_out = True

    finally:
        try:
            engine.stop()
        except Exception as exc:
            stop_exception = repr(exc)

        worker = getattr(engine, "worker", None)

        worker_alive_after_stop = (
            worker.is_alive()
            if worker is not None
            else False
        )

with lock:
    attempts = list(attempt_ids)
    successes = list(successful_ids)

with engine.lock:
    manager = engine.flow_manager

    remaining_active = sum(
        len(flow)
        for flow in manager.flows.values()
    )

    remaining_detached = sum(
        len(flow)
        for _, flow, _ in manager.ready_flows
    )

    remaining_pending = sum(
        len(flow)
        for _, flow, _ in engine._pending_expired_flows
    )

expected_ids = list(range(total_packets))
expected_attempts = (
    [0] * (failure_count + 1)
    + list(range(1, total_packets))
)

missing = sorted(set(expected_ids) - set(successes))

duplicates = sorted(
    packet_id
    for packet_id, count in Counter(successes).items()
    if count != 1
)

unexpected = sorted(set(successes) - set(expected_ids))

print("\n[2] INFERENCE RETRY SEQUENCE")
print("Actual attempts:", attempts)
print("Expected attempts:", expected_attempts)
print("Successful order:", successes)
print("Expected order:", expected_ids)

print("\n[3] RECOVERY")
print("Simulated failures:", failure_count)
print("Total inference attempts:", len(attempts))
print("Successful packets:", len(successes))
print("Timed out:", timed_out)

print("\n[4] SHUTDOWN AND ACCOUNTING")
print("Worker alive after stop:", worker_alive_after_stop)
print("Stop exception:", stop_exception)
print("Missing IDs:", missing)
print("Duplicate IDs:", duplicates)
print("Unexpected IDs:", unexpected)
print("Remaining active:", remaining_active)
print("Remaining detached:", remaining_detached)
print("Remaining pending:", remaining_pending)

checks = {
    "all_packets_analyzed": len(successes) == total_packets,
    "three_failures_recovered": (
        len(attempts) == total_packets + failure_count
    ),
    "retry_order_preserved": attempts == expected_attempts,
    "successful_order_preserved": successes == expected_ids,
    "no_missing_packets": not missing,
    "no_duplicate_packets": not duplicates,
    "no_unexpected_packets": not unexpected,
    "no_timeout": not timed_out,
    "worker_stopped": not worker_alive_after_stop,
    "stop_without_exception": stop_exception is None,
    "no_active_packets": remaining_active == 0,
    "no_detached_packets": remaining_detached == 0,
    "no_pending_packets": remaining_pending == 0
}

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 169,
    "status": status,
    "total_packets": total_packets,
    "simulated_failures": failure_count,
    "attempt_ids": attempts,
    "expected_attempts": expected_attempts,
    "successful_ids": successes,
    "missing_ids": missing,
    "duplicate_ids": duplicates,
    "unexpected_ids": unexpected,
    "remaining_active": remaining_active,
    "remaining_detached": remaining_detached,
    "remaining_pending": remaining_pending,
    "timed_out": timed_out,
    "worker_alive_after_stop": worker_alive_after_stop,
    "stop_exception": stop_exception,
    "checks": checks,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n[5] VALIDATION CHECKS")
for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

print("\n" + "=" * 76)
print("STEP 169:", status)
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError(
        "STEP 169 failed. Inspect the validation checks."
    )
