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

OUTPUT = EXP / "step170_shutdown_pending_work.json"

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


def make_packet(index):
    pkt = IP(bytes(syn[IP]))

    pkt[TCP].sport = 35000 + index
    pkt[TCP].seq = (
        int(pkt[TCP].seq) + index * 100
    ) % (2 ** 32)

    for layer in (pkt[IP], pkt[TCP]):
        if "chksum" in layer.fields:
            del layer.chksum

    pkt = IP(bytes(pkt))
    pkt.time = time.time()
    pkt._audit_id = index

    return pkt


engine = live_detection.LiveDetectionEngine(
    inactivity_timeout=0.2,
    check_interval=0.05,
    termination_aware=False,
    lifecycle_v2=False
)

TOTAL = 12

for index in range(TOTAL):
    engine.process_packet(make_packet(index))

with engine.lock:
    for key in list(engine.flow_manager.last_seen):
        engine.flow_manager.last_seen[key] = time.time() - 100

failure_attempts = []
success_ids = []
state_lock = Lock()


def always_fail(flow_packets):
    with state_lock:
        failure_attempts.append(
            flow_packets[0]._audit_id
        )

    raise RuntimeError(
        "Simulated persistent inference outage"
    )


def succeed(flow_packets):
    ids = [p._audit_id for p in flow_packets]

    with state_lock:
        success_ids.extend(ids)

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


def snapshot():
    with engine.lock:
        return {
            "active": sum(
                len(flow)
                for flow in engine.flow_manager.flows.values()
            ),
            "detached": sum(
                len(flow)
                for _, flow, _ in engine.flow_manager.ready_flows
            ),
            "pending": sum(
                len(flow)
                for _, flow, _ in engine._pending_expired_flows
            )
        }


print("=" * 76)
print("STEP 170 - SHUTDOWN WITH PENDING WORK")
print("=" * 76)

# Suppress expected simulated-failure traceback logs
# for this experiment only.
import logging

logger = logging.getLogger(live_detection.__name__)
previous_level = logger.level
logger.setLevel(logging.CRITICAL)

try:
    with patch.object(
        live_detection,
        "analyze_packet_flow",
        side_effect=always_fail
    ):
        engine.start()

        deadline = time.monotonic() + 3.0

        while time.monotonic() < deadline:
            with state_lock:
                attempts = len(failure_attempts)

            if attempts >= 2:
                break

            time.sleep(0.02)

        engine.stop()

    after_stop = snapshot()

    with state_lock:
        attempts_before_stop = len(failure_attempts)

    worker = getattr(engine, "worker", None)
    worker_alive = (
        worker.is_alive()
        if worker is not None
        else False
    )

    print("\n[1] PERSISTENT INFERENCE FAILURE")
    print("Failure attempts:", attempts_before_stop)
    print("Worker alive after stop:", worker_alive)
    print("Work remaining:", after_stop)

    assert attempts_before_stop >= 2
    assert not worker_alive

    accounted_before = (
        after_stop["active"]
        + after_stop["detached"]
        + after_stop["pending"]
    )

    assert accounted_before == TOTAL

    print("\n[2] POST-SHUTDOWN ACCOUNTING")
    print("Packets retained in memory:", accounted_before)
    print("Packets expected:", TOTAL)

    # Recovery without relying on worker restart:
    # explicitly invoke the existing retry method.
    with patch.object(
        live_detection,
        "analyze_packet_flow",
        side_effect=succeed
    ):
        recovered_results = engine.check_expired_flows()

    after_recovery = snapshot()

    counts = Counter(success_ids)

    missing = sorted(
        set(range(TOTAL)) - set(success_ids)
    )

    duplicates = sorted(
        packet_id
        for packet_id, count in counts.items()
        if count != 1
    )

    unexpected = sorted(
        set(success_ids) - set(range(TOTAL))
    )

    print("\n[3] MANUAL RECOVERY AFTER STOP")
    print("Recovered flow results:", len(recovered_results))
    print("Successfully analyzed packets:", len(success_ids))
    print("Missing IDs:", missing)
    print("Duplicate IDs:", duplicates)
    print("Unexpected IDs:", unexpected)
    print("Remaining work:", after_recovery)

    checks = {
        "persistent_failures_observed": attempts_before_stop >= 2,
        "worker_stopped": not worker_alive,
        "pending_work_retained_in_memory": accounted_before == TOTAL,
        "manual_recovery_successful": len(success_ids) == TOTAL,
        "no_missing_packets": not missing,
        "no_duplicate_packets": not duplicates,
        "no_unexpected_packets": not unexpected,
        "no_active_packets": after_recovery["active"] == 0,
        "no_detached_packets": after_recovery["detached"] == 0,
        "no_pending_packets": after_recovery["pending"] == 0
    }

    status = (
        "PASS" if all(checks.values()) else "FAIL"
    )

    report = {
        "step": 170,
        "status": status,
        "total_packets": TOTAL,
        "failure_attempts_before_stop": attempts_before_stop,
        "after_stop": after_stop,
        "after_recovery": after_recovery,
        "recovered_results": len(recovered_results),
        "successful_ids": success_ids,
        "missing_ids": missing,
        "duplicate_ids": duplicates,
        "unexpected_ids": unexpected,
        "checks": checks,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }

    OUTPUT.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n[4] VALIDATION")
    for name, passed in checks.items():
        print(
            f"{name}: {'PASS' if passed else 'FAIL'}"
        )

    print("\nSTEP 170:", status)
    print("Report:", OUTPUT)
    print("Production files modified: NO")
    print("Model files modified: NO")
    print("Network settings modified: NO")

    if status != "PASS":
        raise AssertionError("STEP 170 failed.")

finally:
    logger.setLevel(previous_level)
