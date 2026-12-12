from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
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

OUTPUT = EXP / "step167_worker_shutdown.json"
PCAP = ROOT / "captures/ids_lab_capture.pcap"

with PcapReader(str(PCAP)) as reader:
    packets = [
        p.copy() for p in reader
        if IP in p and TCP in p
    ]

assert packets, "No TCP packets found"

syn = next(
    p for p in packets
    if (int(p[TCP].flags) & 0x02)
    and not (int(p[TCP].flags) & 0x10)
)


def make_packet(index):
    pkt = IP(bytes(syn[IP]))

    # Different source ports create independent flow keys.
    pkt[TCP].sport = 20000 + index
    pkt[TCP].seq = (
        int(pkt[TCP].seq) + index * 100
    ) % (2 ** 32)

    if "chksum" in pkt[IP].fields:
        del pkt[IP].chksum

    if "chksum" in pkt[TCP].fields:
        del pkt[TCP].chksum

    pkt = IP(bytes(pkt))

    # Each packet carries a unique test identity.
    pkt._audit_id = index

    # Use current timestamps so the background worker
    # expires packets naturally after inactivity.
    pkt.time = time.time()

    return pkt


engine = live_detection.LiveDetectionEngine(
    inactivity_timeout=0.25,
    check_interval=0.05,
    termination_aware=False,
    lifecycle_v2=False
)

received_ids = []
analyzed_ids = []
state_lock = Lock()

failure_state = {
    "remaining": 1,
    "attempts": 0
}


def mock_inference(flow_packets):
    ids = [
        packet._audit_id
        for packet in flow_packets
    ]

    with state_lock:
        failure_state["attempts"] += 1

        if failure_state["remaining"]:
            failure_state["remaining"] -= 1
            raise RuntimeError(
                "Simulated background inference failure"
            )

        analyzed_ids.extend(ids)

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


def submit(packet):
    engine.process_packet(packet)

    with state_lock:
        received_ids.append(packet._audit_id)


sequence = [
    make_packet(index)
    for index in range(40)
]

print("=" * 76)
print("STEP 167 - BACKGROUND WORKER AND SHUTDOWN")
print("=" * 76)

worker_exception = None
worker_alive_after_stop = None
timed_out = False

# Background thread uses the real production expiration
# loop, but the inference function is mocked.
with patch.object(
    live_detection,
    "analyze_packet_flow",
    side_effect=mock_inference
):
    engine.start()

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(submit, sequence))

        print("\n[1] CONCURRENT INGESTION")
        print("Received packets:", len(received_ids))
        print("Active flows:", engine.get_active_flow_count())

        assert len(received_ids) == 40
        assert len(set(received_ids)) == 40

        # Wait for the worker to expire and analyze flows.
        deadline = time.monotonic() + 5.0

        while time.monotonic() < deadline:
            with state_lock:
                completed = len(analyzed_ids)

            if completed == 40:
                break

            time.sleep(0.05)
        else:
            timed_out = True

    finally:
        # Stop even if a test assertion fails.
        try:
            engine.stop()
        except Exception as exc:
            worker_exception = repr(exc)

        worker_alive_after_stop = (
            engine.worker.is_alive()
            if engine.worker is not None
            else False
        )


print("\n[2] BACKGROUND WORKER")
print("Inference attempts:", failure_state["attempts"])
print("Successful packet analyses:", len(analyzed_ids))
print("Timed out:", timed_out)

print("\n[3] SHUTDOWN")
print("Worker alive after stop:", worker_alive_after_stop)
print("Stop exception:", worker_exception)

with engine.lock:
    remaining_active = sum(
        len(flow)
        for flow in engine.flow_manager.flows.values()
    )

    remaining_detached = sum(
        len(flow)
        for _, flow, _ in engine.flow_manager.ready_flows
    )

    remaining_pending = sum(
        len(flow)
        for _, flow, _ in engine._pending_expired_flows
    )

counts = Counter(analyzed_ids)

missing = sorted(
    set(range(40)) - set(analyzed_ids)
)

duplicates = sorted(
    packet_id
    for packet_id, count in counts.items()
    if count != 1
)

unexpected = sorted(
    set(analyzed_ids) - set(range(40))
)

print("\n[4] EXACT PACKET ACCOUNTING")
print("Missing IDs:", missing)
print("Duplicate IDs:", duplicates)
print("Unexpected IDs:", unexpected)
print("Remaining active packets:", remaining_active)
print("Remaining detached packets:", remaining_detached)
print("Remaining pending packets:", remaining_pending)

report = {
    "step": 167,
    "status": "PASS",
    "received": len(received_ids),
    "inference_attempts": failure_state["attempts"],
    "analyzed": len(analyzed_ids),
    "missing_ids": missing,
    "duplicate_ids": duplicates,
    "unexpected_ids": unexpected,
    "timed_out": timed_out,
    "worker_alive_after_stop": worker_alive_after_stop,
    "stop_exception": worker_exception,
    "remaining_active_packets": remaining_active,
    "remaining_detached_packets": remaining_detached,
    "remaining_pending_packets": remaining_pending,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

checks = [
    len(received_ids) == 40,
    len(analyzed_ids) == 40,
    failure_state["attempts"] >= 41,
    not timed_out,
    not worker_alive_after_stop,
    worker_exception is None,
    not missing,
    not duplicates,
    not unexpected,
    remaining_active == 0,
    remaining_detached == 0,
    remaining_pending == 0
]

report["status"] = (
    "PASS" if all(checks) else "FAIL"
)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 167:", report["status"])
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if not all(checks):
    raise AssertionError(
        "STEP 167 failed. Inspect the report above."
    )
