from pathlib import Path
from collections import Counter
import json
import sys
import time

from scapy.all import sniff, IP, TCP, UDP

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import (
    LoggedDetectionEngine,
    DetectionEventLogger
)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"

CAPTURE_SECONDS = 15
DRAIN_SECONDS = 7

OUTPUTS = ROOT / "outputs"
REPORTS = ROOT / "experiments/deep_learning"

OUTPUTS.mkdir(exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)

LOG_PATH = OUTPUTS / "step106_live_baseline.jsonl"
REPORT_PATH = REPORTS / "step106_live_baseline.json"

if LOG_PATH.exists():
    raise RuntimeError(
        f"Refusing to overwrite existing event log: {LOG_PATH}"
    )

engine = LoggedDetectionEngine(
    log_path=str(LOG_PATH),
    inactivity_timeout=5.0,
    check_interval=1.0,
    termination_aware=False,
    fin_grace=0.1
)

counts = Counter()
ingestion_ms = []
errors = []

def handle_packet(packet):
    counts["total"] += 1

    if TCP in packet:
        counts["tcp"] += 1
    elif UDP in packet:
        counts["udp"] += 1
    elif IP in packet:
        counts["other_ip"] += 1
    else:
        counts["non_ip"] += 1

    start = time.perf_counter()

    try:
        engine.process_packet(packet)
    except Exception as exc:
        errors.append(
            f"{type(exc).__name__}: {exc}"
        )
    finally:
        ingestion_ms.append(
            (time.perf_counter() - start) * 1000
        )

def percentile(values, fraction):
    if not values:
        return None

    ordered = sorted(values)
    index = round(
        (len(ordered) - 1) * fraction
    )
    return round(ordered[index], 4)

print("=" * 72)
print("STEP 106 - FIRST LIVE IDS TEST (BASELINE)")
print("=" * 72)

print("Interface:", INTERFACE)
print("Capture duration:", CAPTURE_SECONDS, "seconds")
print("Drain duration:", DRAIN_SECONDS, "seconds")
print("Flow timeout: 5 seconds")
print("Termination-aware: False")
print("Event log:", LOG_PATH)

capture_started = False
start_time = time.perf_counter()

try:
    engine.start()
    capture_started = True

    print("\nCapturing live traffic...")

    sniff(
        iface=INTERFACE,
        prn=handle_packet,
        store=False,
        timeout=CAPTURE_SECONDS
    )

    print("\nWaiting for pending flows to expire...")
    time.sleep(DRAIN_SECONDS)

finally:
    if capture_started:
        engine.stop()

    engine.flush_detections()

elapsed = time.perf_counter() - start_time

events = DetectionEventLogger(
    str(LOG_PATH)
).load_events()

event_types = Counter(
    event.get("event_type", "UNKNOWN")
    for event in events
)

attack_types = Counter(
    event.get("attack_type", "UNKNOWN")
    for event in events
)

report = {
    "step": 106,
    "mode": "baseline",
    "capture_seconds": CAPTURE_SECONDS,
    "drain_seconds": DRAIN_SECONDS,
    "elapsed_seconds": round(elapsed, 4),
    "packet_counts": dict(counts),
    "ingestion_latency_ms": {
        "median": percentile(ingestion_ms, 0.50),
        "p95": percentile(ingestion_ms, 0.95),
        "max": percentile(ingestion_ms, 1.00)
    },
    "events_total": len(events),
    "event_types": dict(event_types),
    "attack_types": dict(attack_types),
    "errors_count": len(errors),
    "errors_sample": errors[:10],
    "event_log": str(LOG_PATH)
}

REPORT_PATH.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 106 RESULTS")
print("=" * 72)

print("Packets captured:", counts["total"])
print("TCP packets:", counts["tcp"])
print("UDP packets:", counts["udp"])
print("Events persisted:", len(events))
print("Event types:", dict(event_types))
print("Attack types:", dict(attack_types))

print(
    "Ingestion median:",
    report["ingestion_latency_ms"]["median"],
    "ms"
)

print(
    "Ingestion P95:",
    report["ingestion_latency_ms"]["p95"],
    "ms"
)

print("Packet-processing errors:", len(errors))
print("Total elapsed:", round(elapsed, 3), "seconds")
print("Report:", REPORT_PATH)

if errors:
    raise SystemExit(
        "STEP 106 FAILED: packet-processing errors detected."
    )

if counts["total"] == 0:
    raise SystemExit(
        "STEP 106 FAILED: no packets captured."
    )

print("\nSTEP 106 COMPLETE")
