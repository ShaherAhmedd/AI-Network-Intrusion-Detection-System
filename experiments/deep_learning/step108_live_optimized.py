from pathlib import Path
from collections import Counter
import json
import statistics
import sys
import time

from scapy.all import sniff, IP, TCP, UDP

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import LoggedDetectionEngine, DetectionEventLogger

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
CAPTURE_SECONDS = 15
DRAIN_SECONDS = 7

OUTPUTS = ROOT / "outputs"
REPORTS = ROOT / "experiments/deep_learning"
OUTPUTS.mkdir(exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)

LOG_PATH = OUTPUTS / "step108_live_optimized.jsonl"
REPORT_PATH = REPORTS / "step108_live_optimized.json"

if LOG_PATH.exists():
    raise RuntimeError(f"Refusing to overwrite existing log: {LOG_PATH}")

engine = LoggedDetectionEngine(
    log_path=str(LOG_PATH),
    inactivity_timeout=5.0,
    check_interval=0.1,
    termination_aware=True,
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

    started = time.perf_counter()

    try:
        engine.process_packet(packet)
    except Exception as exc:
        errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        ingestion_ms.append(
            (time.perf_counter() - started) * 1000
        )

def percentile(values, p):
    if not values:
        return None

    ordered = sorted(values)
    index = round((len(ordered) - 1) * p)
    return round(ordered[index], 4)

print("=" * 72)
print("STEP 108 - OPTIMIZED LIVE IDS TEST")
print("=" * 72)

print("Interface:", INTERFACE)
print("Capture duration:", CAPTURE_SECONDS, "seconds")
print("Drain duration:", DRAIN_SECONDS, "seconds")
print("Inactivity timeout: 5 seconds")
print("Termination-aware: True")
print("FIN grace: 100 ms")
print("Worker check interval: 100 ms")
print("Event log:", LOG_PATH)

started = time.perf_counter()
worker_started = False

try:
    engine.start()
    worker_started = True

    print("\nCapturing live traffic...")

    sniff(
        iface=INTERFACE,
        prn=handle_packet,
        store=False,
        timeout=CAPTURE_SECONDS
    )

    print("\nDraining pending flows...")
    time.sleep(DRAIN_SECONDS)

finally:
    if worker_started:
        engine.stop()

    engine.flush_detections()

elapsed = time.perf_counter() - started

events = DetectionEventLogger(str(LOG_PATH)).load_events()

classifications = Counter(
    event.get("classification", "UNSPECIFIED")
    for event in events
    if "prediction" in event
)

predictions = Counter(
    str(event.get("prediction"))
    for event in events
    if "prediction" in event
)

behavioral = [
    event for event in events
    if event.get("event_type") == "BEHAVIORAL"
    or event.get("detection_method") == "BEHAVIORAL"
]

expiration_reasons = Counter(
    event.get("expiration_reason", "UNKNOWN")
    for event in events
    if "expiration_reason" in event
)

probabilities = [
    float(event["attack_probability"])
    for event in events
    if isinstance(event.get("attack_probability"), (int, float))
]

report = {
    "step": 108,
    "mode": "optimized",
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
    "ml_classifications": dict(classifications),
    "ml_predictions": dict(predictions),
    "behavioral_alerts": len(behavioral),
    "expiration_reasons": dict(expiration_reasons),
    "attack_probability": {
        "median": (
            statistics.median(probabilities)
            if probabilities else None
        ),
        "maximum": max(probabilities) if probabilities else None
    },
    "errors_count": len(errors),
    "errors_sample": errors[:10],
    "event_log": str(LOG_PATH)
}

REPORT_PATH.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 108 RESULTS")
print("=" * 72)

print("Packets captured:", counts["total"])
print("TCP packets:", counts["tcp"])
print("UDP packets:", counts["udp"])
print("Persisted events:", len(events))
print("ML classifications:", dict(classifications))
print("ML predictions:", dict(predictions))
print("Behavioral alerts:", len(behavioral))
print("Expiration reasons:", dict(expiration_reasons))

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

print("Processing errors:", len(errors))
print("Total elapsed:", round(elapsed, 3), "seconds")
print("Report:", REPORT_PATH)

if errors:
    raise SystemExit("STEP 108 FAILED: packet-processing errors.")

if counts["total"] == 0:
    raise SystemExit("STEP 108 FAILED: no packets captured.")

print("\nSTEP 108 COMPLETE")
