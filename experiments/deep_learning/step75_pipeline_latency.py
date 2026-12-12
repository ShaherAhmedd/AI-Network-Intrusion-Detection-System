from pathlib import Path
import sys
import time
import json
import statistics
import tempfile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
from live_detection import LoggedDetectionEngine

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

RUNS = 30
PACKETS_PER_FLOW = 20

def make_packets(run_id):
    now = time.time() - 10
    packets = []

    for i in range(PACKETS_PER_FLOW):
        pkt = (
            Ether()
            / IP(
                src="10.60.0.1",
                dst="10.60.0.2"
            )
            / TCP(
                sport=30000 + run_id,
                dport=443,
                flags="PA",
                window=8192
            )
            / Raw(load=b"X" * (32 + i % 8))
        )

        pkt = Ether(bytes(pkt))
        pkt.time = now + i * 0.001
        packets.append(pkt)

    return packets

def percentile(values, fraction):
    values = sorted(values)
    index = min(
        len(values) - 1,
        int(fraction * (len(values) - 1))
    )
    return values[index]

def summarize(values):
    return {
        "mean_ms": round(statistics.mean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "p95_ms": round(percentile(values, 0.95), 4),
        "max_ms": round(max(values), 4)
    }

def main():
    print("=" * 72)
    print("STEP 75 - COMPLETE OFFLINE DETECTION PIPELINE")
    print("=" * 72)

    ingestion = []
    expiration = []
    persistence = []
    total = []
    predictions = []

    with tempfile.TemporaryDirectory() as directory:
        log_path = Path(directory) / "detections.jsonl"

        engine = LoggedDetectionEngine(
            log_path=log_path,
            inactivity_timeout=5.0,
            check_interval=1.0
        )

        # Warm up model loading outside the measured runs.
        warmup = make_packets(999)

        for pkt in warmup:
            engine.process_packet(pkt)

        warmup_results = engine.check_expired_flows()
        assert len(warmup_results) == 1
        assert engine.flush_detections() == 1

        # Reset the benchmark log.
        log_path.unlink()

        for run_id in range(RUNS):
            packets = make_packets(run_id)

            start = time.perf_counter_ns()

            for pkt in packets:
                engine.process_packet(pkt)

            t_ingested = time.perf_counter_ns()

            results = engine.check_expired_flows()

            t_expired = time.perf_counter_ns()

            assert len(results) == 1, (
                f"Run {run_id}: expected one detection, "
                f"received {len(results)}"
            )

            saved = engine.flush_detections()

            t_saved = time.perf_counter_ns()

            assert saved == 1, (
                f"Run {run_id}: expected one saved event, "
                f"received {saved}"
            )

            ingestion.append(
                (t_ingested - start) / 1e6
            )
            expiration.append(
                (t_expired - t_ingested) / 1e6
            )
            persistence.append(
                (t_saved - t_expired) / 1e6
            )
            total.append(
                (t_saved - start) / 1e6
            )

            predictions.append(
                results[0]["classification"]
            )

        lines = log_path.read_text(
            encoding="utf-8"
        ).splitlines()

        saved_events = [
            json.loads(line)
            for line in lines if line.strip()
        ]

        assert len(saved_events) == RUNS, (
            "Persisted event count mismatch."
        )

    report = {
        "benchmark_type": "offline_synthetic_full_pipeline",
        "live_capture_included": False,
        "inactivity_wait_included": False,
        "model_warmup_excluded": True,
        "runs": RUNS,
        "packets_per_flow": PACKETS_PER_FLOW,
        "packet_ingestion": summarize(ingestion),
        "flow_expiration_feature_extraction_and_inference":
            summarize(expiration),
        "jsonl_persistence": summarize(persistence),
        "total_pipeline": summarize(total),
        "classifications": {
            label: predictions.count(label)
            for label in sorted(set(predictions))
        }
    }

    path = OUT / "step75_pipeline_latency.json"
    path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nPERFORMANCE")
    for label, key in [
        ("Packet ingestion", "packet_ingestion"),
        (
            "Expiration + extraction + inference",
            "flow_expiration_feature_extraction_and_inference"
        ),
        ("JSONL persistence", "jsonl_persistence"),
        ("Total pipeline", "total_pipeline")
    ]:
        metrics = report[key]
        print(
            f"{label}: "
            f"mean={metrics['mean_ms']:.3f} ms, "
            f"P95={metrics['p95_ms']:.3f} ms"
        )

    print("\nVALIDATION")
    print("Real HGB inference: PASS")
    print("JSONL event persistence: PASS")
    print("Persisted events:", RUNS)
    print("Classifications:", report["classifications"])

    print("\nSTEP 75 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
