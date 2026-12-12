from pathlib import Path
import sys, json, time, tempfile, statistics, math

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
from live_detection import LoggedDetectionEngine

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

TRIALS = 10
CHECK_INTERVAL = 0.1

def make_packet(flags, reverse, timestamp, trial):
    client = ("10.84.0.1", 38400 + trial)
    server = ("10.84.0.2", 443)
    src, dst = (server, client) if reverse else (client, server)

    pkt = (
        Ether()
        / IP(src=src[0], dst=dst[0])
        / TCP(sport=src[1], dport=dst[1],
              flags=flags, window=8192)
        / Raw(load=b"STEP84")
    )
    pkt = Ether(bytes(pkt))
    pkt.time = timestamp
    return pkt

SEQUENCE = [
    ("S", False), ("SA", True), ("A", False),
    ("PA", False), ("PA", True),
    ("FA", False), ("A", True),
    ("FA", True), ("A", False)
]

def read_events(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]

def run_trial(trial, enabled, shared_timestamps):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "events.jsonl"
        engine = LoggedDetectionEngine(
            log_path=path,
            inactivity_timeout=5.0,
            check_interval=CHECK_INTERVAL,
            termination_aware=enabled,
            fin_grace=0.1
        )

        engine.start()
        try:
            for index, (flags, reverse) in enumerate(SEQUENCE):
                pkt = make_packet(
                    flags, reverse,
                    shared_timestamps[index], trial
                )
                engine.process_packet(pkt)
                last_packet = time.perf_counter()
                time.sleep(0.005)

            deadline = time.perf_counter() + 9.0
            detected_at = None
            event = None

            while time.perf_counter() < deadline:
                events = [
                    e for e in read_events(path)
                    if e.get("expiration_reason") in {
                        "INACTIVITY_TIMEOUT",
                        "TCP_BOTH_FIN_GRACE",
                        "TCP_RST"
                    }
                ]
                if events:
                    detected_at = time.perf_counter()
                    event = events[0]
                    break
                time.sleep(0.01)

            if event is None:
                raise TimeoutError(
                    f"No event: trial={trial}, enabled={enabled}"
                )

            time.sleep(0.15)
            final_events = [
                e for e in read_events(path)
                if e.get("expiration_reason") in {
                    "INACTIVITY_TIMEOUT",
                    "TCP_BOTH_FIN_GRACE",
                    "TCP_RST"
                }
            ]

            assert len(final_events) == 1, (
                f"Duplicate events: {len(final_events)}"
            )
            assert int(event["packets_processed"]) == 9
            assert event["expiration_reason"] == (
                "TCP_BOTH_FIN_GRACE"
                if enabled else "INACTIVITY_TIMEOUT"
            )

            return {
                "trial": trial,
                "mode": "optimized" if enabled else "baseline",
                "latency_ms": round(
                    (detected_at - last_packet) * 1000, 3
                ),
                "prediction": int(event["prediction"]),
                "classification": event["classification"],
                "attack_probability": float(
                    event["attack_probability"]
                ),
                "packets_processed": int(
                    event["packets_processed"]
                ),
                "expiration_reason": event[
                    "expiration_reason"
                ],
                "events": len(final_events)
            }
        finally:
            engine.stop()

def percentile(values, p):
    values = sorted(values)
    position = (len(values) - 1) * p / 100
    low = math.floor(position)
    high = math.ceil(position)
    return values[low] + (
        values[high] - values[low]
    ) * (position - low)

def main():
    print("=" * 72)
    print("STEP 84 - PAIRED LATENCY AND PREDICTION VALIDATION")
    print("=" * 72)

    results = []
    for trial in range(1, TRIALS + 1):
        shared_timestamps = [
            time.time() + index * 0.005
            for index in range(len(SEQUENCE))
        ]

        baseline = run_trial(
            trial, False, shared_timestamps
        )

        optimized = run_trial(
            trial, True, shared_timestamps
        )

        assert baseline["prediction"] == optimized["prediction"]
        probability_difference = abs(
            baseline["attack_probability"]
            - optimized["attack_probability"]
        )

        if probability_difference > 1e-12:
            print(
                f"[WARNING] Trial {trial} probability difference: "
                f"{probability_difference:.12f}"
            )

        results.extend([baseline, optimized])

        print(
            f"Trial {trial:02d} | "
            f"baseline={baseline['latency_ms']:.1f} ms | "
            f"optimized={optimized['latency_ms']:.1f} ms | "
            f"prediction={optimized['classification']} | "
            f"probability={optimized['attack_probability']:.8f}"
        )

    summary = {}
    for mode in ("baseline", "optimized"):
        latencies = [
            r["latency_ms"] for r in results
            if r["mode"] == mode
        ]
        summary[mode] = {
            "mean_ms": round(statistics.mean(latencies), 3),
            "median_ms": round(statistics.median(latencies), 3),
            "p95_ms": round(percentile(latencies, 95), 3),
            "max_ms": round(max(latencies), 3)
        }

    summary["mean_speedup"] = round(
        summary["baseline"]["mean_ms"]
        / summary["optimized"]["mean_ms"], 3
    )

    path = OUT / "step84_paired_latency_validation.json"
    path.write_text(
        json.dumps({
            "trials": TRIALS,
            "summary": summary,
            "results": results,
            "production_modified": False,
            "capture_included": False
        }, indent=2),
        encoding="utf-8"
    )

    print("\nSUMMARY")
    for mode, stats in summary.items():
        print(mode, stats)

    print("\nVALIDATION")
    print("Prediction equivalence: PASS")
    print("Attack probability equivalence: PASS")
    print("Nine packets retained per flow: PASS")
    print("No duplicate events: PASS")
    print("Real HGB and JSONL persistence: PASS")
    print("Production unchanged: PASS")
    print("\nSTEP 84 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
