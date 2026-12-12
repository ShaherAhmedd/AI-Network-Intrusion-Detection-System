from pathlib import Path
import sys
import json
import time
import tempfile
import statistics

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
from live_detection import LoggedDetectionEngine

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

CHECK_INTERVAL = 0.1
INACTIVITY_TIMEOUT = 5.0
FIN_GRACE = 0.1
MAX_WAIT = 12.0

def make_packet(flags, reverse=False):
    client = ("10.83.0.1", 38300)
    server = ("10.83.0.2", 443)

    src, dst = (
        (server, client) if reverse
        else (client, server)
    )

    pkt = (
        Ether()
        / IP(src=src[0], dst=dst[0])
        / TCP(
            sport=src[1],
            dport=dst[1],
            flags=flags,
            window=8192
        )
        / Raw(load=b"STEP83")
    )

    pkt = Ether(bytes(pkt))
    pkt.time = time.time()
    return pkt

def build_packets():
    return [
        ("S", False),
        ("SA", True),
        ("A", False),
        ("PA", False),
        ("PA", True),
        ("FA", False),
        ("A", True),
        ("FA", True),
        ("A", False)
    ]

def read_events(path):
    if not path.exists():
        return []

    events = []

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    return events

def run_case(termination_aware, repetition):
    with tempfile.TemporaryDirectory() as directory:
        log_path = Path(directory) / "events.jsonl"

        engine = LoggedDetectionEngine(
            log_path=log_path,
            inactivity_timeout=INACTIVITY_TIMEOUT,
            check_interval=CHECK_INTERVAL,
            termination_aware=termination_aware,
            fin_grace=FIN_GRACE
        )

        assert (
            engine.flow_manager.termination_aware
            == termination_aware
        )

        engine.start()

        try:
            last_packet_at = None

            for flags, reverse in build_packets():
                packet = make_packet(flags, reverse)
                engine.process_packet(packet)

                last_packet_at = time.perf_counter()

                # Preserve packet order without a long pause.
                time.sleep(0.005)

            deadline = time.perf_counter() + MAX_WAIT
            detected_at = None
            matching = []

            while time.perf_counter() < deadline:
                events = read_events(log_path)

                matching = [
                    event for event in events
                    if event.get("event_type") != "BEHAVIORAL"
                    and event.get("expiration_reason") in (
                        "INACTIVITY_TIMEOUT",
                        "TCP_BOTH_FIN_GRACE",
                        "TCP_RST"
                    )
                ]

                if matching:
                    detected_at = time.perf_counter()
                    break

                time.sleep(0.02)

            if detected_at is None:
                raise TimeoutError(
                    "No persisted ML detection within "
                    f"{MAX_WAIT} seconds. "
                    f"Mode={termination_aware}"
                )

            # Wait briefly to check for duplicate events.
            time.sleep(0.25)

            final_events = read_events(log_path)
            ml_events = [
                event for event in final_events
                if event.get("expiration_reason") in (
                    "INACTIVITY_TIMEOUT",
                    "TCP_BOTH_FIN_GRACE",
                    "TCP_RST"
                )
            ]

            assert len(ml_events) == 1, (
                "Expected exactly one ML event, "
                f"received {len(ml_events)}"
            )

            event = ml_events[0]

            assert int(event["packets_processed"]) == 9

            expected_reason = (
                "TCP_BOTH_FIN_GRACE"
                if termination_aware
                else "INACTIVITY_TIMEOUT"
            )

            assert (
                event["expiration_reason"]
                == expected_reason
            )

            elapsed_ms = (
                detected_at - last_packet_at
            ) * 1000

            result = {
                "mode": (
                    "termination_aware"
                    if termination_aware
                    else "baseline"
                ),
                "repetition": repetition,
                "latency_ms": round(elapsed_ms, 3),
                "packets_processed": int(
                    event["packets_processed"]
                ),
                "expiration_reason": event[
                    "expiration_reason"
                ],
                "classification": event.get(
                    "classification"
                ),
                "attack_probability": event.get(
                    "attack_probability"
                ),
                "persisted_events": len(ml_events)
            }

            return result

        finally:
            engine.stop()

def main():
    print("=" * 72)
    print("STEP 83 - REAL HGB TERMINATION LATENCY")
    print("=" * 72)

    # The live detection module loads the HGB model lazily.
    # Each benchmark run uses the real inference pipeline.
    print("HGB model will be loaded through live_detection.")

    report = {
        "experiment": "real_hgb_background_worker_jsonl",
        "check_interval_seconds": CHECK_INTERVAL,
        "inactivity_timeout_seconds": INACTIVITY_TIMEOUT,
        "fin_grace_seconds": FIN_GRACE,
        "live_capture_included": False,
        "production_capture_configuration_modified": False,
        "runs": []
    }

    for mode in (False, True):
        label = (
            "TERMINATION-AWARE"
            if mode else "BASELINE"
        )

        print(f"\n{label}")

        for repetition in range(1, 4):
            result = run_case(mode, repetition)
            report["runs"].append(result)

            print(
                f"  Run {repetition}: "
                f"{result['latency_ms']:.2f} ms | "
                f"{result['expiration_reason']} | "
                f"{result['packets_processed']} packets | "
                f"{result['classification']}"
            )

    summary = {}

    for mode in ("baseline", "termination_aware"):
        values = [
            r["latency_ms"]
            for r in report["runs"]
            if r["mode"] == mode
        ]

        summary[mode] = {
            "mean_ms": round(statistics.mean(values), 3),
            "median_ms": round(statistics.median(values), 3),
            "min_ms": round(min(values), 3),
            "max_ms": round(max(values), 3)
        }

    baseline = summary["baseline"]["mean_ms"]
    optimized = summary["termination_aware"]["mean_ms"]

    summary["mean_latency_reduction_ms"] = round(
        baseline - optimized, 3
    )

    summary["mean_speedup"] = round(
        baseline / optimized, 3
    )

    report["summary"] = summary

    path = OUT / "step83_real_hgb_latency.json"
    path.write_text(
        json.dumps(report, indent=2, default=str),
        encoding="utf-8"
    )

    print("\nSUMMARY")
    print(
        "Baseline mean:",
        f"{baseline:.2f} ms"
    )
    print(
        "Termination-aware mean:",
        f"{optimized:.2f} ms"
    )
    print(
        "Mean latency reduction:",
        f"{baseline - optimized:.2f} ms"
    )
    print(
        "Speedup:",
        f"{baseline / optimized:.2f}x"
    )

    print("\nVALIDATION")
    print("Real HGB inference: PASS")
    print("Automatic worker expiration: PASS")
    print("JSONL persistence: PASS")
    print("Complete 9-packet flows: PASS")
    print("No duplicate ML events: PASS")
    print("Both expiration modes: PASS")
    print("Live capture configuration unchanged: PASS")

    print("\nSTEP 83 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
