from pathlib import Path
import sys
import time
import json
import tempfile
import statistics

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
from live_detection import LoggedDetectionEngine

OUTPUT = ROOT / "experiments/deep_learning"
OUTPUT.mkdir(parents=True, exist_ok=True)

RUNS = 5
TIMEOUT = 5.0
CHECK_INTERVAL = 1.0

def make_packet(run_id, index):
    pkt = (
        Ether()
        / IP(
            src="10.70.0.1",
            dst="10.70.0.2"
        )
        / TCP(
            sport=35000 + run_id,
            dport=443,
            flags="PA",
            window=8192
        )
        / Raw(load=b"X" * (32 + index % 8))
    )

    pkt = Ether(bytes(pkt))
    pkt.time = time.time()
    return pkt

def wait_for_event(path, timeout=10):
    deadline = time.perf_counter() + timeout

    while time.perf_counter() < deadline:
        if path.exists():
            with path.open("r", encoding="utf-8") as f:
                lines = [line for line in f if line.strip()]

            if lines:
                return json.loads(lines[-1])

        time.sleep(0.01)

    raise TimeoutError("No persisted detection event received.")

def main():
    print("=" * 72)
    print("STEP 76 - AUTOMATIC FLOW-TO-ALERT LATENCY")
    print("=" * 72)

    measurements = []

    for run_id in range(RUNS):
        with tempfile.TemporaryDirectory() as temp:
            log_path = Path(temp) / "events.jsonl"

            engine = LoggedDetectionEngine(
                log_path=log_path,
                inactivity_timeout=TIMEOUT,
                check_interval=CHECK_INTERVAL
            )

            engine.start()

            try:
                for index in range(20):
                    engine.process_packet(
                        make_packet(run_id, index)
                    )

                last_packet_received = time.perf_counter()

                event = wait_for_event(log_path)

                alert_persisted = time.perf_counter()

                latency_ms = (
                    alert_persisted - last_packet_received
                ) * 1000

                assert event.get("classification"), (
                    "Persisted event has no classification."
                )

                measurements.append(latency_ms)

                print(
                    f"Run {run_id + 1}/{RUNS}: "
                    f"{latency_ms:.2f} ms "
                    f"({event['classification']})"
                )

            finally:
                engine.stop()

    ordered = sorted(measurements)

    report = {
        "benchmark": "automatic_synthetic_packet_to_persisted_event",
        "live_capture_included": False,
        "runs": RUNS,
        "inactivity_timeout_seconds": TIMEOUT,
        "expiration_check_interval_seconds": CHECK_INTERVAL,
        "mean_ms": round(statistics.mean(measurements), 3),
        "median_ms": round(statistics.median(measurements), 3),
        "min_ms": round(min(measurements), 3),
        "max_ms": round(max(measurements), 3),
        "individual_runs_ms": [
            round(value, 3) for value in measurements
        ]
    }

    report_path = OUTPUT / "step76_automatic_alert_latency.json"
    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nRESULTS")
    print(f"Mean alert delay:   {report['mean_ms']:.2f} ms")
    print(f"Median alert delay: {report['median_ms']:.2f} ms")
    print(f"Minimum:            {report['min_ms']:.2f} ms")
    print(f"Maximum:            {report['max_ms']:.2f} ms")

    print("\nSTEP 76 COMPLETE")
    print("Report:", report_path)

if __name__ == "__main__":
    main()
