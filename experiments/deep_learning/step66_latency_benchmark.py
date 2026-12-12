import sys
import json
import time
import tempfile
import statistics
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
from feature_extraction import (
    BinaryFlagCompatibilityTracker,
    packet_to_tracker_input_v2,
)
from inference import IntrusionDetectionModel
from live_detection import (
    analyze_packet_flow,
    DetectionEventLogger,
)

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

MODEL = ROOT / "models/intrusion_detection_hgb.joblib"
SCHEMA = ROOT / "models/feature_schema.json"

def benchmark(fn, repetitions=100, warmup=5):
    for _ in range(warmup):
        fn()

    measurements = []

    for _ in range(repetitions):
        start = time.perf_counter_ns()
        fn()
        elapsed = time.perf_counter_ns() - start
        measurements.append(elapsed / 1_000_000)

    measurements.sort()

    return {
        "runs": repetitions,
        "mean_ms": round(statistics.mean(measurements), 5),
        "median_ms": round(statistics.median(measurements), 5),
        "p95_ms": round(
            measurements[int(.95 * (len(measurements) - 1))], 5
        ),
        "p99_ms": round(
            measurements[int(.99 * (len(measurements) - 1))], 5
        ),
        "max_ms": round(max(measurements), 5),
    }

def make_packets(count):
    packets = []
    base = time.time() - 1.0

    for i in range(count):
        forward = i % 4 != 0

        if forward:
            src, dst = "10.10.0.1", "10.10.0.2"
            sport, dport = 45000, 8080
            flags = "PA" if i else "S"
        else:
            src, dst = "10.10.0.2", "10.10.0.1"
            sport, dport = 8080, 45000
            flags = "A"

        packet = (
            Ether()
            / IP(src=src, dst=dst)
            / TCP(
                sport=sport,
                dport=dport,
                flags=flags,
                window=8192
            )
            / Raw(load=b"X" * 64)
        )

        # Serialize and reparse to populate TCP header fields,
        # matching packets received from the PCAP stream.
        packet = Ether(bytes(packet))
        packet.time = base + i * 0.001
        packets.append(packet)

    return packets

FLAG_SYMBOLS = {
    "FIN": "F",
    "SYN": "S",
    "RST": "R",
    "PSH": "P",
    "ACK": "A",
    "URG": "U",
    "ECE": "E",
    "CWE": "C",
}

def extract_features(packets):
    tracker = BinaryFlagCompatibilityTracker()

    for i, packet in enumerate(packets):
        data = packet_to_tracker_input_v2(packet)

        if data is None:
            continue

        direction = (
            "Forward"
            if data["src_ip"] == "10.10.0.1"
            else "Backward"
        )

        flag_string = data["tcp_flags"] or ""

        tcp_flags = {
            name: symbol in flag_string
            for name, symbol in FLAG_SYMBOLS.items()
        }

        tracker.update(
            direction=direction,
            packet_length=data["packet_length"],
            timestamp=data["timestamp"],
            protocol=data["protocol"],
            tcp_flags=tcp_flags,
            header_length=data["header_length"],
            tcp_payload_length=data["tcp_payload_length"],
            tcp_window_size=data["tcp_window_size"],
        )

    return tracker.get_features()

def main():
    print("=" * 72)
    print("STEP 66 - REAL-TIME IDS PERFORMANCE BENCHMARK")
    print("=" * 72)

    packets = make_packets(20)
    model = IntrusionDetectionModel(MODEL, SCHEMA)

    features = extract_features(packets)

    required = set(model.feature_names)
    actual = set(features)

    missing = sorted(required - actual)
    extra = sorted(actual - required)

    print("\nFEATURE COVERAGE")
    print("Required:", len(required))
    print("Generated:", len(actual))
    print("Missing:", missing)
    print("Extra:", extra)

    if missing:
        raise RuntimeError(
            "Feature coverage incomplete; benchmark stopped."
        )

    result = model.predict(features)

    print("\nMODEL SMOKE TEST")
    print("Prediction:", result["classification"])
    print("Features used:", result["features_used"])

    results = {
        "feature_coverage": {
            "required": len(required),
            "generated": len(actual),
            "missing": missing,
            "extra": extra,
        },
        "benchmarks": {},
        "limitations": [
            "Synthetic packets, not live network traffic",
            "Single-process sequential benchmark",
            "Does not measure SSH or tcpdump transport latency",
            "Does not measure flow inactivity waiting time",
            "Does not establish real-time throughput under load",
        ],
    }

    print("\nBENCHMARK RESULTS")

    tests = {
        "packet_adapter": lambda: packet_to_tracker_input_v2(
            packets[0]
        ),
        "feature_extraction_20_packets": lambda: extract_features(
            packets
        ),
        "hgb_inference": lambda: model.predict(features),
    }

    for name, fn in tests.items():
        metrics = benchmark(fn, repetitions=100)
        results["benchmarks"][name] = metrics

        print(
            f"{name:35s} "
            f"mean={metrics['mean_ms']:.4f} ms | "
            f"p95={metrics['p95_ms']:.4f} ms | "
            f"p99={metrics['p99_ms']:.4f} ms"
        )

    # Measure the actual full analysis function.
    # Redirect positive-prediction diagnostics to an isolated
    # temporary location by skipping this test for attacks.
    # This prevents modifications to production diagnostic logs.
    if result["prediction"] == 0:
        metrics = benchmark(
            lambda: analyze_packet_flow(packets),
            repetitions=30,
            warmup=2,
        )

        results["benchmarks"]["full_flow_analysis"] = metrics

        print(
            f"{'full_flow_analysis':35s} "
            f"mean={metrics['mean_ms']:.4f} ms | "
            f"p95={metrics['p95_ms']:.4f} ms"
        )
    else:
        print(
            "Full-flow analysis skipped to avoid writing "
            "production attack diagnostics."
        )

    # Isolated logging benchmark: never touch production logs.
    with tempfile.TemporaryDirectory() as tempdir:
        log_path = Path(tempdir) / "events.json"
        logger = DetectionEventLogger(log_path)

        event = {
            "flow_key": (
                "10.10.0.1", 45000,
                "10.10.0.2", 8080, 6
            ),
            "classification": result["classification"],
            "prediction": result["prediction"],
            "attack_probability": result["attack_probability"],
            "packets_processed": len(packets),
            "model": result["model"],
            "expiration_reason": "INACTIVITY_TIMEOUT",
        }

        for existing_count in (0, 100, 1000):
            log_path.write_text(
                json.dumps([
                    {
                        "prediction": 0,
                        "classification": "BENIGN"
                    }
                    for _ in range(existing_count)
                ]),
                encoding="utf-8",
            )

            metrics = benchmark(
                lambda: logger.save_results([event]),
                repetitions=20,
                warmup=0,
            )

            name = f"json_logging_initial_{existing_count}"
            results["benchmarks"][name] = metrics

            print(
                f"{name:35s} "
                f"mean={metrics['mean_ms']:.4f} ms | "
                f"p95={metrics['p95_ms']:.4f} ms"
            )

    output = OUT / "step66_latency_benchmark.json"
    output.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 72)
    print("STEP 66 COMPLETE")
    print("=" * 72)
    print("Results saved:", output)
    print("Production models and source files unchanged.")

if __name__ == "__main__":
    main()
