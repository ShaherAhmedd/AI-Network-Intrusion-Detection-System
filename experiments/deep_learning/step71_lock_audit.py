import sys
import json
import time
import threading
import statistics
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
import live_detection

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def make_packet(index, timestamp):
    packet = (
        Ether()
        / IP(
            src="10.20.0.1",
            dst="10.20.0.2"
        )
        / TCP(
            sport=40000 + index,
            dport=8080,
            flags="PA",
            window=8192
        )
        / Raw(load=b"X" * 32)
    )

    packet = Ether(bytes(packet))
    packet.time = timestamp
    return packet

def main():
    print("=" * 72)
    print("STEP 71 - LIVE IDS LOCK CONTENTION AUDIT")
    print("=" * 72)

    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=0.1,
        check_interval=1.0
    )

    original_detector = live_detection.detect_network_flow

    inference_started = threading.Event()
    release_inference = threading.Event()

    def slow_detector(features):
        inference_started.set()

        if not release_inference.wait(timeout=5):
            raise RuntimeError("Inference test timed out.")

        return {
            "prediction": 0,
            "classification": "BENIGN",
            "benign_probability": 0.99,
            "attack_probability": 0.01,
            "model": "ControlledTestModel",
            "features_used": 63
        }

    live_detection.detect_network_flow = slow_detector

    try:
        old_packet = make_packet(
            0,
            time.time() - 2
        )

        engine.process_packet(old_packet)

        worker_errors = []

        def expire_worker():
            try:
                engine.check_expired_flows()
            except Exception as exc:
                worker_errors.append(str(exc))

        worker = threading.Thread(
            target=expire_worker,
            daemon=True
        )

        worker.start()

        if not inference_started.wait(timeout=3):
            raise RuntimeError(
                "Expiration worker did not enter inference."
            )

        new_packet = make_packet(
            1,
            time.time()
        )

        ingestion_finished = threading.Event()
        ingestion_errors = []
        elapsed = []

        def ingest_worker():
            start = time.perf_counter()

            try:
                engine.process_packet(new_packet)
            except Exception as exc:
                ingestion_errors.append(str(exc))
            finally:
                elapsed.append(
                    (time.perf_counter() - start) * 1000
                )
                ingestion_finished.set()

        ingest = threading.Thread(
            target=ingest_worker,
            daemon=True
        )

        ingest.start()

        # Check whether ingestion can complete while inference
        # is still deliberately blocked.
        completed_while_inference_blocked = (
            ingestion_finished.wait(timeout=0.2)
        )

        release_inference.set()

        worker.join(timeout=3)
        ingest.join(timeout=3)

        if worker.is_alive() or ingest.is_alive():
            raise RuntimeError(
                "Worker did not terminate cleanly."
            )

        if worker_errors:
            raise RuntimeError(
                "Expiration worker error: "
                + str(worker_errors)
            )

        if ingestion_errors:
            raise RuntimeError(
                "Ingestion error: "
                + str(ingestion_errors)
            )

        report = {
            "ingestion_completed_while_inference_blocked":
                completed_while_inference_blocked,
            "ingestion_latency_ms": round(elapsed[0], 3),
            "inference_delay_test_ms": 200,
            "lock_contention_observed":
                not completed_while_inference_blocked,
            "production_source_modified": False
        }

        output = OUT / "step71_lock_contention_audit.json"
        output.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

        print("\nRESULTS")
        print(
            "Ingestion completed during blocked inference:",
            completed_while_inference_blocked
        )
        print(
            "Packet ingestion latency:",
            f"{elapsed[0]:.3f} ms"
        )
        print(
            "Lock contention observed:",
            not completed_while_inference_blocked
        )

        print("\nSTEP 71 COMPLETE")
        print("Report:", output)

    finally:
        release_inference.set()
        live_detection.detect_network_flow = original_detector

if __name__ == "__main__":
    main()
