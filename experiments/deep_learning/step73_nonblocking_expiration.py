from pathlib import Path
from datetime import datetime
import ast
import importlib
import json
import shutil
import sys
import threading
import time
import traceback

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
REPORT = ROOT / "experiments/deep_learning/step73_concurrency_validation.json"
BACKUP = ROOT / "src" / (
    "live_detection_step73_backup_"
    + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    + ".py"
)

sys.path.insert(0, str(ROOT / "src"))

NEW_EXPIRE = '''
    def expire_flows(self, current_time):
        """
        Legacy synchronous expiration API.

        The engine uses detach_expired_flows() instead so inference
        can run without holding the packet-ingestion lock.
        """
        expired = self.detach_expired_flows(current_time)
        results = []
        for flow_key, packets in expired:
            detection = analyze_packet_flow(packets)
            results.append({
                "flow_id": str(flow_key),
                **detection,
                "expiration_reason": "INACTIVITY_TIMEOUT"
            })
        return results

    def detach_expired_flows(self, current_time):
        """
        Detach inactive packet lists. Caller must hold engine.lock.
        """
        expired = []
        for flow_key in list(self.flows):
            last_packet_time = self.last_seen.get(flow_key)
            if last_packet_time is None:
                continue
            if current_time - last_packet_time < self.inactivity_timeout:
                continue

            packets = self.flows.pop(flow_key)
            self.last_seen.pop(flow_key, None)
            expired.append((flow_key, packets))

        return expired
'''

NEW_CHECK = '''
    def check_expired_flows(self):
        """
        Detach flows under lock; perform inference outside lock.

        A dedicated expiration lock prevents concurrent expiration
        calls from analyzing or retrying the same detached flow.
        """
        if not hasattr(self, "_expiration_analysis_lock"):
            with self.lock:
                if not hasattr(self, "_expiration_analysis_lock"):
                    self._expiration_analysis_lock = threading.Lock()
                    self._pending_expired_flows = deque()

        with self._expiration_analysis_lock:
            with self.lock:
                newly_expired = self.flow_manager.detach_expired_flows(
                    current_time=time.time()
                )
                self._pending_expired_flows.extend(newly_expired)
                work = list(self._pending_expired_flows)
                self._pending_expired_flows.clear()

            results = []

            for index, (flow_key, packets) in enumerate(work):
                try:
                    detection = analyze_packet_flow(packets)
                except Exception:
                    # Keep the failed flow and all unprocessed flows
                    # available for retry. Successful results are
                    # published before propagating the exception.
                    with self.lock:
                        self._pending_expired_flows.extendleft(
                            reversed(work[index:])
                        )
                        self.detection_results.extend(results)
                    raise

                results.append({
                    "flow_id": str(flow_key),
                    **detection,
                    "expiration_reason": "INACTIVITY_TIMEOUT"
                })

            with self.lock:
                self.detection_results.extend(results)

            return results
'''

def patch_source(source):
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)

    replacements = []

    targets = {
        ("AutoDetectionFlowManager", "expire_flows"): NEW_EXPIRE,
        ("LiveDetectionEngine", "check_expired_flows"): NEW_CHECK,
    }

    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue

        for method in cls.body:
            if not isinstance(method, ast.FunctionDef):
                continue

            key = (cls.name, method.name)

            if key in targets:
                replacements.append((method, targets[key]))

    if len(replacements) != len(targets):
        raise RuntimeError(
            "Expected methods not found uniquely. "
            "Production source unchanged."
        )

    for method, replacement in sorted(
        replacements,
        key=lambda item: item[0].lineno,
        reverse=True
    ):
        lines[method.lineno - 1:method.end_lineno] = [
            replacement.strip("\n") + "\n"
        ]

    updated = "".join(lines)
    ast.parse(updated)
    return updated

def packet(index, timestamp):
    from scapy.all import Ether, IP, TCP, Raw

    pkt = (
        Ether()
        / IP(src="10.30.0.1", dst="10.30.0.2")
        / TCP(
            sport=40000 + index,
            dport=8080,
            flags="PA",
            window=8192
        )
        / Raw(load=b"X" * 32)
    )
    pkt = Ether(bytes(pkt))
    pkt.time = timestamp
    return pkt

def validate(module):
    engine = module.LiveDetectionEngine(
        inactivity_timeout=0.1,
        check_interval=1.0
    )

    original = module.analyze_packet_flow
    started = threading.Event()
    release = threading.Event()

    analyzed = []
    errors = []
    ingest_errors = []
    ingest_done = threading.Event()
    ingestion_ms = []

    def fake_analysis(packets):
        analyzed.append(id(packets))
        started.set()

        if not release.wait(timeout=5):
            raise RuntimeError("Controlled inference timeout")

        return {
            "prediction": 0,
            "classification": "BENIGN",
            "attack_probability": 0.01,
            "benign_probability": 0.99,
            "model": "ControlledTestModel",
            "packets_processed": len(packets),
            "flow_key": (
                "10.30.0.1", 40000,
                "10.30.0.2", 8080, 6
            )
        }

    module.analyze_packet_flow = fake_analysis

    try:
        old = packet(0, time.time() - 2)
        engine.process_packet(old)

        def expire():
            try:
                engine.check_expired_flows()
            except Exception as exc:
                errors.append(repr(exc))

        worker = threading.Thread(target=expire, daemon=True)
        worker.start()

        assert started.wait(timeout=3), (
            "Expiration did not reach inference"
        )

        def ingest():
            begin = time.perf_counter_ns()
            try:
                engine.process_packet(packet(1, time.time()))
            except Exception as exc:
                ingest_errors.append(repr(exc))
            finally:
                ingestion_ms.append(
                    (time.perf_counter_ns() - begin) / 1e6
                )
                ingest_done.set()

        ingester = threading.Thread(target=ingest, daemon=True)
        ingester.start()

        # The same controlled window used in STEP 71.
        completed_during_inference = ingest_done.wait(0.2)

        release.set()
        worker.join(timeout=3)
        ingester.join(timeout=3)

        assert not worker.is_alive(), "Expiration thread stuck"
        assert not ingester.is_alive(), "Ingestion thread stuck"
        assert not errors, errors
        assert not ingest_errors, ingest_errors
        assert completed_during_inference, (
            "Packet ingestion was blocked by inference"
        )

        results = engine.get_results()

        ml_results = [
            item for item in results
            if item.get("model") == "ControlledTestModel"
        ]

        assert len(ml_results) == 1, (
            "Expected exactly one completed ML detection"
        )
        assert ml_results[0]["expiration_reason"] == (
            "INACTIVITY_TIMEOUT"
        )

        # Expiration should not process the same flow twice.
        engine.check_expired_flows()
        assert len(analyzed) == 1, (
            "A detached flow was analyzed twice"
        )

        assert engine.get_results() == [], (
            "Unexpected duplicate detection results"
        )

        assert len(engine.flow_manager.flows) == 1, (
            "Newly ingested flow was lost"
        )

        return {
            "ingestion_completed_during_inference":
                completed_during_inference,
            "ingestion_latency_ms": round(ingestion_ms[0], 3),
            "completed_ml_detections": len(ml_results),
            "duplicate_analysis": False,
            "new_flow_preserved": True
        }

    finally:
        release.set()
        module.analyze_packet_flow = original

def main():
    print("=" * 72)
    print("STEP 73 - NONBLOCKING FLOW EXPIRATION")
    print("=" * 72)

    source = SOURCE.read_text(encoding="utf-8-sig")
    updated = patch_source(source)

    shutil.copy2(SOURCE, BACKUP)

    try:
        SOURCE.write_text(updated, encoding="utf-8")

        import live_detection
        importlib.invalidate_caches()
        importlib.reload(live_detection)

        result = validate(live_detection)

        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(
            json.dumps({
                **result,
                "source_backup": str(BACKUP),
                "production_source_modified": True,
                "logging_lock_optimization_pending": True
            }, indent=2),
            encoding="utf-8"
        )

        print("\nVALIDATION")
        print("Packet ingestion during inference: PASS")
        print("Detection result preserved: PASS")
        print("Duplicate-flow prevention: PASS")
        print("New active flow preserved: PASS")

        print("\nPERFORMANCE")
        print(
            "Packet ingestion latency:",
            f"{result['ingestion_latency_ms']:.3f} ms"
        )

        print("\nSTEP 73 COMPLETE")
        print("Backup:", BACKUP)
        print("Report:", REPORT)

    except Exception:
        shutil.copy2(BACKUP, SOURCE)
        print("[ROLLBACK] Original source restored.")
        traceback.print_exc()
        raise

if __name__ == "__main__":
    main()
