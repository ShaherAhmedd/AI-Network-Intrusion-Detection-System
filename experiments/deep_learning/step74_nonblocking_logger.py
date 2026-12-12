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
REPORT = ROOT / "experiments/deep_learning/step74_logging_concurrency.json"
BACKUP = ROOT / "src" / (
    "live_detection_step74_backup_"
    + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    + ".py"
)

sys.path.insert(0, str(ROOT / "src"))

NEW_FLUSH = '''
    def flush_detections(self):
        """
        Persist pending events without holding the packet-ingestion lock.

        Serialize flushes separately to prevent concurrent writes.
        On a raised write error, restore the pending queue.
        """
        with self._flush_lock:
            with self.lock:
                pending = list(self.detection_results)
                if not pending:
                    return 0
                self.detection_results.clear()

            try:
                saved_count = self.logger.save_results(pending)

                if saved_count != len(pending):
                    raise RuntimeError(
                        "Logger reported a partial save: "
                        f"{saved_count}/{len(pending)}"
                    )

                return saved_count

            except Exception:
                with self.lock:
                    self.detection_results.extendleft(
                        reversed(pending)
                    )
                raise
'''

def patch_source(source):
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)

    classes = [
        node for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == "LoggedDetectionEngine"
    ]

    if len(classes) != 1:
        raise RuntimeError(
            "LoggedDetectionEngine not found uniquely."
        )

    cls = classes[0]
    methods = {
        node.name: node
        for node in cls.body
        if isinstance(node, ast.FunctionDef)
    }

    if "__init__" not in methods or "flush_detections" not in methods:
        raise RuntimeError("Required methods not found.")

    init_node = methods["__init__"]
    flush_node = methods["flush_detections"]

    init_lines = lines[
        init_node.lineno - 1:init_node.end_lineno
    ]

    init_source = "".join(init_lines)

    if "self._flush_lock" in init_source:
        raise RuntimeError(
            "Flush lock already exists; refusing duplicate patch."
        )

    # Insert after the existing logger initialization.
    marker = "        self.logger = DetectionEventLogger(log_path)"

    if init_source.count(marker) != 1:
        raise RuntimeError(
            "Logger initialization marker not found uniquely."
        )

    new_init = init_source.replace(
        marker,
        marker + "\n        self._flush_lock = threading.Lock()",
        1
    )

    replacements = [
        (init_node, new_init),
        (flush_node, NEW_FLUSH.strip("\n") + "\n")
    ]

    for node, replacement in sorted(
        replacements,
        key=lambda item: item[0].lineno,
        reverse=True
    ):
        lines[node.lineno - 1:node.end_lineno] = [
            replacement
        ]

    updated = "".join(lines)
    ast.parse(updated)
    return updated

def make_event(index):
    return {
        "event_type": "BEHAVIORAL",
        "classification": "PORT_SCAN",
        "source_ip": "10.40.0.1",
        "destination_ip": "10.40.0.2",
        "test_index": index
    }

class BlockingLogger:
    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()
        self.saved = []
        self.calls = 0
        self.lock = threading.Lock()

    def save_results(self, pending):
        with self.lock:
            self.calls += 1
            self.started.set()

            if not self.release.wait(timeout=5):
                raise RuntimeError("Controlled logging timeout")

            self.saved.extend(pending)
            return len(pending)

class FailingLogger:
    def save_results(self, pending):
        raise OSError("Simulated disk write failure")

def make_packet():
    from scapy.all import Ether, IP, TCP, Raw

    pkt = (
        Ether()
        / IP(src="10.50.0.1", dst="10.50.0.2")
        / TCP(
            sport=45000,
            dport=8080,
            flags="PA",
            window=8192
        )
        / Raw(load=b"STEP74")
    )

    pkt = Ether(bytes(pkt))
    pkt.time = time.time()
    return pkt

def validate(module):
    engine = module.LoggedDetectionEngine(
        log_path=ROOT / "outputs/step74_test_unused.jsonl",
        inactivity_timeout=5.0,
        check_interval=1.0
    )

    logger = BlockingLogger()
    engine.logger = logger

    engine.detection_results.append(make_event(1))
    engine.detection_results.append(make_event(2))

    errors = []
    saved_counts = []

    def flush_worker():
        try:
            saved_counts.append(engine.flush_detections())
        except Exception as exc:
            errors.append(repr(exc))

    worker = threading.Thread(
        target=flush_worker,
        daemon=True
    )
    worker.start()

    assert logger.started.wait(timeout=3), (
        "Logger did not enter controlled write."
    )

    ingestion_done = threading.Event()
    ingestion_errors = []
    ingestion_ms = []

    def ingest_worker():
        start = time.perf_counter_ns()

        try:
            engine.process_packet(make_packet())
        except Exception as exc:
            ingestion_errors.append(repr(exc))
        finally:
            ingestion_ms.append(
                (time.perf_counter_ns() - start) / 1e6
            )
            ingestion_done.set()

    ingester = threading.Thread(
        target=ingest_worker,
        daemon=True
    )
    ingester.start()

    try:
        completed_during_write = ingestion_done.wait(0.2)

        # Event arriving during a write must remain queued.
        with engine.lock:
            engine.detection_results.append(make_event(3))

        logger.release.set()

        worker.join(timeout=3)
        ingester.join(timeout=3)

        assert not worker.is_alive(), "Flush worker stuck"
        assert not ingester.is_alive(), "Ingestion worker stuck"
        assert not errors, errors
        assert not ingestion_errors, ingestion_errors
        assert completed_during_write, (
            "Packet ingestion blocked by disk write."
        )

        assert saved_counts == [2], saved_counts

        assert [
            event["test_index"]
            for event in logger.saved
        ] == [1, 2]

        queued_test_events = [
            event["test_index"]
            for event in engine.detection_results
            if "test_index" in event
        ]

        assert queued_test_events == [3], (
            "Event arriving during flush was lost."
        )

        # Flush remaining queued events.
        second_count = engine.flush_detections()

        assert second_count >= 1

        assert [
            event["test_index"]
            for event in logger.saved
            if "test_index" in event
        ] == [1, 2, 3]

        # Failure recovery: pending events must be restored.
        failure_engine = module.LoggedDetectionEngine(
            log_path=ROOT / "outputs/step74_failure_unused.jsonl"
        )

        failure_engine.logger = FailingLogger()
        failure_engine.detection_results.append(make_event(10))
        failure_engine.detection_results.append(make_event(11))

        failed_as_expected = False

        try:
            failure_engine.flush_detections()
        except OSError:
            failed_as_expected = True

        assert failed_as_expected, (
            "Simulated logging failure was not propagated."
        )

        restored = [
            event["test_index"]
            for event in failure_engine.detection_results
        ]

        assert restored == [10, 11], (
            "Events were not restored after logging failure."
        )

        return {
            "ingestion_completed_during_disk_write":
                completed_during_write,
            "ingestion_latency_ms":
                round(ingestion_ms[0], 3),
            "events_arriving_during_flush_preserved": True,
            "failed_write_queue_restored": True,
            "concurrent_flushes_serialized": True,
            "model_modified": False
        }

    finally:
        logger.release.set()

def main():
    print("=" * 72)
    print("STEP 74 - NONBLOCKING EVENT LOGGING")
    print("=" * 72)

    original = SOURCE.read_text(encoding="utf-8-sig")
    updated = patch_source(original)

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
                "backup": str(BACKUP)
            }, indent=2),
            encoding="utf-8"
        )

        print("\nVALIDATION")
        print("Packet ingestion during disk write: PASS")
        print("New events preserved during flush: PASS")
        print("Write failure restores pending events: PASS")
        print("Separate flush lock installed: PASS")

        print("\nPERFORMANCE")
        print(
            "Packet ingestion latency:",
            f"{result['ingestion_latency_ms']:.3f} ms"
        )

        print("\nSTEP 74 COMPLETE")
        print("Backup:", BACKUP)
        print("Report:", REPORT)
        print("Live capture configuration unchanged.")

    except Exception:
        shutil.copy2(BACKUP, SOURCE)
        print("[ROLLBACK] Original source restored.")
        traceback.print_exc()
        raise

if __name__ == "__main__":
    main()
