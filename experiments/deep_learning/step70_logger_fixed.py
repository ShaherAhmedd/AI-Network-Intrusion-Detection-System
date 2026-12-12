from pathlib import Path
import ast
import importlib
import json
import shutil
import sys
import tempfile
import time
import statistics

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
BACKUP = ROOT / "src/live_detection_step70_backup_20261117_232252_494027.py"
REPORT = ROOT / "experiments/deep_learning/step70_logging_validation.json"

sys.path.insert(0, str(ROOT / "src"))

NEW_SAVE = r'''
    def save_results(self, detection_results):
        """Save JSON arrays or append-only JSONL events."""
        if not detection_results:
            return 0

        if self.file_path.suffix.lower() == ".jsonl":
            events = [
                detection_to_event(result)
                for result in detection_results
            ]

            payload = "".join(
                json.dumps(event, separators=(",", ":")) + "\n"
                for event in events
            )

            with self.file_path.open("a", encoding="utf-8") as file:
                file.write(payload)

            return len(events)

        if self.file_path.exists():
            with self.file_path.open("r", encoding="utf-8") as file:
                existing_events = json.load(file)
        else:
            existing_events = []

        if not isinstance(existing_events, list):
            raise ValueError("Detection log must contain a JSON list.")

        new_events = [
            detection_to_event(result)
            for result in detection_results
        ]

        existing_events.extend(new_events)

        temporary_file = self.file_path.with_suffix(".tmp")

        with temporary_file.open("w", encoding="utf-8") as file:
            json.dump(existing_events, file, indent=4)

        temporary_file.replace(self.file_path)
        return len(new_events)
'''

NEW_LOAD = r'''
    def load_events(self):
        """Load events from JSON or JSONL files."""
        if not self.file_path.exists():
            return []

        if self.file_path.suffix.lower() == ".jsonl":
            with self.file_path.open("r", encoding="utf-8") as file:
                return [
                    json.loads(line)
                    for line in file
                    if line.strip()
                ]

        with self.file_path.open("r", encoding="utf-8") as file:
            return json.load(file)
'''

def replace_methods(source):
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)

    logger_classes = [
        node for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == "DetectionEventLogger"
    ]

    if len(logger_classes) != 1:
        raise RuntimeError("DetectionEventLogger not found uniquely.")

    methods = {
        node.name: node
        for node in logger_classes[0].body
        if isinstance(node, ast.FunctionDef)
    }

    if "save_results" not in methods or "load_events" not in methods:
        raise RuntimeError("Required logger methods missing.")

    replacements = [
        (methods["save_results"], NEW_SAVE),
        (methods["load_events"], NEW_LOAD),
    ]

    # Work backwards to preserve original line positions.
    for node, replacement in sorted(
        replacements,
        key=lambda item: item[0].lineno,
        reverse=True
    ):
        lines[node.lineno - 1:node.end_lineno] = [
            replacement.strip("\n") + "\n"
        ]

    updated = "".join(lines)
    ast.parse(updated)

    return updated

def make_result(index):
    return {
        "flow_key": (
            "10.10.0.1", 45000 + index,
            "10.10.0.2", 8080, 6
        ),
        "classification": "BENIGN",
        "prediction": 0,
        "attack_probability": 0.01,
        "packets_processed": 20,
        "model": "HistGradientBoostingClassifier",
        "expiration_reason": "INACTIVITY_TIMEOUT",
    }

def benchmark(fn, runs=50):
    values = []

    for _ in range(runs):
        start = time.perf_counter_ns()
        fn()
        values.append(
            (time.perf_counter_ns() - start) / 1e6
        )

    values.sort()

    return {
        "mean_ms": round(statistics.mean(values), 5),
        "p95_ms": round(values[int(.95 * (len(values) - 1))], 5),
    }

def main():
    print("=" * 72)
    print("STEP 70 - JSONL LOGGER IMPLEMENTATION")
    print("=" * 72)

    source = SOURCE.read_text(encoding="utf-8-sig")

    if BACKUP.exists():
        raise RuntimeError(
            "Backup already exists. No changes made."
        )

    updated = replace_methods(source)

    shutil.copy2(SOURCE, BACKUP)

    try:
        SOURCE.write_text(updated, encoding="utf-8")

        import live_detection
        importlib.invalidate_caches()
        importlib.reload(live_detection)

        Logger = live_detection.DetectionEventLogger

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)

            json_logger = Logger(directory / "events.json")
            jsonl_logger = Logger(directory / "events.jsonl")

            batch = [make_result(i) for i in range(10)]

            assert json_logger.save_results(batch) == 10
            assert jsonl_logger.save_results(batch) == 10

            def normalize_events(events):
                return [
                    {
                        key: value
                        for key, value in event.items()
                        if key != "timestamp"
                    }
                    for event in events
                ]

            assert (
                normalize_events(json_logger.load_events())
                == normalize_events(jsonl_logger.load_events())
            )

            assert json_logger.save_results(batch) == 10
            assert jsonl_logger.save_results(batch) == 10

            assert (
                normalize_events(json_logger.load_events())
                == normalize_events(jsonl_logger.load_events())
            )

            assert len(jsonl_logger.load_events()) == 20

            # Benchmark with 1,000 existing events.
            initial = [
                live_detection.detection_to_event(make_result(i))
                for i in range(1000)
            ]

            json_logger.file_path.write_text(
                json.dumps(initial),
                encoding="utf-8"
            )

            jsonl_logger.file_path.write_text(
                "".join(
                    json.dumps(event) + "\n"
                    for event in initial
                ),
                encoding="utf-8"
            )

            event = [make_result(9999)]

            json_metrics = benchmark(
                lambda: json_logger.save_results(event)
            )

            jsonl_metrics = benchmark(
                lambda: jsonl_logger.save_results(event)
            )

            assert len(json_logger.load_events()) == 1050
            assert len(jsonl_logger.load_events()) == 1050

        speedup = (
            json_metrics["mean_ms"]
            / jsonl_metrics["mean_ms"]
        )

        report = {
            "json_compatibility": True,
            "jsonl_persistence": True,
            "event_equivalence": True,
            "json": json_metrics,
            "jsonl": jsonl_metrics,
            "speedup": round(speedup, 2),
            "production_capture_switched_to_jsonl": False,
            "backup": str(BACKUP)
        }

        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

        print("\nVALIDATION")
        print("Existing JSON compatibility: PASS")
        print("JSONL persistence: PASS")
        print("Event equivalence: PASS")

        print("\nPERFORMANCE")
        print(f"JSON rewrite: {json_metrics['mean_ms']:.4f} ms")
        print(f"JSONL append: {jsonl_metrics['mean_ms']:.4f} ms")
        print(f"Speedup: {speedup:.2f}x")

        print("\nSTEP 70 COMPLETE")
        print("Backup:", BACKUP)
        print("Report:", REPORT)
        print("Live capture configuration unchanged.")

    except Exception:
        shutil.copy2(BACKUP, SOURCE)
        print("[ROLLBACK] Original live_detection.py restored.")
        raise

if __name__ == "__main__":
    main()
