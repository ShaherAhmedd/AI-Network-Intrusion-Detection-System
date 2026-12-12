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
SRC = ROOT / "src/live_detection.py"
BACKUP = ROOT / "src/live_detection_step70_backup.py"
OUT = ROOT / "experiments/deep_learning/step70_logging_validation.json"

sys.path.insert(0, str(ROOT / "src"))

OLD = '''    def save_results(self, detection_results):
        """
        Convert detection results into dashboard events
        and append them to the JSON file.
        """
        if not detection_results:
            return 0'''

NEW = '''    def save_results(self, detection_results):
        """
        Save detection events.

        .jsonl: append-only, one JSON object per line.
        .json: existing dashboard-compatible JSON array.
        """
        if not detection_results:
            return 0

        if self.file_path.suffix.lower() == ".jsonl":
            new_events = [
                detection_to_event(result)
                for result in detection_results
            ]

            # Build the batch before opening the file so
            # serialization errors cannot cause partial writes.
            payload = "".join(
                json.dumps(event, separators=(",", ":")) + "\\\\n"
                for event in new_events
            )

            with self.file_path.open("a", encoding="utf-8") as file:
                file.write(payload)

            return len(new_events)'''

OLD_LOAD = '''    def load_events(self):
        """Read all saved detection events."""
        if not self.file_path.exists():
            return []
        with open(self.file_path, "r", encoding="utf-8") as file:
            return json.load(file)'''

NEW_LOAD = '''    def load_events(self):
        """Read existing JSON arrays or append-only JSONL events."""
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
            return json.load(file)'''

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

def bench(fn, runs=100):
    samples = []

    for _ in range(runs):
        start = time.perf_counter_ns()
        fn()
        samples.append(
            (time.perf_counter_ns() - start) / 1e6
        )

    samples.sort()
    return {
        "mean_ms": round(statistics.mean(samples), 5),
        "p95_ms": round(
            samples[int(.95 * (len(samples) - 1))], 5
        ),
    }

def main():
    print("=" * 72)
    print("STEP 70 - FAST JSONL LOGGER VALIDATION")
    print("=" * 72)

    source = SRC.read_text(encoding="utf-8-sig")

    if BACKUP.exists():
        raise RuntimeError(
            "Backup already exists. Resolve before patching."
        )

    if source.count(OLD) != 1 or source.count(OLD_LOAD) != 1:
        raise RuntimeError(
            "Expected source blocks not found exactly once."
        )

    # Important: the source needs an actual escaped newline
    # inside the generated Python string literal.
    new_save = NEW.replace(' + "\\\\n"', ' + "\\n"')

    updated = source.replace(OLD, new_save, 1)
    updated = updated.replace(OLD_LOAD, NEW_LOAD, 1)

    ast.parse(updated)

    shutil.copy2(SRC, BACKUP)

    try:
        SRC.write_text(updated, encoding="utf-8")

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

            assert json_logger.load_events() == jsonl_logger.load_events()

            assert json_logger.save_results(batch) == 10
            assert jsonl_logger.save_results(batch) == 10

            assert json_logger.load_events() == jsonl_logger.load_events()
            assert len(jsonl_logger.load_events()) == 20

            # Verify the existing JSON output remains a valid array.
            with (directory / "events.json").open(
                encoding="utf-8"
            ) as file:
                assert isinstance(json.load(file), list)

            # Verify the JSONL output has exactly one event per line.
            with (directory / "events.jsonl").open(
                encoding="utf-8"
            ) as file:
                lines = file.readlines()

            assert len(lines) == 20
            assert all(
                isinstance(json.loads(line), dict)
                for line in lines
            )

            # Compare both implementations with 1000 prior events.
            initial = [make_result(i) for i in range(1000)]

            json_logger.file_path.write_text(
                json.dumps([
                    live_detection.detection_to_event(r)
                    for r in initial
                ]),
                encoding="utf-8"
            )

            jsonl_logger.file_path.write_text(
                "".join(
                    json.dumps(
                        live_detection.detection_to_event(r)
                    ) + "\n"
                    for r in initial
                ),
                encoding="utf-8"
            )

            single = [make_result(9999)]

            json_metrics = bench(
                lambda: json_logger.save_results(single),
                runs=100
            )

            jsonl_metrics = bench(
                lambda: jsonl_logger.save_results(single),
                runs=100
            )

            assert len(json_logger.load_events()) == 1100
            assert len(jsonl_logger.load_events()) == 1100

        speedup = (
            json_metrics["mean_ms"]
            / jsonl_metrics["mean_ms"]
        )

        report = {
            "json_compatibility": "PASS",
            "jsonl_persistence": "PASS",
            "event_equivalence": "PASS",
            "json_mean_ms": json_metrics["mean_ms"],
            "jsonl_mean_ms": jsonl_metrics["mean_ms"],
            "speedup": round(speedup, 2),
            "production_capture_configuration_changed": False,
            "backup": str(BACKUP)
        }

        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

        print("\nVALIDATION")
        print("Existing JSON compatibility: PASS")
        print("JSONL persistence: PASS")
        print("Event equivalence: PASS")
        print("1100 saved events verified per format.")

        print("\nPERFORMANCE")
        print(
            f"JSON rewrite: {json_metrics['mean_ms']:.4f} ms"
        )
        print(
            f"JSONL append: {jsonl_metrics['mean_ms']:.4f} ms"
        )
        print(f"Speedup: {speedup:.2f}x")

        print("\n" + "=" * 72)
        print("STEP 70 COMPLETE")
        print("=" * 72)
        print("Backup:", BACKUP)
        print("Report:", OUT)
        print("Live capture configuration unchanged.")

    except Exception:
        shutil.copy2(BACKUP, SRC)
        print("[ROLLBACK] Original live_detection.py restored.")
        raise

if __name__ == "__main__":
    main()
