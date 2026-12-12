import json
import os
import statistics
import tempfile
import time
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

EVENT = {
    "timestamp": "2026-11-17T20:00:00",
    "source_ip": "10.10.0.1",
    "destination_ip": "10.10.0.2",
    "source_port": 45000,
    "destination_port": 8080,
    "protocol": 6,
    "classification": "BENIGN",
    "prediction": 0,
    "attack_probability": 0.001,
    "packets_processed": 20
}

def measure(fn, repetitions=100):
    samples = []

    for _ in range(repetitions):
        start = time.perf_counter_ns()
        fn()
        samples.append(
            (time.perf_counter_ns() - start) / 1e6
        )

    return {
        "mean_ms": round(statistics.mean(samples), 5),
        "median_ms": round(statistics.median(samples), 5),
        "p95_ms": round(
            sorted(samples)[int(.95 * (len(samples) - 1))],
            5
        ),
    }

def append_jsonl(path, event, durable=False):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

        if durable:
            f.flush()
            os.fsync(f.fileno())

def rewrite_json(path, event):
    with path.open("r", encoding="utf-8") as f:
        events = json.load(f)

    events.append(event)

    with path.open("w", encoding="utf-8") as f:
        json.dump(events, f)

print("=" * 72)
print("STEP 67 - EVENT LOGGING PERFORMANCE")
print("=" * 72)

results = {}

with tempfile.TemporaryDirectory() as temp:
    temp = Path(temp)

    for count in (0, 100, 1000, 5000):
        print(f"\nInitial events: {count}")

        base = [EVENT.copy() for _ in range(count)]

        json_path = temp / "events.json"
        jsonl_path = temp / "events.jsonl"
        durable_path = temp / "events_durable.jsonl"

        json_path.write_text(
            json.dumps(base),
            encoding="utf-8"
        )

        initial_lines = "".join(
            json.dumps(event) + "\n"
            for event in base
        )

        jsonl_path.write_text(
            initial_lines,
            encoding="utf-8"
        )

        durable_path.write_text(
            initial_lines,
            encoding="utf-8"
        )

        traditional = measure(
            lambda: rewrite_json(json_path, EVENT),
            repetitions=100
        )

        append = measure(
            lambda: append_jsonl(
                jsonl_path, EVENT, durable=False
            ),
            repetitions=100
        )

        durable = measure(
            lambda: append_jsonl(
                durable_path, EVENT, durable=True
            ),
            repetitions=100
        )

        results[str(count)] = {
            "json_rewrite": traditional,
            "jsonl_append": append,
            "jsonl_durable": durable,
        }

        print(
            f"JSON rewrite:    "
            f"{traditional['mean_ms']:.4f} ms"
        )
        print(
            f"JSONL append:    "
            f"{append['mean_ms']:.4f} ms"
        )
        print(
            f"JSONL + fsync:   "
            f"{durable['mean_ms']:.4f} ms"
        )

        if append["mean_ms"] > 0:
            speedup = (
                traditional["mean_ms"]
                / append["mean_ms"]
            )
            print(f"Append speedup:  {speedup:.1f}x")

        # Validate all stored events are readable.
        with json_path.open(encoding="utf-8") as f:
            assert len(json.load(f)) == count + 100

        with jsonl_path.open(encoding="utf-8") as f:
            assert sum(1 for _ in f) == count + 100

        with durable_path.open(encoding="utf-8") as f:
            assert sum(1 for _ in f) == count + 100

output = OUT / "step67_logging_benchmark.json"
output.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 67 COMPLETE")
print("=" * 72)
print("Results:", output)
print("Production event logs unchanged.")
print("Production source files unchanged.")
