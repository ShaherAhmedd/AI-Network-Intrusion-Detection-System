from pathlib import Path
import ast
import json
import shutil
import sys
import time
import statistics

import joblib
import numpy as np

ROOT = Path.cwd()
SOURCE = ROOT / "src/inference.py"
BACKUP = ROOT / "src/inference_step69_backup.py"
SCHEMA = ROOT / "models/feature_schema.json"
MODEL = ROOT / "models/intrusion_detection_hgb.joblib"
OUT = ROOT / "experiments/deep_learning/step69_inference_validation.json"

sys.path.insert(0, str(ROOT / "src"))

from inference import IntrusionDetectionModel

old_code = '''        prediction = int(self.model.predict(X)[0])

        probabilities = self.model.predict_proba(X)[0]'''

new_code = '''        probabilities = self.model.predict_proba(X)[0]

        # Derive classification from the estimator's own class ordering.
        prediction = int(
            self.model.classes_[int(np.argmax(probabilities))]
        )'''

def benchmark(fn, runs=100):
    for _ in range(10):
        fn()

    samples = []

    for _ in range(runs):
        start = time.perf_counter_ns()
        fn()
        samples.append(
            (time.perf_counter_ns() - start) / 1e6
        )

    samples.sort()

    return {
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "p95_ms": samples[int(.95 * (len(samples) - 1))]
    }

def main():
    print("=" * 72)
    print("STEP 69 - SAFE HGB INFERENCE OPTIMIZATION")
    print("=" * 72)

    source = SOURCE.read_text(encoding="utf-8-sig")

    if old_code not in source:
        if new_code in source:
            print("Optimization already applied.")
            return
        raise RuntimeError("Expected source block not found.")

    if BACKUP.exists():
        raise RuntimeError(
            "Backup already exists. Resolve it before patching."
        )

    schema = json.loads(SCHEMA.read_text(encoding="utf-8-sig"))
    names = schema["feature_names"]

    model = joblib.load(MODEL)

    # Use real, unscaled model-compatible data for validation.
    X_scaled = np.load(
        ROOT / "experiments/deep_learning/processed/X_test.npy",
        mmap_mode="r"
    )

    scaler = joblib.load(
        ROOT / "experiments/deep_learning/processed/scaler.joblib"
    )

    import pandas as pd

    sample_count = min(500, len(X_scaled))

    X_raw = scaler.inverse_transform(
        np.asarray(X_scaled[:sample_count], dtype=np.float64)
    )

    X = pd.DataFrame(X_raw, columns=names)

    # Establish reference predictions before editing.
    expected_predictions = model.predict(X)
    expected_probabilities = model.predict_proba(X)

    wrapper = IntrusionDetectionModel(MODEL, SCHEMA)

    sample = {
        name: float(value)
        for name, value in zip(names, X_raw[0])
    }

    before = benchmark(lambda: wrapper.predict(sample))

    shutil.copy2(SOURCE, BACKUP)

    try:
        updated = source.replace(old_code, new_code, 1)
        ast.parse(updated)

        SOURCE.write_text(updated, encoding="utf-8")

        import importlib
        import inference

        importlib.invalidate_caches()
        importlib.reload(inference)

        optimized = inference.IntrusionDetectionModel(
            MODEL, SCHEMA
        )

        actual_predictions = []
        actual_probabilities = []

        for row in X_raw:
            features = {
                name: float(value)
                for name, value in zip(names, row)
            }

            result = optimized.predict(features)

            actual_predictions.append(result["prediction"])
            actual_probabilities.append([
                result["benign_probability"],
                result["attack_probability"]
            ])

        actual_predictions = np.asarray(actual_predictions)
        actual_probabilities = np.asarray(actual_probabilities)

        if not np.array_equal(
            actual_predictions,
            expected_predictions
        ):
            raise AssertionError("Prediction mismatch.")

        if not np.allclose(
            actual_probabilities,
            expected_probabilities,
            rtol=1e-12,
            atol=1e-12
        ):
            raise AssertionError("Probability mismatch.")

        after = benchmark(
            lambda: optimized.predict(sample)
        )

        speedup = before["mean_ms"] / after["mean_ms"]

        report = {
            "samples_verified": sample_count,
            "predictions_identical": True,
            "probabilities_identical_within_tolerance": True,
            "before": before,
            "after": after,
            "speedup": speedup,
            "backup": str(BACKUP)
        }

        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

        print("\nVALIDATION")
        print("Samples checked:", sample_count)
        print("Predictions identical: YES")
        print("Probabilities match: YES")

        print("\nPERFORMANCE")
        print(f"Before: {before['mean_ms']:.4f} ms")
        print(f"After:  {after['mean_ms']:.4f} ms")
        print(f"Speedup: {speedup:.2f}x")

        print("\nSTEP 69 COMPLETE")
        print("Backup:", BACKUP)
        print("Report:", OUT)

    except Exception:
        shutil.copy2(BACKUP, SOURCE)
        print("\n[ROLLBACK] Original inference.py restored.")
        raise

if __name__ == "__main__":
    main()
