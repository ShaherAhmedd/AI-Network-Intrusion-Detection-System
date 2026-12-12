import sys
import json
import time
import statistics
import inspect
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from inference import IntrusionDetectionModel

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

MODEL_PATH = ROOT / "models/intrusion_detection_hgb.joblib"
SCHEMA_PATH = ROOT / "models/feature_schema.json"

DATA_PATH = (
    ROOT
    / "experiments/deep_learning/processed/X_test.npy"
)

SCALER_PATH = (
    ROOT
    / "experiments/deep_learning/processed/scaler.joblib"
)

print("=" * 72)
print("STEP 68 - HGB INFERENCE OPTIMIZATION AUDIT")
print("=" * 72)

schema = json.loads(
    SCHEMA_PATH.read_text(encoding="utf-8-sig")
)
features = schema["feature_names"]

model = joblib.load(MODEL_PATH)
wrapper = IntrusionDetectionModel(
    MODEL_PATH, SCHEMA_PATH
)

X_scaled = np.load(
    DATA_PATH, mmap_mode="r"
)

scaler = joblib.load(SCALER_PATH)

N = min(200, len(X_scaled))

X_raw = scaler.inverse_transform(
    np.asarray(X_scaled[:N], dtype=np.float64)
)

X_df = pd.DataFrame(
    X_raw,
    columns=features
)

print("\nModel:", type(model).__name__)
print("Feature count:", len(features))
print("Test samples:", N)

print("\nINFERENCE SOURCE INSPECTION")

source = inspect.getsource(
    IntrusionDetectionModel.predict
)

print(source)

print("\nCORRECTNESS VERIFICATION")

# Preserve the estimator's original class ordering.
probabilities = model.predict_proba(X_df)
classes = np.asarray(model.classes_)

direct_predictions = model.predict(X_df)

probability_predictions = classes[
    np.argmax(probabilities, axis=1)
]

matches = np.array_equal(
    direct_predictions,
    probability_predictions
)

print(
    "Direct predict() matches probability-based "
    "classification:",
    matches
)

if not matches:
    raise RuntimeError(
        "Predictions differ. Optimization not safe."
    )

def benchmark(fn, repetitions=100, warmup=10):
    for _ in range(warmup):
        fn()

    measurements = []

    for _ in range(repetitions):
        start = time.perf_counter_ns()
        fn()
        measurements.append(
            (time.perf_counter_ns() - start) / 1e6
        )

    measurements.sort()

    return {
        "mean_ms": round(
            statistics.mean(measurements), 5
        ),
        "median_ms": round(
            statistics.median(measurements), 5
        ),
        "p95_ms": round(
            measurements[int(.95 * (len(measurements) - 1))],
            5
        ),
    }

sample_df = X_df.iloc[[0]]
sample_dict = {
    name: float(value)
    for name, value in zip(
        features,
        X_raw[0]
    )
}

def original_wrapper():
    return wrapper.predict(sample_dict)

def direct_predict():
    return model.predict(sample_df)

def direct_probability():
    return model.predict_proba(sample_df)

def combined_current():
    prediction = model.predict(sample_df)
    probability = model.predict_proba(sample_df)
    return prediction, probability

def optimized_single_call():
    probabilities = model.predict_proba(sample_df)[0]
    index = int(np.argmax(probabilities))
    return classes[index], probabilities[index]

tests = {
    "original_wrapper": original_wrapper,
    "direct_predict": direct_predict,
    "direct_probability": direct_probability,
    "predict_plus_probability": combined_current,
    "single_probability_call": optimized_single_call,
}

results = {}

print("\nSINGLE-FLOW BENCHMARK")

for name, fn in tests.items():
    metrics = benchmark(fn)
    results[name] = metrics

    print(
        f"{name:28s} "
        f"mean={metrics['mean_ms']:9.4f} ms | "
        f"p95={metrics['p95_ms']:9.4f} ms"
    )

old = results["predict_plus_probability"]["mean_ms"]
new = results["single_probability_call"]["mean_ms"]

if new > 0:
    print(
        f"\nPotential estimator-call speedup: "
        f"{old / new:.2f}x"
    )

report = {
    "samples_verified": N,
    "predictions_identical": bool(matches),
    "benchmark": results,
    "notes": [
        "CPU-only, one-flow inference",
        "Uses the existing trained HGB estimator",
        "Preserves the estimator class ordering",
        "Does not modify production source files",
        "Does not include flow expiration or alert latency",
        "The source inspection must confirm whether the "
        "production wrapper performs redundant calls",
    ],
}

output = OUT / "step68_inference_audit.json"

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 68 COMPLETE")
print("=" * 72)
print("Results saved:", output)
print("Existing models and source files unchanged.")
