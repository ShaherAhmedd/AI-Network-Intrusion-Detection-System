from pathlib import Path
import sys
import json
import math
import joblib
import numpy as np
import pandas as pd

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from feature_extraction import BinaryFlagCompatibilityTracker

MODEL_PATH = ROOT / "models/intrusion_detection_hgb.joblib"
SCHEMA_PATH = ROOT / "models/feature_schema.json"
OUTPUT = ROOT / "experiments/deep_learning/step131_model_sensitivity.json"

schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
feature_names = schema["feature_names"]

model = joblib.load(MODEL_PATH)

FLAGS = {
    "FIN": False,
    "SYN": False,
    "RST": False,
    "PSH": False,
    "ACK": True,
    "URG": False,
    "ECE": False,
    "CWE": False,
}

def extract(lengths, interval=0.001):
    tracker = BinaryFlagCompatibilityTracker()

    for i, length in enumerate(lengths):
        tracker.update(
            direction="Forward",
            packet_length=length,
            timestamp=1.0 + i * interval,
            protocol=6,
            tcp_flags=FLAGS,
            header_length=20,
            tcp_payload_length=length,
            tcp_window_size=65535,
        )

    features = tracker.get_features()

    missing = set(feature_names) - set(features)
    extra = set(features) - set(feature_names)

    assert not missing, f"Missing features: {missing}"
    assert not extra, f"Unexpected features: {extra}"

    values = [float(features[name]) for name in feature_names]

    assert all(math.isfinite(v) for v in values)

    return values

scenarios = {
    "aggregated_1_packet": [28640],
    "segmented_20_packets": [1432] * 20,
    "segmented_10_packets": [2864] * 10,
    "segmented_5_packets": [5728] * 5,
}

X = pd.DataFrame(
    [extract(lengths) for lengths in scenarios.values()],
    columns=feature_names
)

predictions = model.predict(X)

if hasattr(model, "predict_proba"):
    probabilities = model.predict_proba(X)
    classes = [
        str(value)
        for value in getattr(model, "classes_", [])
    ]
else:
    probabilities = None
    classes = []

results = {}

print("=" * 72)
print("STEP 131 - MODEL SENSITIVITY TO TCP AGGREGATION")
print("=" * 72)

for i, name in enumerate(scenarios):
    prediction = predictions[i]

    if hasattr(prediction, "item"):
        prediction = prediction.item()

    row = {
        "packet_count": len(scenarios[name]),
        "prediction": str(prediction),
    }

    if probabilities is not None:
        row["class_probabilities"] = {
            label: float(probabilities[i][j])
            for j, label in enumerate(classes)
        }

    results[name] = row

    print(f"\n{name}")
    print("  Packets:", row["packet_count"])
    print("  Prediction:", row["prediction"])

    if "class_probabilities" in row:
        for label, probability in row["class_probabilities"].items():
            print(f"  P({label}): {probability:.6f}")

unique_predictions = {
    row["prediction"]
    for row in results.values()
}

print("\nSUMMARY")
print("-" * 72)
print("Feature count:", len(feature_names))
print("Different predicted classes:", len(unique_predictions))
print("Prediction changed:", len(unique_predictions) > 1)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 131,
        "experiment_type": "synthetic_model_sensitivity",
        "scenarios": results,
        "prediction_changed": len(unique_predictions) > 1,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 131 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
