from pathlib import Path
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

root = Path("experiments/deep_learning")
processed = root / "processed"

schema = json.loads(
    Path("models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)

features = schema["feature_names"]

model = joblib.load(
    "models/intrusion_detection_hgb.joblib"
)

scaler = joblib.load(processed / "scaler.joblib")

X_scaled = np.load(
    processed / "X_test.npy",
    mmap_mode="r"
)

y_test = np.load(
    processed / "y_test.npy",
    mmap_mode="r"
)

print("=" * 65)
print("STEP 49 - HGB REPRODUCIBILITY CHECK")
print("=" * 65)

assert list(model.feature_names_in_) == features
assert X_scaled.shape[1] == len(features)

# Convert the scaled neural-network features back into
# the original imputed feature space expected by HGB.
X_original = scaler.inverse_transform(X_scaled)

X_df = pd.DataFrame(
    X_original,
    columns=features
)

predictions = model.predict(X_df)

tn, fp, fn, tp = confusion_matrix(
    y_test,
    predictions,
    labels=[0, 1]
).ravel()

results = {
    "accuracy": float(accuracy_score(y_test, predictions)),
    "precision": float(precision_score(y_test, predictions)),
    "recall": float(recall_score(y_test, predictions)),
    "f1": float(f1_score(y_test, predictions)),
    "false_positive_rate": float(fp / (fp + tn)),
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp)
}

print("\nHGB TEST METRICS\n")

for key, value in results.items():
    if isinstance(value, float):
        print(f"{key}: {value:.6f}")
    else:
        print(f"{key}: {value:,}")

output = root / "hgb_reproducibility_check.json"

output.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\nSaved:", output)
print("Existing models and datasets unchanged.")
