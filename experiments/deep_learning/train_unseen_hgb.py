from pathlib import Path
import json
import time
import gc

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    precision_recall_curve,
)

ROOT = Path("experiments/deep_learning/unseen_attacks")

SCHEMA = json.loads(
    Path("models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)

FEATURES = SCHEMA["feature_names"]

EXPERIMENTS = [
    "unseen_bot",
    "unseen_portscan"
]

def calculate_metrics(y_true, probabilities, threshold):
    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision": float(
            precision_score(y_true, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true, predictions, zero_division=0)
        ),
        "f1": float(
            f1_score(y_true, predictions, zero_division=0)
        ),
        "false_positive_rate": float(
            fp / (fp + tn)
        ),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }

for experiment in EXPERIMENTS:
    print("\n" + "=" * 72, flush=True)
    print("TRAINING HGB:", experiment.upper(), flush=True)
    print("=" * 72, flush=True)

    folder = ROOT / experiment
    model_path = folder / "hgb_model.joblib"
    metrics_path = folder / "hgb_results.json"

    # Never overwrite an existing experimental model.
    if model_path.exists() or metrics_path.exists():
        print(
            "Existing HGB artifacts detected. "
            "Skipping to avoid overwriting:",
            experiment,
            flush=True
        )
        continue

    scaler = joblib.load(folder / "scaler.joblib")

    X_train_scaled = np.load(
        folder / "X_train.npy",
        mmap_mode="r"
    )
    y_train = np.load(folder / "y_train.npy")

    X_val_scaled = np.load(
        folder / "X_val.npy",
        mmap_mode="r"
    )
    y_val = np.load(folder / "y_val.npy")

    X_test_scaled = np.load(
        folder / "X_test.npy",
        mmap_mode="r"
    )
    y_test = np.load(folder / "y_test.npy")

    assert X_train_scaled.shape[1] == 63
    assert X_val_scaled.shape[1] == 63
    assert X_test_scaled.shape[1] == 63

    # Reverse StandardScaler because HGB does not require scaling.
    # Input is already imputed, so NaN handling was fitted on train only.
    X_train = scaler.inverse_transform(X_train_scaled)
    X_val = scaler.inverse_transform(X_val_scaled)

    del X_train_scaled, X_val_scaled
    gc.collect()

    X_train = pd.DataFrame(
        X_train,
        columns=FEATURES
    )

    X_val = pd.DataFrame(
        X_val,
        columns=FEATURES
    )

    model = HistGradientBoostingClassifier(
        max_iter=200,
        learning_rate=0.1,
        max_leaf_nodes=31,
        random_state=42,
        early_stopping=False
    )

    start = time.time()

    print("Fitting HGB model...", flush=True)
    model.fit(X_train, y_train)

    training_seconds = time.time() - start

    print(
        f"Training completed in {training_seconds:.1f} seconds",
        flush=True
    )

    print("Selecting threshold on validation data...", flush=True)

    val_probabilities = model.predict_proba(X_val)[:, 1]

    precision, recall, thresholds = precision_recall_curve(
        y_val,
        val_probabilities
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / np.maximum(
            precision[:-1] + recall[:-1],
            1e-12
        )
    )

    best_index = int(np.argmax(f1_values))
    best_threshold = float(thresholds[best_index])

    print(
        f"Validation-selected threshold: {best_threshold:.6f}",
        flush=True
    )

    del X_train, X_val, val_probabilities
    gc.collect()

    print("Evaluating held-out capture...", flush=True)

    X_test = scaler.inverse_transform(X_test_scaled)

    X_test = pd.DataFrame(
        X_test,
        columns=FEATURES
    )

    test_probabilities = model.predict_proba(X_test)[:, 1]

    results = calculate_metrics(
        y_test,
        test_probabilities,
        best_threshold
    )

    results["experiment"] = experiment
    results["model"] = "HistGradientBoostingClassifier"
    results["threshold"] = best_threshold
    results["training_seconds"] = float(training_seconds)
    results["test_records"] = int(len(y_test))

    joblib.dump(model, model_path)

    metrics_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8"
    )

    print("\nHELD-OUT CAPTURE RESULTS")

    for key in [
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "false_positives",
        "false_negatives",
        "true_positives"
    ]:
        value = results[key]
        if isinstance(value, float):
            print(f"{key}: {value:.6f}")
        else:
            print(f"{key}: {value:,}")

    print("\nModel saved:", model_path)
    print("Metrics saved:", metrics_path)

    del model, X_test, test_probabilities
    del X_test_scaled, y_test, y_train, y_val, scaler
    gc.collect()

print("\n" + "=" * 72)
print("STEP 56 COMPLETE")
print("Original HGB, MLP and CNN models remain unchanged.")
print("=" * 72)
