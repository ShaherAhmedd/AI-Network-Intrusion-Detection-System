from pathlib import Path
import json
import time

import joblib
import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
    average_precision_score,
)

ROOT = Path("experiments/deep_learning/unseen_attacks")

EXPERIMENTS = [
    "unseen_bot",
    "unseen_portscan",
]

RANDOM_STATE = 42
TRAIN_SAMPLE_SIZE = 200_000


def calculate_metrics(y, scores, threshold):
    predictions = (scores >= threshold).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(accuracy_score(y, predictions)),
        "precision": float(
            precision_score(y, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y, predictions, zero_division=0)
        ),
        "f1": float(
            f1_score(y, predictions, zero_division=0)
        ),
        "false_positive_rate": float(fp / (fp + tn)),
        "roc_auc": float(roc_auc_score(y, scores)),
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }


for experiment in EXPERIMENTS:

    folder = ROOT / experiment

    model_path = folder / "isolation_forest.joblib"
    results_path = folder / "isolation_forest_results.json"

    print("\n" + "=" * 72, flush=True)
    print("STEP 61:", experiment.upper(), flush=True)
    print("=" * 72, flush=True)

    if model_path.exists() or results_path.exists():
        print(
            "Existing Isolation Forest artifacts found. "
            "Skipping to avoid overwriting.",
            flush=True
        )
        continue

    X_train = np.load(
        folder / "X_train.npy", mmap_mode="r"
    )
    y_train = np.load(folder / "y_train.npy")

    X_val = np.load(
        folder / "X_val.npy", mmap_mode="r"
    )
    y_val = np.load(folder / "y_val.npy")

    X_test = np.load(
        folder / "X_test.npy", mmap_mode="r"
    )
    y_test = np.load(folder / "y_test.npy")

    benign_indices = np.flatnonzero(y_train == 0)

    rng = np.random.default_rng(RANDOM_STATE)

    selected_indices = rng.choice(
        benign_indices,
        size=min(TRAIN_SAMPLE_SIZE, len(benign_indices)),
        replace=False
    )

    X_benign = np.nan_to_num(
        np.asarray(X_train[selected_indices], dtype=np.float32),
        nan=0.0,
        posinf=0.0,
        neginf=0.0
    )

    print(
        "Benign training samples:",
        f"{len(X_benign):,}",
        flush=True
    )

    model = IsolationForest(
        n_estimators=200,
        max_samples=2048,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=8
    )

    start = time.perf_counter()

    print("Training Isolation Forest...", flush=True)
    model.fit(X_benign)

    training_seconds = time.perf_counter() - start

    print(
        f"Training completed in {training_seconds:.1f}s",
        flush=True
    )

    # Higher scores indicate greater anomaly.
    val_scores = -model.score_samples(
        np.nan_to_num(
            np.asarray(X_val, dtype=np.float32),
            nan=0.0,
            posinf=0.0,
            neginf=0.0
        )
    )

    precision, recall, thresholds = precision_recall_curve(
        y_val, val_scores
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / np.maximum(
            precision[:-1] + recall[:-1],
            1e-12
        )
    )

    best_index = int(np.argmax(f1_values))
    threshold = float(thresholds[best_index])

    print(
        f"Validation-selected threshold: {threshold:.6f}",
        flush=True
    )
    print(
        f"Validation F1: {f1_values[best_index]:.6f}",
        flush=True
    )

    print("Evaluating held-out capture...", flush=True)

    test_scores = -model.score_samples(
        np.nan_to_num(
            np.asarray(X_test, dtype=np.float32),
            nan=0.0,
            posinf=0.0,
            neginf=0.0
        )
    )

    results = calculate_metrics(
        y_test, test_scores, threshold
    )

    results.update({
        "experiment": experiment,
        "model": "IsolationForest",
        "threshold": threshold,
        "training_samples": int(len(X_benign)),
        "training_seconds": float(training_seconds),
        "validation_f1": float(f1_values[best_index]),
        "test_records": int(len(y_test))
    })

    joblib.dump(model, model_path)

    results_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8"
    )

    print("\nHELD-OUT TEST RESULTS")

    for key in [
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "roc_auc",
        "average_precision",
        "true_positives",
        "false_positives",
        "false_negatives"
    ]:
        value = results[key]

        if isinstance(value, float):
            print(f"{key}: {value:.6f}")
        else:
            print(f"{key}: {value:,}")

    print("\nModel saved:", model_path)
    print("Results saved:", results_path)

print("\n" + "=" * 72)
print("STEP 61 COMPLETE")
print("Existing supervised models remain unchanged.")
print("=" * 72)
