from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
import torch

from torch import nn
from sklearn.metrics import confusion_matrix

ROOT = Path("experiments/deep_learning/unseen_attacks")
SCHEMA = json.loads(
    Path("models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)
FEATURES = SCHEMA["feature_names"]

torch.set_num_threads(8)


class MLP(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(63, 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, 1),
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


class CNN1D(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Conv1d(1, 32, 3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(8),
            nn.Flatten(),
            nn.Linear(512, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1),
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


def neural_predictions(folder, name, X):
    architecture = MLP if name == "mlp" else CNN1D

    model = architecture()
    model.load_state_dict(
        torch.load(
            folder / f"{name}_best.pt",
            map_location="cpu",
            weights_only=True,
        )
    )
    model.eval()

    threshold = json.loads(
        (folder / f"{name}_results.json").read_text()
    )["threshold"]

    predictions = []

    with torch.inference_mode():
        for start in range(0, len(X), 4096):
            batch = torch.from_numpy(
                np.nan_to_num(
                    np.asarray(
                        X[start:start + 4096],
                        dtype=np.float32
                    ),
                    nan=0.0,
                    posinf=0.0,
                    neginf=0.0,
                )
            )

            if name == "cnn1d":
                batch = batch.unsqueeze(1)

            probabilities = torch.sigmoid(
                model(batch)
            ).numpy()

            predictions.append(
                probabilities >= threshold
            )

    return np.concatenate(predictions)


def metrics(y, predictions):
    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
        "recall": float(tp / (tp + fn)),
        "fpr": float(fp / (fp + tn)),
        "precision": float(
            tp / (tp + fp) if tp + fp else 0
        ),
        "f1": float(
            2 * tp / (2 * tp + fp + fn)
            if 2 * tp + fp + fn else 0
        ),
    }


all_results = []

for experiment in ["unseen_bot", "unseen_portscan"]:

    folder = ROOT / experiment

    print("\n" + "=" * 72)
    print("STEP 62:", experiment.upper())
    print("=" * 72)

    X = np.load(
        folder / "X_test.npy",
        mmap_mode="r"
    )
    y = np.load(folder / "y_test.npy")

    isolation_model = joblib.load(
        folder / "isolation_forest.joblib"
    )
    isolation_threshold = json.loads(
        (folder / "isolation_forest_results.json").read_text()
    )["threshold"]

    isolation_scores = -isolation_model.score_samples(
        np.nan_to_num(
            np.asarray(X, dtype=np.float32),
            nan=0.0,
            posinf=0.0,
            neginf=0.0,
        )
    )

    anomaly_predictions = (
        isolation_scores >= isolation_threshold
    )

    scaler = joblib.load(
        folder / "scaler.joblib"
    )
    hgb = joblib.load(
        folder / "hgb_model.joblib"
    )
    hgb_threshold = json.loads(
        (folder / "hgb_results.json").read_text()
    )["threshold"]

    X_hgb = pd.DataFrame(
        scaler.inverse_transform(X),
        columns=FEATURES,
    )

    supervised_predictions = {
        "HGB": (
            hgb.predict_proba(X_hgb)[:, 1]
            >= hgb_threshold
        ),
        "MLP": neural_predictions(folder, "mlp", X),
        "CNN": neural_predictions(folder, "cnn1d", X),
    }

    anomaly_metrics = metrics(
        y, anomaly_predictions
    )

    print(
        "Isolation Forest:",
        f"TP={anomaly_metrics['tp']},",
        f"FP={anomaly_metrics['fp']}"
    )

    for name, supervised in supervised_predictions.items():

        hybrid = supervised | anomaly_predictions

        baseline = metrics(y, supervised)
        combined = metrics(y, hybrid)

        additional_attacks = int(
            np.sum(
                (y == 1)
                & anomaly_predictions
                & ~supervised
            )
        )

        additional_false_alarms = int(
            np.sum(
                (y == 0)
                & anomaly_predictions
                & ~supervised
            )
        )

        result = {
            "experiment": experiment,
            "supervised_model": name,
            "baseline": baseline,
            "hybrid": combined,
            "additional_attacks_detected": additional_attacks,
            "additional_false_alarms": additional_false_alarms,
        }

        all_results.append(result)

        print(f"\n{name} + Isolation Forest")
        print(
            "Additional attacks detected:",
            additional_attacks
        )
        print(
            "Additional false alarms:",
            additional_false_alarms
        )
        print(
            f"Hybrid recall: {combined['recall']:.4f}"
        )
        print(
            f"Hybrid FPR: {combined['fpr']:.4f}"
        )
        print(
            f"Hybrid F1: {combined['f1']:.4f}"
        )

output = ROOT / "hybrid_overlap_results.json"

output.write_text(
    json.dumps(all_results, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 62 COMPLETE")
print("Results saved:", output)
print("Existing models and thresholds unchanged.")
print("=" * 72)
