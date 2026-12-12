from pathlib import Path
import json
import numpy as np
import torch
from torch import nn
from sklearn.metrics import (
    precision_recall_curve, precision_score,
    recall_score, f1_score, confusion_matrix
)

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "processed"
MODELS = ROOT / "models"

torch.set_num_threads(8)

class MLP(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(63, 128), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(128, 64), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)

class CNN1D(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Conv1d(1, 32, 3, padding=1),
            nn.BatchNorm1d(32), nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.BatchNorm1d(64), nn.ReLU(),
            nn.AdaptiveAvgPool1d(8),
            nn.Flatten(),
            nn.Linear(512, 64), nn.ReLU(),
            nn.Dropout(0.3), nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)

def predict_probabilities(model, X, is_cnn):
    probabilities = []
    with torch.inference_mode():
        for i in range(0, len(X), 4096):
            batch = torch.from_numpy(
                np.nan_to_num(
                    np.array(X[i:i+4096], dtype=np.float32),
                    nan=0.0, posinf=0.0, neginf=0.0
                )
            )
            if is_cnn:
                batch = batch.unsqueeze(1)
            probabilities.append(
                torch.sigmoid(model(batch)).numpy()
            )
    return np.concatenate(probabilities)

X_val = np.load(DATA / "X_val.npy", mmap_mode="r")
y_val = np.load(DATA / "y_val.npy")
X_test = np.load(DATA / "X_test.npy", mmap_mode="r")
y_test = np.load(DATA / "y_test.npy")

results = []

for name, architecture, checkpoint, is_cnn in [
    ("MLP", MLP, "mlp_best.pt", False),
    ("CNN1D", CNN1D, "cnn1d_best.pt", True)
]:
    print(f"\nOptimizing {name}...", flush=True)

    model = architecture()
    model.load_state_dict(
        torch.load(
            MODELS / checkpoint,
            map_location="cpu",
            weights_only=True
        )
    )
    model.eval()

    val_probs = predict_probabilities(model, X_val, is_cnn)

    precision, recall, thresholds = precision_recall_curve(
        y_val, val_probs
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1] /
        np.maximum(precision[:-1] + recall[:-1], 1e-12)
    )

    best_index = int(np.argmax(f1_values))
    best_threshold = float(thresholds[best_index])

    print(f"Best validation threshold: {best_threshold:.6f}")
    print(f"Best validation F1: {f1_values[best_index]:.6f}")

    test_probs = predict_probabilities(model, X_test, is_cnn)

    for label, threshold in [
        ("Default", 0.5),
        ("Optimized", best_threshold)
    ]:
        predictions = (test_probs >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(
            y_test, predictions, labels=[0, 1]
        ).ravel()

        result = {
            "model": name,
            "setting": label,
            "threshold": float(threshold),
            "precision": float(precision_score(y_test, predictions)),
            "recall": float(recall_score(y_test, predictions)),
            "f1": float(f1_score(y_test, predictions)),
            "fpr": float(fp / (fp + tn)),
            "fp": int(fp),
            "fn": int(fn)
        }
        results.append(result)

        print(
            f"{label:9s} | threshold={threshold:.4f} "
            f"| F1={result['f1']:.5f} "
            f"| Recall={result['recall']:.5f} "
            f"| FPR={result['fpr']:.5f} "
            f"| FP={fp} | FN={fn}"
        )

with open(MODELS / "threshold_comparison.json", "w") as f:
    json.dump(results, f, indent=2)

print("\nThreshold optimization completed!")
