from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix
)

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
DATA = ROOT / "processed"
MODELS = ROOT / "models"

torch.set_num_threads(8)

X_scaled = np.load(DATA / "X_test.npy")
y_test = np.load(DATA / "y_test.npy").astype(int)

np.nan_to_num(
    X_scaled, copy=False,
    nan=0.0, posinf=0.0, neginf=0.0
)

def evaluate(name, predictions, elapsed):
    tn, fp, fn, tp = confusion_matrix(
        y_test, predictions, labels=[0, 1]
    ).ravel()

    return {
        "Model": name,
        "Accuracy": accuracy_score(y_test, predictions),
        "Precision": precision_score(
            y_test, predictions, zero_division=0
        ),
        "Recall": recall_score(
            y_test, predictions, zero_division=0
        ),
        "F1": f1_score(
            y_test, predictions, zero_division=0
        ),
        "FPR": fp / (fp + tn),
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp),
        "Inference_seconds": elapsed,
        "Milliseconds_per_sample": elapsed / len(y_test) * 1000
    }

results = []

# 1. HGB
print("Evaluating HGB...", flush=True)

scaler = joblib.load(DATA / "scaler.joblib")
X_hgb = scaler.inverse_transform(X_scaled)

hgb = joblib.load(
    PROJECT / "models" / "intrusion_detection_hgb.joblib"
)

start = time.perf_counter()
hgb_pred = hgb.predict(X_hgb)
elapsed = time.perf_counter() - start

results.append(evaluate("HGB", hgb_pred, elapsed))
del X_hgb

# 2. MLP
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
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)

# 3. CNN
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
            nn.Linear(64 * 8, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)

for name, architecture, filename, is_cnn in [
    ("MLP", MLP, "mlp_best.pt", False),
    ("CNN1D", CNN1D, "cnn1d_best.pt", True)
]:
    print(f"Evaluating {name}...", flush=True)

    model = architecture()
    model.load_state_dict(
        torch.load(
            MODELS / filename,
            map_location="cpu",
            weights_only=True
        )
    )
    model.eval()

    predictions = []
    start = time.perf_counter()

    with torch.inference_mode():
        for i in range(0, len(X_scaled), 4096):
            batch = torch.from_numpy(
                X_scaled[i:i + 4096]
            )

            if is_cnn:
                batch = batch.unsqueeze(1)

            probabilities = torch.sigmoid(model(batch))
            predictions.append(
                (probabilities.numpy() >= 0.5).astype(int)
            )

    elapsed = time.perf_counter() - start
    predictions = np.concatenate(predictions)

    results.append(evaluate(name, predictions, elapsed))

# Save results
comparison = pd.DataFrame(results)
comparison.to_csv(
    MODELS / "model_comparison.csv",
    index=False
)

with open(MODELS / "model_comparison.json", "w") as f:
    json.dump(results, f, indent=2)

print("\n" + "=" * 85)
print("FINAL THREE-MODEL COMPARISON")
print("=" * 85)

columns = [
    "Model", "Accuracy", "Precision",
    "Recall", "F1", "FPR",
    "Inference_seconds"
]

print(
    comparison[columns].to_string(
        index=False,
        float_format=lambda x: f"{x:.6f}"
    )
)

print("\nCONFUSION MATRICES")
print(comparison[
    ["Model", "TN", "FP", "FN", "TP"]
].to_string(index=False))

print("\nResults saved successfully!")
