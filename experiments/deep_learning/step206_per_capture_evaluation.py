from pathlib import Path
import json

import numpy as np
import pandas as pd
import torch
from torch import nn
from sklearn.metrics import (
    confusion_matrix,
    precision_recall_fscore_support,
    average_precision_score,
)

ROOT = Path.cwd()

BASE = ROOT / "experiments/deep_learning/behavioral_v2"
EXP = BASE / "experiment_002"

data = pd.read_csv(BASE / "behavioral_windows_60s.csv")

results = json.loads(
    (EXP / "results.json").read_text(encoding="utf-8")
)

checkpoint = torch.load(
    EXP / "behavioral_mlp.pt",
    map_location="cpu",
    weights_only=True
)

features = checkpoint["features"]
threshold = float(results["threshold"])

class BehavioralMLP(nn.Module):
    def __init__(self, input_size):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(input_size, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 1),
        )

    def forward(self, x):
        return self.network(x).squeeze(-1)

model = BehavioralMLP(len(features))
model.load_state_dict(checkpoint["state_dict"])
model.eval()

with np.load(EXP / "scaler.npz") as scaler:
    mean = scaler["mean"]
    scale = scaler["scale"]

print("=" * 75)
print("STEP 206 - PER-CAPTURE BEHAVIORAL MLP EVALUATION")
print("=" * 75)
print("Threshold:", threshold)

for capture in results["test_captures"]:
    subset = data[data["capture"] == capture]

    X = subset[features].to_numpy(dtype=np.float64)
    X = ((X - mean) / scale).astype(np.float32)

    y = subset["label"].to_numpy(dtype=int)

    with torch.no_grad():
        probs = torch.sigmoid(
            model(torch.from_numpy(X))
        ).numpy()

    pred = (probs >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, pred, labels=[0, 1]
    ).ravel()

    precision, recall, f1, _ = precision_recall_fscore_support(
        y, pred,
        average="binary",
        zero_division=0
    )

    ap = average_precision_score(y, probs)

    print("\n" + "-" * 75)
    print("CAPTURE:", capture)
    print("Windows:", len(subset))
    print("Attack windows:", int(y.sum()))
    print("TP:", tp, "| FN:", fn, "| FP:", fp, "| TN:", tn)
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1:        {f1:.4f}")
    print(f"PR-AUC/AP: {ap:.4f}")
    print(f"FPR:       {fp / (fp + tn):.6f}")
    print(
        "Attack probability percentiles:",
        np.percentile(probs[y == 1], [0, 25, 50, 75, 90, 100]).round(5)
        if np.any(y == 1) else "N/A"
    )

print("\nSTEP 206 COMPLETE - READ ONLY")
