from pathlib import Path
import json

import numpy as np
import pandas as pd
import torch
from torch import nn
from sklearn.metrics import confusion_matrix

ROOT = Path.cwd()
BASE = ROOT / "experiments/deep_learning/behavioral_v2"
EXP = BASE / "experiment_002"

df = pd.read_csv(BASE / "behavioral_windows_60s.csv")

results = json.loads(
    (EXP / "results.json").read_text(encoding="utf-8")
)

checkpoint = torch.load(
    EXP / "behavioral_mlp.pt",
    map_location="cpu",
    weights_only=True
)

features = checkpoint["features"]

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

thresholds = [0.05, 0.10, 0.20, 0.30, 0.50, 0.70, 0.83]

print("=" * 85)
print("STEP 207 - THRESHOLD SENSITIVITY (DIAGNOSTIC ONLY)")
print("=" * 85)
print("Production threshold remains:", results["threshold"])

for capture in results["test_captures"]:
    subset = df[df["capture"] == capture]

    X = subset[features].to_numpy(dtype=np.float64)
    X = ((X - mean) / scale).astype(np.float32)
    y = subset["label"].to_numpy(dtype=int)

    with torch.no_grad():
        probs = torch.sigmoid(
            model(torch.from_numpy(X))
        ).numpy()

    print("\nCAPTURE:", capture)
    print(
        f"{'Threshold':>10} {'TP':>7} {'FN':>7} "
        f"{'FP':>7} {'Recall':>10} {'FPR':>10}"
    )

    for threshold in thresholds:
        pred = (probs >= threshold).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            y, pred, labels=[0, 1]
        ).ravel()

        recall = tp / (tp + fn) if tp + fn else 0
        fpr = fp / (fp + tn) if fp + tn else 0

        print(
            f"{threshold:>10.2f} {tp:>7} {fn:>7} "
            f"{fp:>7} {recall:>10.4f} {fpr:>10.5f}"
        )

print("\nSTEP 207 COMPLETE - READ ONLY")
print("No model, threshold, or dataset modified.")
