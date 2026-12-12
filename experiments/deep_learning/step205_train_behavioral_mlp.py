from pathlib import Path
import json
import random

import numpy as np
import pandas as pd
import torch
from torch import nn
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    precision_recall_fscore_support,
    average_precision_score,
    confusion_matrix,
)

SEED = 42
random.seed(SEED)
np.random.seed(SEED)
torch.manual_seed(SEED)
torch.set_num_threads(4)

ROOT = Path.cwd()
DATA = ROOT / "experiments/deep_learning/behavioral_v2/behavioral_windows_60s.csv"
OUT = ROOT / "experiments/deep_learning/behavioral_v2/experiment_001"

# Experiment directory is selected after validating dataset splits.

df = pd.read_csv(DATA)

features = [
    c for c in df.columns
    if c not in ("capture", "label")
]

train_names = ['Monday-WorkingHours.pcap_ISCX', 'Tuesday-WorkingHours.pcap_ISCX', 'Wednesday-workingHours.pcap_ISCX', 'Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX', 'Friday-WorkingHours-Afternoon-DDos.pcap_ISCX']
val_names = ['Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX']
test_names = ['Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX', 'Friday-WorkingHours-Morning.pcap_ISCX']

train = df[df.capture.isin(train_names)].copy()
val = df[df.capture.isin(val_names)].copy()
test = df[df.capture.isin(test_names)].copy()

assert len(train) + len(val) + len(test) == len(df)
assert train.label.sum() > 0
assert val.label.sum() > 0
assert test.label.sum() > 0

# Reuse an empty experiment directory; never overwrite existing artifacts.
if OUT.exists() and any(OUT.iterdir()):
    index = 2
    while (OUT.parent / f"experiment_{index:03d}").exists():
        index += 1
    OUT = OUT.parent / f"experiment_{index:03d}"

OUT.mkdir(parents=True, exist_ok=True)
print("Experiment output:", OUT)

print("=" * 70)
print("STEP 205 - BEHAVIORAL MLP EXPERIMENT 001")
print("=" * 70)

for name, split in [("TRAIN", train), ("VAL", val), ("TEST", test)]:
    print(f"{name}: {len(split):,} windows | {int(split.label.sum()):,} attacks")

scaler = StandardScaler()

X_train = scaler.fit_transform(train[features]).astype(np.float32)
X_val = scaler.transform(val[features]).astype(np.float32)
X_test = scaler.transform(test[features]).astype(np.float32)

y_train = train.label.to_numpy(dtype=np.float32)
y_val = val.label.to_numpy(dtype=np.float32)
y_test = test.label.to_numpy(dtype=np.float32)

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

positive = float(y_train.sum())
negative = float(len(y_train) - positive)

pos_weight = torch.tensor(
    min(negative / positive, 100.0),
    dtype=torch.float32
)

criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
optimizer = torch.optim.Adam(model.parameters(), lr=0.001)

Xtr = torch.from_numpy(X_train)
Ytr = torch.from_numpy(y_train)
Xv = torch.from_numpy(X_val)

best_loss = float("inf")
best_state = None
patience = 8
wait = 0

for epoch in range(1, 61):
    model.train()
    order = torch.randperm(len(Xtr))
    total_loss = 0.0

    for indices in order.split(1024):
        optimizer.zero_grad()
        logits = model(Xtr[indices])
        loss = criterion(logits, Ytr[indices])
        loss.backward()
        optimizer.step()
        total_loss += loss.item() * len(indices)

    model.eval()
    with torch.no_grad():
        val_logits = model(Xv)
        val_loss = criterion(
            val_logits,
            torch.from_numpy(y_val)
        ).item()

    train_loss = total_loss / len(Xtr)

    print(
        f"Epoch {epoch:02d} | "
        f"Train Loss {train_loss:.5f} | "
        f"Val Loss {val_loss:.5f}",
        flush=True
    )

    if val_loss < best_loss - 1e-5:
        best_loss = val_loss
        best_state = {
            k: v.detach().clone()
            for k, v in model.state_dict().items()
        }
        wait = 0
    else:
        wait += 1
        if wait >= patience:
            print("Early stopping.")
            break

model.load_state_dict(best_state)
model.eval()

def probabilities(X):
    with torch.no_grad():
        logits = model(torch.from_numpy(X))
        return torch.sigmoid(logits).numpy()

val_probs = probabilities(X_val)
test_probs = probabilities(X_test)

# Threshold selection uses validation only.
thresholds = np.linspace(0.05, 0.95, 91)

best_threshold = 0.5
best_f1 = -1

for threshold in thresholds:
    predictions = (val_probs >= threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(
        y_val.astype(int),
        predictions,
        average="binary",
        zero_division=0,
    )
    if f1 > best_f1:
        best_f1 = f1
        best_threshold = float(threshold)

def evaluate(y, probs, threshold):
    predictions = (probs >= threshold).astype(int)

    precision, recall, f1, _ = precision_recall_fscore_support(
        y.astype(int),
        predictions,
        average="binary",
        zero_division=0,
    )

    tn, fp, fn, tp = confusion_matrix(
        y.astype(int),
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "pr_auc_average_precision": float(
            average_precision_score(y, probs)
        ),
        "false_positive_rate": float(fp / (fp + tn)),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
    }

results = {
    "threshold": best_threshold,
    "features": features,
    "train_captures": train_names,
    "validation_captures": val_names,
    "test_captures": test_names,
    "validation": evaluate(y_val, val_probs, best_threshold),
    "test": evaluate(y_test, test_probs, best_threshold),
}

print("\nSELECTED THRESHOLD:", best_threshold)
print("\nVALIDATION RESULTS")
print(json.dumps(results["validation"], indent=2))

print("\nUNSEEN ATTACK TEST RESULTS")
print(json.dumps(results["test"], indent=2))

# Save only experimental artifacts.
torch.save(
    {
        "state_dict": model.state_dict(),
        "input_size": len(features),
        "features": features,
    },
    OUT / "behavioral_mlp.pt"
)

np.savez(
    OUT / "scaler.npz",
    mean=scaler.mean_,
    scale=scaler.scale_,
)

(OUT / "results.json").write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\nSaved experimental artifacts:", OUT)
print("Production models unchanged.")
