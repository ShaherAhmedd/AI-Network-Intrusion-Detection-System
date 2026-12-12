from pathlib import Path
import json
import random

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

torch.set_num_threads(8)
torch.manual_seed(42)
np.random.seed(42)
random.seed(42)

ROOT = Path("experiments/deep_learning")
DATA = ROOT / "unseen_attacks/unseen_bot"
OUT = ROOT / "novelty_autoencoder/unseen_bot"
OUT.mkdir(parents=True, exist_ok=True)

class Autoencoder(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(63, 48),
            nn.ReLU(),
            nn.Linear(48, 16),
            nn.ReLU(),
            nn.Linear(16, 48),
            nn.ReLU(),
            nn.Linear(48, 63),
        )

    def forward(self, x):
        return self.network(x)


def clean(x):
    x = np.asarray(x, dtype=np.float32)
    x = np.nan_to_num(x, nan=0.0, posinf=0.0, neginf=0.0)
    return np.clip(x, -8.0, 8.0).copy()


def reconstruction_errors(model, X, batch_size=4096):
    errors = []
    model.eval()

    with torch.inference_mode():
        for start in range(0, len(X), batch_size):
            xb = torch.from_numpy(clean(
                X[start:start + batch_size]
            ))
            reconstructed = model(xb)
            err = ((reconstructed - xb) ** 2).mean(dim=1)
            errors.append(err.numpy())

    return np.concatenate(errors)


def evaluate(y, errors, threshold):
    pred = errors > threshold
    attack = y == 1
    benign = ~attack

    tp = int(np.sum(pred & attack))
    fp = int(np.sum(pred & benign))
    fn = int(np.sum(~pred & attack))
    tn = int(np.sum(~pred & benign))

    return {
        "threshold": float(threshold),
        "recall": tp / max(tp + fn, 1),
        "precision": tp / max(tp + fp, 1),
        "false_positive_rate": fp / max(fp + tn, 1),
        "f1": (2 * tp / max(2 * tp + fp + fn, 1)),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn
    }


print("=" * 70)
print("STEP 189 - BENIGN-ONLY AUTOENCODER")
print("=" * 70)

X_train = np.load(DATA / "X_train.npy", mmap_mode="r")
y_train = np.load(DATA / "y_train.npy")

X_val = np.load(DATA / "X_val.npy", mmap_mode="r")
y_val = np.load(DATA / "y_val.npy")

X_test = np.load(DATA / "X_test.npy", mmap_mode="r")
y_test = np.load(DATA / "y_test.npy")

rng = np.random.default_rng(42)

train_indices = np.flatnonzero(y_train == 0)
rng.shuffle(train_indices)
train_indices = np.sort(train_indices[:120000])

val_indices = np.flatnonzero(y_val == 0)
rng.shuffle(val_indices)
val_indices = val_indices[:40000]

early_indices = np.sort(val_indices[:20000])
calibration_indices = np.sort(val_indices[20000:])

train_tensor = torch.from_numpy(clean(X_train[train_indices]))
early_tensor = torch.from_numpy(clean(X_val[early_indices]))

loader = DataLoader(
    TensorDataset(train_tensor),
    batch_size=2048,
    shuffle=True,
    num_workers=0
)

model = Autoencoder()
optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
loss_fn = nn.MSELoss()

best_loss = float("inf")
best_state = None
best_epoch = None
wait = 0

print("Benign training samples:", len(train_tensor))
print("Early stopping samples:", len(early_tensor))
print("Calibration samples:", len(calibration_indices))

for epoch in range(1, 13):
    model.train()
    running_loss = 0.0

    for (xb,) in loader:
        optimizer.zero_grad()
        output = model(xb)
        loss = loss_fn(output, xb)
        loss.backward()
        optimizer.step()

        running_loss += loss.item() * len(xb)

    train_loss = running_loss / len(train_tensor)

    model.eval()
    with torch.inference_mode():
        val_loss = loss_fn(
            model(early_tensor),
            early_tensor
        ).item()

    print(
        f"Epoch {epoch:02d} | "
        f"Train MSE={train_loss:.6f} | "
        f"Val MSE={val_loss:.6f}",
        flush=True
    )

    if val_loss < best_loss - 1e-5:
        best_loss = val_loss
        best_epoch = epoch
        best_state = {
            k: v.detach().clone()
            for k, v in model.state_dict().items()
        }
        wait = 0
    else:
        wait += 1
        if wait >= 3:
            print("Early stopping")
            break

model.load_state_dict(best_state)

calibration_errors = reconstruction_errors(
    model, X_val[calibration_indices]
)

threshold = float(
    np.quantile(calibration_errors, 0.99)
)

print("\nEvaluating held-out Botnet capture...")

test_errors = reconstruction_errors(model, X_test)
results = evaluate(y_test, test_errors, threshold)

results.update({
    "experiment": "unseen_bot_autoencoder",
    "best_epoch": best_epoch,
    "training_class": "BENIGN only",
    "training_samples": len(train_indices),
    "threshold_source": "validation benign calibration subset",
    "target_validation_fpr": 0.01,
    "feature_clip": [-8.0, 8.0],
    "test_records": len(y_test)
})

for label, name in [(0, "BENIGN"), (1, "BOTNET")]:
    values = test_errors[y_test == label]
    print(
        name,
        "Error percentiles [50, 90, 99, 100]:",
        np.round(np.percentile(values, [50, 90, 99, 100]), 5)
    )

print("\nFINAL RESULTS")
print(json.dumps(results, indent=2))

torch.save(model.state_dict(), OUT / "autoencoder_best.pt")

(OUT / "results.json").write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\nSTEP 189 COMPLETE")
print("New experiment saved to:", OUT)
print("Existing models and datasets untouched.")
