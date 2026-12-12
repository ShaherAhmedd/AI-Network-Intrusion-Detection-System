from pathlib import Path
import json
import time

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix
)

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "processed"
MODELS = ROOT / "models"
MODELS.mkdir(exist_ok=True)

torch.manual_seed(42)
np.random.seed(42)
torch.set_num_threads(8)

print("Loading prepared datasets...", flush=True)

X_train = np.load(DATA / "X_train.npy", mmap_mode="r")
y_train = np.load(DATA / "y_train.npy").astype(np.float32)
X_val = np.load(DATA / "X_val.npy", mmap_mode="r")
y_val = np.load(DATA / "y_val.npy").astype(np.float32)
X_test = np.load(DATA / "X_test.npy", mmap_mode="r")
y_test = np.load(DATA / "y_test.npy").astype(np.int64)

assert X_train.shape[1] == X_val.shape[1] == X_test.shape[1] == 63

print("Training:", X_train.shape)
print("Validation:", X_val.shape)
print("Testing:", X_test.shape)

# CNN input shape: [batch, channels=1, features=63]
def make_loader(X, y, batch_size, shuffle=False):
    X_tensor = torch.from_numpy(
        np.nan_to_num(
            np.asarray(X),
            nan=0.0,
            posinf=0.0,
            neginf=0.0
        ).astype(np.float32)
    ).unsqueeze(1)

    y_tensor = torch.from_numpy(y)

    return DataLoader(
        TensorDataset(X_tensor, y_tensor),
        batch_size=batch_size,
        shuffle=shuffle,
        num_workers=0
    )

train_loader = make_loader(X_train, y_train, 2048, True)
val_loader = make_loader(X_val, y_val, 4096)
test_loader = make_loader(
    X_test, y_test.astype(np.float32), 4096
)

class CNN1D(nn.Module):
    def __init__(self):
        super().__init__()

        self.network = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),

            nn.Conv1d(32, 64, kernel_size=3, padding=1),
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

model = CNN1D()

positive_count = float(y_train.sum())
negative_count = float(len(y_train) - positive_count)

criterion = nn.BCEWithLogitsLoss(
    pos_weight=torch.tensor([negative_count / positive_count])
)

optimizer = torch.optim.Adam(model.parameters(), lr=0.001)

best_val_loss = float("inf")
patience = 4
wait = 0
history = []

print("\nStarting 1D-CNN training...", flush=True)

for epoch in range(1, 21):
    start = time.perf_counter()
    model.train()
    running_loss = 0.0

    for xb, yb in train_loader:
        optimizer.zero_grad()

        logits = model(xb)
        loss = criterion(logits, yb)

        loss.backward()
        optimizer.step()

        running_loss += loss.item() * len(xb)

    train_loss = running_loss / len(y_train)

    model.eval()
    val_loss_sum = 0.0
    probabilities = []

    with torch.no_grad():
        for xb, yb in val_loader:
            logits = model(xb)
            loss = criterion(logits, yb)

            val_loss_sum += loss.item() * len(xb)
            probabilities.append(torch.sigmoid(logits).numpy())

    val_loss = val_loss_sum / len(y_val)
    val_probs = np.concatenate(probabilities)

    val_predictions = (val_probs >= 0.5).astype(int)
    val_f1 = f1_score(y_val, val_predictions, zero_division=0)

    elapsed = time.perf_counter() - start

    history.append({
        "epoch": epoch,
        "train_loss": train_loss,
        "val_loss": val_loss,
        "val_f1": val_f1,
        "seconds": elapsed
    })

    print(
        f"Epoch {epoch:02d} | "
        f"Train Loss: {train_loss:.5f} | "
        f"Val Loss: {val_loss:.5f} | "
        f"Val F1: {val_f1:.5f} | "
        f"Time: {elapsed:.1f}s",
        flush=True
    )

    if val_loss < best_val_loss - 1e-5:
        best_val_loss = val_loss
        wait = 0

        torch.save(
            model.state_dict(),
            MODELS / "cnn1d_best.pt"
        )
    else:
        wait += 1

        if wait >= patience:
            print("Early stopping triggered.")
            break

# Load the best validation-loss checkpoint
model.load_state_dict(
    torch.load(
        MODELS / "cnn1d_best.pt",
        map_location="cpu",
        weights_only=True
    )
)
model.eval()

print("\nEvaluating CNN on test data...", flush=True)

start = time.perf_counter()
test_probs = []

with torch.no_grad():
    for xb, _ in test_loader:
        logits = model(xb)
        test_probs.append(torch.sigmoid(logits).numpy())

inference_seconds = time.perf_counter() - start

test_probs = np.concatenate(test_probs)
test_predictions = (test_probs >= 0.5).astype(int)

tn, fp, fn, tp = confusion_matrix(
    y_test, test_predictions, labels=[0, 1]
).ravel()

metrics = {
    "model": "CNN1D",
    "accuracy": accuracy_score(y_test, test_predictions),
    "precision": precision_score(y_test, test_predictions, zero_division=0),
    "recall": recall_score(y_test, test_predictions, zero_division=0),
    "f1": f1_score(y_test, test_predictions, zero_division=0),
    "false_positive_rate": fp / (fp + tn),
    "true_negative": int(tn),
    "false_positive": int(fp),
    "false_negative": int(fn),
    "true_positive": int(tp),
    "inference_seconds": inference_seconds,
    "milliseconds_per_sample": inference_seconds / len(y_test) * 1000
}

with open(MODELS / "cnn1d_metrics.json", "w") as f:
    json.dump(metrics, f, indent=2)

with open(MODELS / "cnn1d_history.json", "w") as f:
    json.dump(history, f, indent=2)

print("\n" + "=" * 55)
print("1D-CNN TEST RESULTS")
print("=" * 55)

for key, value in metrics.items():
    print(f"{key}: {value}")

print("\nModel saved:", MODELS / "cnn1d_best.pt")
print("Training complete!", flush=True)
