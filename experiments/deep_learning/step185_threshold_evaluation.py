from pathlib import Path
import json
import numpy as np
import torch
from torch import nn
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    confusion_matrix, precision_recall_curve
)

ROOT = Path("experiments/deep_learning/unseen_attacks")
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
            nn.Linear(64, 1)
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
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


def predict(model, X, cnn=False, batch_size=4096):
    model.eval()
    output = []

    with torch.inference_mode():
        for start in range(0, len(X), batch_size):
            batch = np.asarray(
                X[start:start + batch_size],
                dtype=np.float32
            )
            batch = np.nan_to_num(
                batch, nan=0.0, posinf=0.0, neginf=0.0
            )
            tensor = torch.from_numpy(batch.copy())

            if cnn:
                tensor = tensor.unsqueeze(1)

            probabilities = torch.sigmoid(model(tensor))
            output.append(probabilities.numpy())

    return np.concatenate(output)


def metrics(y, p, threshold):
    pred = (p >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(
        y, pred, labels=[0, 1]
    ).ravel()

    return {
        "threshold": round(float(threshold), 6),
        "precision": round(float(precision_score(
            y, pred, zero_division=0
        )), 5),
        "recall": round(float(recall_score(
            y, pred, zero_division=0
        )), 5),
        "f1": round(float(f1_score(
            y, pred, zero_division=0
        )), 5),
        "fpr": round(float(fp / max(fp + tn, 1)), 5),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn)
    }


for experiment in ["unseen_bot", "unseen_portscan"]:
    folder = ROOT / experiment

    print("\n" + "=" * 75)
    print("EXPERIMENT:", experiment.upper())
    print("=" * 75)

    X_val = np.load(folder / "X_val.npy", mmap_mode="r")
    y_val = np.load(folder / "y_val.npy")
    X_test = np.load(folder / "X_test.npy", mmap_mode="r")
    y_test = np.load(folder / "y_test.npy")

    for name, architecture, cnn in [
        ("mlp", MLP, False),
        ("cnn1d", CNN1D, True)
    ]:
        print("\nMODEL:", name.upper())

        model = architecture()
        state = torch.load(
            folder / f"{name}_best.pt",
            map_location="cpu",
            weights_only=True
        )
        model.load_state_dict(state)

        val_probs = predict(model, X_val, cnn)
        test_probs = predict(model, X_test, cnn)

        precision, recall, thresholds = precision_recall_curve(
            y_val, val_probs
        )
        f1 = (
            2 * precision[:-1] * recall[:-1]
            / np.maximum(precision[:-1] + recall[:-1], 1e-12)
        )

        selected = float(thresholds[np.argmax(f1)])

        previous = json.loads(
            (folder / f"{name}_results.json").read_text(
                encoding="utf-8"
            )
        )

        print("Previous threshold:", previous["threshold"])
        print("Recomputed threshold:", selected)

        print("\nVALIDATION-SELECTED THRESHOLD:")
        print(json.dumps(
            metrics(y_test, test_probs, selected),
            indent=2
        ))

        print("\nDIAGNOSTIC TEST THRESHOLDS (NOT FOR SELECTION):")

        for threshold in [0.1, 0.2, 0.3, 0.5, 0.7, 0.9]:
            result = metrics(y_test, test_probs, threshold)
            print(
                f"Threshold={threshold:.2f} | "
                f"Recall={result['recall']:.4f} | "
                f"Precision={result['precision']:.4f} | "
                f"FPR={result['fpr']:.4f} | "
                f"TP={result['tp']} | FP={result['fp']}"
            )

        print("\nPROBABILITY DISTRIBUTION:")

        for label, label_name in [(0, "BENIGN"), (1, "ATTACK")]:
            values = test_probs[y_test == label]

            if len(values):
                print(
                    label_name,
                    "min/median/p90/max:",
                    np.round(
                        np.percentile(values, [0, 50, 90, 100]),
                        5
                    )
                )

        del model, state, val_probs, test_probs

print("\nSTEP 185 COMPLETE - NO TRAINING OR MODEL CHANGES")
