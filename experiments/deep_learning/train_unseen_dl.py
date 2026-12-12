from pathlib import Path
import gc
import json
import time

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset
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
            nn.Linear(64, 1),
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


def make_loader(X, y, batch_size, shuffle, cnn):
    X = np.nan_to_num(
        np.asarray(X, dtype=np.float32),
        nan=0.0,
        posinf=0.0,
        neginf=0.0,
    )

    features = torch.from_numpy(X)

    if cnn:
        features = features.unsqueeze(1)

    labels = torch.from_numpy(
        np.asarray(y, dtype=np.float32)
    )

    return DataLoader(
        TensorDataset(features, labels),
        batch_size=batch_size,
        shuffle=shuffle,
        num_workers=0,
    )


def predict_probabilities(model, loader):
    model.eval()
    probabilities = []

    with torch.inference_mode():
        for xb, _ in loader:
            logits = model(xb)
            probabilities.append(
                torch.sigmoid(logits).numpy()
            )

    return np.concatenate(probabilities)


def select_threshold(y, probabilities):
    precision, recall, thresholds = (
        precision_recall_curve(y, probabilities)
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / np.maximum(
            precision[:-1] + recall[:-1],
            1e-12,
        )
    )

    index = int(np.argmax(f1_values))

    return (
        float(thresholds[index]),
        float(f1_values[index]),
    )


def evaluate(y, probabilities, threshold):
    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(
            accuracy_score(y, predictions)
        ),
        "precision": float(
            precision_score(
                y, predictions, zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y, predictions, zero_division=0
            )
        ),
        "f1": float(
            f1_score(
                y, predictions, zero_division=0
            )
        ),
        "false_positive_rate": float(
            fp / (fp + tn)
        ),
        "roc_auc": float(
            roc_auc_score(y, probabilities)
        ),
        "average_precision": float(
            average_precision_score(y, probabilities)
        ),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }


for experiment in [
    "unseen_bot",
    "unseen_portscan",
]:
    folder = ROOT / experiment

    print("\n" + "=" * 72, flush=True)
    print("EXPERIMENT:", experiment.upper(), flush=True)
    print("=" * 72, flush=True)

    for name, architecture, is_cnn in [
        ("mlp", MLP, False),
        ("cnn1d", CNN1D, True),
    ]:
        checkpoint = folder / f"{name}_best.pt"
        results_path = folder / f"{name}_results.json"
        history_path = folder / f"{name}_history.json"

        print(
            f"\nMODEL: {name.upper()}",
            flush=True
        )

        if results_path.exists():
            print(
                "Results already exist. Skipping.",
                flush=True
            )
            continue

        # Preserve completed checkpoints if a previous
        # run stopped before evaluation.
        if checkpoint.exists():
            print(
                "Existing checkpoint detected.",
                "Skipping to avoid overwriting.",
                flush=True
            )
            continue

        torch.manual_seed(42)
        np.random.seed(42)

        X_train = np.load(
            folder / "X_train.npy",
            mmap_mode="r"
        )
        y_train = np.load(
            folder / "y_train.npy"
        ).astype(np.float32)

        X_val = np.load(
            folder / "X_val.npy",
            mmap_mode="r"
        )
        y_val = np.load(
            folder / "y_val.npy"
        ).astype(np.float32)

        X_test = np.load(
            folder / "X_test.npy",
            mmap_mode="r"
        )
        y_test = np.load(
            folder / "y_test.npy"
        ).astype(np.int64)

        assert (
            X_train.shape[1]
            == X_val.shape[1]
            == X_test.shape[1]
            == 63
        )

        print(
            "Training:", X_train.shape,
            flush=True
        )
        print(
            "Validation:", X_val.shape,
            flush=True
        )
        print(
            "Testing:", X_test.shape,
            flush=True
        )

        train_loader = make_loader(
            X_train, y_train, 2048, True, is_cnn
        )
        val_loader = make_loader(
            X_val, y_val, 4096, False, is_cnn
        )
        test_loader = make_loader(
            X_test,
            y_test.astype(np.float32),
            4096,
            False,
            is_cnn,
        )

        model = architecture()

        positive_count = float(y_train.sum())
        negative_count = float(
            len(y_train) - positive_count
        )

        criterion = nn.BCEWithLogitsLoss(
            pos_weight=torch.tensor([
                negative_count / positive_count
            ])
        )

        optimizer = torch.optim.Adam(
            model.parameters(),
            lr=0.001,
        )

        best_val_loss = float("inf")
        best_state = None
        best_epoch = None

        patience = 4
        wait = 0
        history = []

        training_start = time.perf_counter()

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

                running_loss += (
                    loss.item() * len(xb)
                )

            train_loss = (
                running_loss / len(y_train)
            )

            model.eval()
            val_loss_sum = 0.0

            with torch.inference_mode():
                for xb, yb in val_loader:
                    logits = model(xb)
                    loss = criterion(logits, yb)

                    val_loss_sum += (
                        loss.item() * len(xb)
                    )

            val_loss = (
                val_loss_sum / len(y_val)
            )

            elapsed = (
                time.perf_counter() - start
            )

            history.append({
                "epoch": epoch,
                "train_loss": float(train_loss),
                "val_loss": float(val_loss),
                "seconds": float(elapsed),
            })

            print(
                f"Epoch {epoch:02d} | "
                f"Train Loss: {train_loss:.5f} | "
                f"Val Loss: {val_loss:.5f} | "
                f"Time: {elapsed:.1f}s",
                flush=True
            )

            if val_loss < best_val_loss - 1e-5:
                best_val_loss = val_loss
                best_epoch = epoch
                wait = 0

                # Keep the best weights in memory.
                # Save only after training finishes.
                best_state = {
                    key: value.detach().clone()
                    for key, value
                    in model.state_dict().items()
                }
            else:
                wait += 1

                if wait >= patience:
                    print(
                        "Early stopping triggered.",
                        flush=True
                    )
                    break

        training_seconds = (
            time.perf_counter() - training_start
        )

        assert best_state is not None

        model.load_state_dict(best_state)
        model.eval()

        print(
            "\nSelecting threshold using validation only...",
            flush=True
        )

        val_probabilities = predict_probabilities(
            model, val_loader
        )

        threshold, validation_f1 = (
            select_threshold(
                y_val, val_probabilities
            )
        )

        print(
            f"Selected threshold: {threshold:.6f}",
            flush=True
        )
        print(
            f"Validation F1: {validation_f1:.6f}",
            flush=True
        )

        print(
            "Evaluating held-out capture...",
            flush=True
        )

        test_probabilities = predict_probabilities(
            model, test_loader
        )

        results = evaluate(
            y_test,
            test_probabilities,
            threshold,
        )

        results.update({
            "experiment": experiment,
            "model": name.upper(),
            "threshold": threshold,
            "validation_f1": validation_f1,
            "best_epoch": best_epoch,
            "training_seconds": float(
                training_seconds
            ),
            "test_records": int(len(y_test)),
        })

        # Save only after successful evaluation.
        torch.save(
            model.state_dict(),
            checkpoint
        )

        results_path.write_text(
            json.dumps(results, indent=2),
            encoding="utf-8",
        )

        history_path.write_text(
            json.dumps(history, indent=2),
            encoding="utf-8",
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
            "false_negatives",
        ]:
            value = results[key]

            if isinstance(value, float):
                print(
                    f"{key}: {value:.6f}"
                )
            else:
                print(
                    f"{key}: {value:,}"
                )

        print(
            "Checkpoint saved:", checkpoint,
            flush=True
        )

        del (
            model,
            optimizer,
            criterion,
            best_state,
            train_loader,
            val_loader,
            test_loader,
            X_train,
            X_val,
            X_test,
            y_train,
            y_val,
            y_test,
        )

        gc.collect()

print("\n" + "=" * 72)
print("STEP 59 COMPLETE")
print("Four experimental training runs processed.")
print("Original model checkpoints remain unchanged.")
print("=" * 72)
