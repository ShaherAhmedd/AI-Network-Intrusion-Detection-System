from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn

ROOT = Path(__file__).resolve().parents[2]
DL = ROOT / "experiments" / "deep_learning"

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


class MLPInferenceAdapter:
    def __init__(self, threshold=0.5):
        self.threshold = float(threshold)

        if not 0 <= self.threshold <= 1:
            raise ValueError("Threshold must be between 0 and 1")

        schema = json.loads(
            (ROOT / "models" / "feature_schema.json").read_text(
                encoding="utf-8-sig"
            )
        )
        self.features = schema["feature_names"]
        assert len(self.features) == 63
        assert len(set(self.features)) == 63

        self.imputer = joblib.load(
            DL / "processed" / "imputer.joblib"
        )

        self.scaler = joblib.load(
            DL / "processed" / "scaler.joblib"
        )

        self.model = MLP()

        state = torch.load(
            DL / "models" / "mlp_best.pt",
            map_location="cpu",
            weights_only=True,
        )

        self.model.load_state_dict(state, strict=True)
        self.model.eval()

        if self.imputer.n_features_in_ != 63:
            raise ValueError("Imputer feature count mismatch")

        if self.scaler.n_features_in_ != 63:
            raise ValueError("Scaler feature count mismatch")

        if getattr(self.imputer, "statistics_", np.array([])).size != 63:
            raise ValueError("Imputer output feature count mismatch")

    def preprocess(self, records):
        if isinstance(records, dict):
            records = [records]

        frame = pd.DataFrame(records)

        missing = [
            feature for feature in self.features
            if feature not in frame.columns
        ]

        if missing:
            raise ValueError(
                f"Missing features: {missing}"
            )

        frame = frame.loc[:, self.features].copy()

        for feature in self.features:
            frame[feature] = pd.to_numeric(
                frame[feature], errors="raise"
            )

        frame = frame.replace(
            [np.inf, -np.inf], np.nan
        )

        tcp_window_columns = {
            "Init Fwd Win Bytes",
            "Init Bwd Win Bytes",
        }

        for feature in self.features:
            if feature not in tcp_window_columns:
                frame.loc[
                    frame[feature] < 0, feature
                ] = np.nan

        transformed = self.imputer.transform(frame)
        transformed = self.scaler.transform(transformed)

        transformed = np.asarray(
            transformed, dtype=np.float32
        )

        if transformed.shape[1] != 63:
            raise ValueError("Unexpected transformed shape")

        if not np.isfinite(transformed).all():
            raise ValueError("Non-finite preprocessed features")

        return transformed

    def predict_scaled(self, X, batch_size=4096):
        X = np.asarray(X, dtype=np.float32)

        if X.ndim == 1:
            X = X.reshape(1, -1)

        if X.ndim != 2 or X.shape[1] != 63:
            raise ValueError("Expected array of shape (N, 63)")

        if not np.isfinite(X).all():
            raise ValueError("Non-finite model input")

        probabilities = []

        with torch.inference_mode():
            for start in range(0, len(X), batch_size):
                batch = torch.from_numpy(
                    X[start:start + batch_size].copy()
                )

                logits = self.model(batch)

                probabilities.append(
                    torch.sigmoid(logits).numpy()
                )

        if not probabilities:
            return []

        return np.concatenate(probabilities).tolist()

    def predict_raw(self, records):
        X = self.preprocess(records)
        probabilities = self.predict_scaled(X)

        return [
            {
                "prediction": int(p >= self.threshold),
                "label": (
                    "ATTACK" if p >= self.threshold
                    else "BENIGN"
                ),
                "attack_probability": float(p),
                "threshold": self.threshold,
                "model": "MLP",
            }
            for p in probabilities
        ]


if __name__ == "__main__":
    print("=" * 70)
    print("STEP 191 - MLP INFERENCE ADAPTER SMOKE TEST")
    print("=" * 70)

    adapter = MLPInferenceAdapter()

    print("\n[1] Model loading: PASS")
    print("Architecture: 63 -> 128 -> 64 -> 1")
    print("Threshold: 0.5 (original evaluation default)")

    X_test = np.load(
        DL / "processed" / "X_test.npy",
        mmap_mode="r",
        allow_pickle=False,
    )

    y_test = np.load(
        DL / "processed" / "y_test.npy",
        mmap_mode="r",
        allow_pickle=False,
    )

    sample_size = min(5000, len(X_test))

    X = np.asarray(
        X_test[:sample_size], dtype=np.float32
    )

    y = np.asarray(
        y_test[:sample_size], dtype=np.int8
    )

    probabilities = np.asarray(
        adapter.predict_scaled(X)
    )

    predictions = (
        probabilities >= adapter.threshold
    ).astype(np.int8)

    from sklearn.metrics import (
        accuracy_score,
        precision_score,
        recall_score,
        f1_score,
        confusion_matrix,
    )

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    print("\n[2] Preprocessed test inference")
    print("Records:", sample_size)
    print("Accuracy:", round(accuracy_score(y, predictions), 5))
    print(
        "Precision:",
        round(precision_score(y, predictions, zero_division=0), 5)
    )
    print(
        "Recall:",
        round(recall_score(y, predictions, zero_division=0), 5)
    )
    print(
        "F1:",
        round(f1_score(y, predictions, zero_division=0), 5)
    )
    print("TP:", tp, "FP:", fp, "FN:", fn, "TN:", tn)

    print("\n[3] Raw preprocessing compatibility")

    original_scaled = X[:1].astype(np.float64)

    recovered_imputed = adapter.scaler.inverse_transform(
        original_scaled
    )

    raw_record = dict(zip(
        adapter.features,
        recovered_imputed[0].tolist()
    ))

    transformed_again = adapter.preprocess(raw_record)

    max_difference = float(np.max(
        np.abs(transformed_again - X[:1])
    ))

    print("Max round-trip difference:", max_difference)

    if max_difference > 1e-3:
        print(
            "WARNING: Raw preprocessing does not reproduce "
            "the saved scaled sample exactly."
        )
        print(
            "Do not integrate raw inference until "
            "the mismatch is investigated."
        )
    else:
        print("Round-trip preprocessing: PASS")

    print("\n[4] Example model prediction")

    example = adapter.predict_raw(raw_record)
    print(json.dumps(example[0], indent=2))

    print("\n" + "=" * 70)
    print("STEP 191 COMPLETE")
    print("Production files unchanged.")
    print("=" * 70)
