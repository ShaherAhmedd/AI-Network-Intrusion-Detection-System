import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn


class IntrusionDetectionMLP(nn.Module):

    def __init__(self, input_features=39):
        super().__init__()

        self.network = nn.Sequential(
            nn.Linear(input_features, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.20),
            nn.Linear(128, 64),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(0.20),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


class CICIoT2023Inference:

    def __init__(self, project_dir=None, device="cpu"):

        if project_dir is None:
            project_dir = Path(__file__).resolve().parent.parent

        self.project_dir = Path(project_dir)
        self.device = torch.device(device)

        processed_dir = (
            self.project_dir
            / "data"
            / "CICIoT2023"
            / "processed"
        )

        mlp_dir = (
            self.project_dir
            / "results"
            / "CICIoT2023"
            / "MLP"
        )

        scaler_data = joblib.load(
            processed_dir / "standard_scaler_train_only.joblib"
        )

        self.scaler = scaler_data["scaler"]
        self.feature_columns = list(
            scaler_data["feature_columns"]
        )

        with open(
            mlp_dir / "validation_threshold.json",
            encoding="utf-8"
        ) as f:
            threshold_info = json.load(f)

        self.threshold = float(
            threshold_info["selected_threshold"]
        )

        checkpoint = torch.load(
            mlp_dir / "best_mlp.pt",
            map_location=self.device,
            weights_only=True
        )

        self.model = IntrusionDetectionMLP(
            input_features=len(self.feature_columns)
        ).to(self.device)

        self.model.load_state_dict(
            checkpoint["model_state_dict"]
        )

        self.model.eval()

    @torch.no_grad()
    def predict(self, dataframe):

        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError(
                "Input must be a pandas DataFrame."
            )

        missing_columns = [
            column
            for column in self.feature_columns
            if column not in dataframe.columns
        ]

        if missing_columns:
            raise ValueError(
                f"Missing required features: {missing_columns}"
            )

        # Preserve exact training feature order
        X = np.array(
            dataframe[self.feature_columns].to_numpy(dtype=np.float64),
            dtype=np.float64,
            copy=True,
        )

        # Replace infinity with NaN
        X[~np.isfinite(X)] = np.nan

        # Impute using saved training means
        missing_rows, missing_cols = np.where(
            np.isnan(X)
        )

        if len(missing_rows) > 0:
            X[missing_rows, missing_cols] = (
                self.scaler.mean_[missing_cols]
            )

        # Apply training-only scaler
        X = self.scaler.transform(X).astype(np.float32)

        if not np.isfinite(X).all():
            raise ValueError(
                "Invalid values after preprocessing."
            )

        tensor = torch.from_numpy(X).to(self.device)

        logits = self.model(tensor)

        probabilities = (
            torch.sigmoid(logits)
            .cpu()
            .numpy()
        )

        predictions = (
            probabilities >= self.threshold
        ).astype(np.uint8)

        return pd.DataFrame({
            "attack_probability": probabilities,
            "prediction": predictions,
            "label": np.where(
                predictions == 1,
                "Attack",
                "Benign"
            )
        }, index=dataframe.index)
