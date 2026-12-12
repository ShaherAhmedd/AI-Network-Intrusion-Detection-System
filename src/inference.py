
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


class IntrusionDetectionModel:

    def __init__(self, model_path, schema_path):

        model_path = Path(model_path)
        schema_path = Path(schema_path)

        self.model = joblib.load(model_path)

        with open(schema_path, "r", encoding="utf-8") as file:
            self.schema = json.load(file)

        self.feature_names = self.schema["feature_names"]

        if len(self.feature_names) != 63:
            raise ValueError("Expected exactly 63 features.")

        if self.model.n_features_in_ != len(self.feature_names):
            raise ValueError("Model and feature schema mismatch.")

        if hasattr(self.model, "feature_names_in_"):
            if list(self.model.feature_names_in_) != self.feature_names:
                raise ValueError("Model feature order mismatch.")

    def predict(self, flow_features):
        """
        Predict BENIGN or ATTACK from a 63-feature dictionary.
        """

        missing = [
            name for name in self.feature_names
            if name not in flow_features
        ]

        if missing:
            raise ValueError(f"Missing features: {missing}")

        values = [
            flow_features[name]
            for name in self.feature_names
        ]

        X = pd.DataFrame(
            [values],
            columns=self.feature_names
        )

        if not np.isfinite(X.to_numpy(dtype=float)).all():
            raise ValueError("Features contain NaN or infinity.")

        probabilities = self.model.predict_proba(X)[0]

        # Derive classification from the estimator's own class ordering.
        prediction = int(
            self.model.classes_[int(np.argmax(probabilities))]
        )

        probability_map = {
            int(label): float(probability)
            for label, probability in zip(
                self.model.classes_,
                probabilities
            )
        }

        return {
            "prediction": prediction,
            "classification": (
                "ATTACK" if prediction == 1 else "BENIGN"
            ),
            "benign_probability": probability_map[0],
            "attack_probability": probability_map[1],
            "model": type(self.model).__name__,
            "features_used": len(self.feature_names)
        }
