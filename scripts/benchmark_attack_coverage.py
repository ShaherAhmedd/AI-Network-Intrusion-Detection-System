import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path.cwd()
SEED = 42
rng = np.random.default_rng(SEED)

SAMPLE_LIMIT = 1200
BATCH_SIZE = 8192

DATASETS = {
    "BENIGN": "Benign-Monday-no-metadata.parquet",
    "PORTSCAN": "Portscan-Friday-no-metadata.parquet",
    "DOS": "DoS-Wednesday-no-metadata.parquet",
    "DDOS": "DDoS-Friday-no-metadata.parquet",
    "BRUTE_FORCE": "Bruteforce-Tuesday-no-metadata.parquet",
    "BOTNET": "Botnet-Friday-no-metadata.parquet",
    "INFILTRATION": "Infiltration-Thursday-no-metadata.parquet",
    "WEB_ATTACKS": "WebAttacks-Thursday-no-metadata.parquet",
}

schema = json.loads(
    (ROOT / "models/feature_schema.json").read_text(
        encoding="utf-8"
    )
)

features = schema["feature_names"]

model = joblib.load(
    ROOT / "models/intrusion_detection_hgb.joblib"
)

assert len(features) == 63
assert model.n_features_in_ == 63

def sample_parquet(path):
    parquet = pq.ParquetFile(path)

    total_rows = parquet.metadata.num_rows
    rows = []
    seen = 0

    # Sample across the entire file using bounded memory.
    for batch in parquet.iter_batches(
        batch_size=BATCH_SIZE,
        columns=features,
    ):
        frame = batch.to_pandas()

        for row in frame.itertuples(index=False, name=None):
            seen += 1

            if len(rows) < SAMPLE_LIMIT:
                rows.append(row)
            else:
                position = int(rng.integers(0, seen))

                if position < SAMPLE_LIMIT:
                    rows[position] = row

    return pd.DataFrame(rows, columns=features), total_rows


results = []

print("\n" + "=" * 65)
print("NIDPS - MULTI-ATTACK HGB BENCHMARK")
print("=" * 65)
print("Model:", type(model).__name__)
print("Features:", len(features))
print("Maximum samples per dataset:", SAMPLE_LIMIT)
print("Random seed:", SEED)

for attack, filename in DATASETS.items():
    path = ROOT / "DATA" / filename

    if not path.is_file():
        print(f"\n{attack}: FILE NOT FOUND")
        continue

    start = time.perf_counter()

    X, total_rows = sample_parquet(path)

    # Preserve the exact trained feature order.
    X = X[features].apply(
        pd.to_numeric,
        errors="coerce",
    ).replace([np.inf, -np.inf], np.nan)

    probabilities = model.predict_proba(X)
    class_one_index = list(model.classes_).index(1)

    attack_probability = probabilities[:, class_one_index]

    # Binary HGB default decision threshold: 0.5.
    predictions = model.predict(X)

    benign_predictions = int(np.sum(predictions == 0))
    attack_predictions = int(np.sum(predictions == 1))

    detection_rate = (
        100 * attack_predictions / len(X)
        if len(X) else 0
    )

    elapsed = time.perf_counter() - start

    result = {
        "dataset": attack,
        "dataset_rows": total_rows,
        "sampled_rows": len(X),
        "predicted_benign": benign_predictions,
        "predicted_attack": attack_predictions,
        "attack_prediction_rate_percent": round(
            detection_rate, 2
        ),
        "mean_attack_probability": round(
            float(np.mean(attack_probability)), 4
        ),
        "elapsed_seconds": round(elapsed, 2),
    }

    results.append(result)

    print(f"\n========== {attack} ==========")
    print("Dataset rows:", total_rows)
    print("Tested samples:", len(X))
    print("Predicted BENIGN:", benign_predictions)
    print("Predicted ATTACK:", attack_predictions)

    if attack == "BENIGN":
        print(
            f"False Positive Rate (assumed benign): "
            f"{detection_rate:.2f}%"
        )
    else:
        print(
            f"Attack Detection Rate (assumed attack): "
            f"{detection_rate:.2f}%"
        )

    print(
        "Mean attack probability:",
        result["mean_attack_probability"],
    )

summary = pd.DataFrame(results)

output_dir = ROOT / "results" / "attack_coverage"
output_dir.mkdir(parents=True, exist_ok=True)

csv_path = output_dir / "hgb_multi_attack_benchmark.csv"

summary.to_csv(csv_path, index=False)

print("\n" + "=" * 65)
print("FINAL MULTI-ATTACK SUMMARY")
print("=" * 65)

print(
    summary[
        [
            "dataset",
            "sampled_rows",
            "predicted_attack",
            "attack_prediction_rate_percent",
        ]
    ].to_string(index=False)
)

print("\nSaved:", csv_path)
print(
    "\nIMPORTANT: Dataset filenames are used as assumed labels. "
    "This is not a verified held-out evaluation."
)
