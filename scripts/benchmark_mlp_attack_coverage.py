import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from mlp_inference import MLPInferenceAdapter

metadata = json.loads(
    (ROOT / "models/dl_experiments/nids_mlp_metadata_v1.json")
    .read_text(encoding="utf-8")
)

model = MLPInferenceAdapter(
    threshold=float(metadata["threshold"])
)

datasets = {
    "BENIGN": "Benign-Monday-no-metadata.parquet",
    "PORTSCAN": "Portscan-Friday-no-metadata.parquet",
    "DOS": "DoS-Wednesday-no-metadata.parquet",
    "DDOS": "DDoS-Friday-no-metadata.parquet",
    "BRUTE_FORCE": "Bruteforce-Tuesday-no-metadata.parquet",
    "BOTNET": "Botnet-Friday-no-metadata.parquet",
    "INFILTRATION": "Infiltration-Thursday-no-metadata.parquet",
    "WEB_ATTACKS": "WebAttacks-Thursday-no-metadata.parquet",
}

rng = np.random.default_rng(42)
results = []

print("\n========== DEEP LEARNING MULTI-ATTACK BENCHMARK ==========")
print("Model: NIDS MLP v1")
print("Threshold:", model.threshold)

for attack, filename in datasets.items():
    path = ROOT / "DATA" / filename
    pf = pq.ParquetFile(path)

    total = pf.metadata.num_rows
    sample_size = min(1200, total)

    # Uniform sample across the entire parquet file.
    indices = np.sort(
        rng.choice(total, size=sample_size, replace=False)
    )

    chunks = []
    offset = 0

    for batch in pf.iter_batches(
        batch_size=16384,
        columns=model.features
    ):
        frame = batch.to_pandas()
        end = offset + len(frame)

        selected = indices[
            (indices >= offset) & (indices < end)
        ] - offset

        if len(selected):
            chunks.append(frame.iloc[selected])

        offset = end

    X = pd.concat(chunks, ignore_index=True)

    # Use the real trained preprocessing pipeline.
    predictions = model.predict_raw(
        X.to_dict(orient="records")
    )

    probabilities = np.array([
        item["attack_probability"]
        for item in predictions
    ])

    predicted_attack = sum(
        item["prediction"] == 1
        for item in predictions
    )

    rate = 100 * predicted_attack / len(predictions)

    results.append({
        "dataset": attack,
        "samples": len(predictions),
        "predicted_attack": predicted_attack,
        "attack_prediction_rate_percent": round(rate, 2),
        "mean_attack_probability": round(
            float(probabilities.mean()), 4
        ),
    })

    print(
        f"{attack:14} "
        f"Attack predictions: {predicted_attack:4}/{len(predictions)} "
        f"Rate: {rate:6.2f}%"
    )

summary = pd.DataFrame(results)

output_dir = ROOT / "results" / "attack_coverage"
output_dir.mkdir(parents=True, exist_ok=True)

path = output_dir / "mlp_multi_attack_benchmark.csv"
summary.to_csv(path, index=False)

print("\n========== FINAL MLP RESULTS ==========")
print(summary.to_string(index=False))
print("\nSaved:", path)
print("NOTE: Dataset names are assumed labels; evaluation is not independently held out.")
