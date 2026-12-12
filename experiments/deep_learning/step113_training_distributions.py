from pathlib import Path
import json
import pandas as pd
import numpy as np

ROOT = Path.cwd()
DATA = ROOT / "DATA"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

SCHEMA = ROOT / "models/feature_schema.json"

schema = json.loads(
    SCHEMA.read_text(encoding="utf-8-sig")
)

if isinstance(schema, list):
    features = schema
elif isinstance(schema, dict):
    features = next(
        (
            schema[key]
            for key in (
                "feature_names",
                "features",
                "columns",
                "feature_columns"
            )
            if isinstance(schema.get(key), list)
        ),
        None
    )
else:
    features = None

if not features:
    raise RuntimeError(
        "Could not locate feature list in schema."
    )

files = sorted(DATA.glob("*.parquet"))

if not files:
    raise RuntimeError(
        "No training Parquet files found."
    )

print("=" * 72)
print("STEP 113 - TRAINING FEATURE DISTRIBUTION BASELINE")
print("=" * 72)

print("Parquet files:", len(files))
print("Expected features:", len(features))

frames = []

for path in files:
    frame = pd.read_parquet(
        path,
        columns=features
    )

    # Deterministic sample to limit memory consumption.
    if len(frame) > 20000:
        frame = frame.sample(
            n=20000,
            random_state=42
        )

    frames.append(frame)

    print(
        f"Loaded {path.name}: "
        f"{len(frame):,} sampled rows"
    )

training = pd.concat(
    frames,
    ignore_index=True
)

records = []

for feature in features:
    values = pd.to_numeric(
        training[feature],
        errors="coerce"
    )

    values = values.replace(
        [np.inf, -np.inf],
        np.nan
    ).dropna()

    if values.empty:
        continue

    records.append({
        "feature": feature,
        "count": int(len(values)),
        "minimum": float(values.min()),
        "p01": float(values.quantile(0.01)),
        "median": float(values.median()),
        "p95": float(values.quantile(0.95)),
        "p99": float(values.quantile(0.99)),
        "maximum": float(values.max()),
        "zero_fraction": float(
            (values == 0).mean()
        )
    })

report = {
    "step": 113,
    "sample_rows": len(training),
    "feature_count": len(records),
    "distributions": records,
    "production_modified": False
}

report_path = (
    OUT / "step113_training_feature_distributions.json"
)

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("KEY FEATURE DISTRIBUTIONS")
print("=" * 72)

focus = {
    "ACK Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "Active Mean",
    "Idle Mean",
    "Flow Duration",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Avg Packet Size"
}

for item in records:
    if item["feature"] not in focus:
        continue

    print(
        f"\n{item['feature']}"
        f"\n  Median: {item['median']:.4f}"
        f"\n  P95:    {item['p95']:.4f}"
        f"\n  P99:    {item['p99']:.4f}"
        f"\n  Max:    {item['maximum']:.4f}"
        f"\n  Zeros:  {item['zero_fraction']:.2%}"
    )

print("\nSTEP 113 COMPLETE")
print("Report:", report_path)
print("Production files modified: NO")
