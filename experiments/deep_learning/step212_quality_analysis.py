from pathlib import Path
import json
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score

ROOT = Path.cwd()
BASE = ROOT / "experiments/deep_learning/behavioral_v3"
DATA = BASE / "behavioral_windows_60s.csv"
META = BASE / "metadata.json"
REPORT = BASE / "step212_quality_report.json"

if REPORT.exists():
    raise FileExistsError(f"Report already exists: {REPORT}")

metadata = json.loads(META.read_text(encoding="utf-8"))
features = metadata["features"]

required = set(features) | {
    "capture", "label", "flow_count",
    "attack_flow_count", "benign_flow_count",
    "attack_flow_fraction"
}

df = pd.read_csv(DATA, usecols=list(required))

missing = required - set(df.columns)
if missing:
    raise RuntimeError(f"Missing columns: {sorted(missing)}")

df["window_type"] = np.select(
    [
        df["attack_flow_count"].eq(0),
        df["benign_flow_count"].eq(0)
    ],
    ["BENIGN", "PURE_ATTACK"],
    default="MIXED_ATTACK"
)

print("=" * 90)
print("STEP 212 - BEHAVIORAL DATASET QUALITY ANALYSIS")
print("=" * 90)

print("\n[1] OVERALL WINDOW DISTRIBUTION")
print(df["window_type"].value_counts().to_string())

print("\n[2] CAPTURE-LEVEL DISTRIBUTION")

distribution = pd.crosstab(
    df["capture"],
    df["window_type"]
)

print(distribution.to_string())

print("\n[3] ATTACK WINDOW PURITY")

attacks = df[df["label"] == 1].copy()

purity = attacks.groupby("capture").agg(
    attack_windows=("label", "size"),
    mean_attack_fraction=("attack_flow_fraction", "mean"),
    median_attack_fraction=("attack_flow_fraction", "median"),
    min_attack_fraction=("attack_flow_fraction", "min"),
    max_attack_fraction=("attack_flow_fraction", "max"),
)

purity["mixed_windows"] = (
    attacks["window_type"]
    .eq("MIXED_ATTACK")
    .groupby(attacks["capture"])
    .sum()
)

purity["mixed_percentage"] = (
    100 * purity["mixed_windows"] /
    purity["attack_windows"]
)

print(purity.round(4).to_string())

print("\n[4] FEATURE SEPARABILITY WITHIN EACH CAPTURE")
print("AP baseline = attack prevalence within that capture.")
print("ROC-AUC values below 0.5 are direction-sensitive.")
print("These are descriptive diagnostics, not model performance.")

feature_results = []

for capture, group in df.groupby("capture", sort=True):
    y = group["label"].to_numpy(dtype=int)

    if len(np.unique(y)) < 2:
        print(f"\n{capture}: skipped (single class)")
        continue

    prevalence = float(y.mean())
    rows = []

    for feature in features:
        x = group[feature].to_numpy(dtype=float)

        if not np.isfinite(x).all():
            raise RuntimeError(
                f"Non-finite values: {capture} / {feature}"
            )

        if np.unique(x).size < 2:
            continue

        auc = roc_auc_score(y, x)

        # Diagnostic only: choose orientation within this capture.
        oriented = x if auc >= 0.5 else -x
        oriented_auc = max(auc, 1 - auc)

        ap = average_precision_score(y, oriented)

        row = {
            "capture": capture,
            "feature": feature,
            "roc_auc": float(auc),
            "oriented_auc": float(oriented_auc),
            "average_precision": float(ap),
            "attack_prevalence": prevalence,
            "ap_lift": float(ap / prevalence),
            "direction": "higher" if auc >= 0.5 else "lower"
        }

        rows.append(row)
        feature_results.append(row)

    rows.sort(
        key=lambda x: x["oriented_auc"],
        reverse=True
    )

    print(f"\nCAPTURE: {capture}")
    print(f"Attack prevalence: {prevalence:.5%}")

    for row in rows[:6]:
        print(
            f"  {row['feature']:<40} "
            f"AUC={row['oriented_auc']:.4f} "
            f"AP={row['average_precision']:.4f} "
            f"Lift={row['ap_lift']:.2f}x "
            f"Direction={row['direction']}"
        )

print("\n[5] MIXED VS PURE ATTACK STATISTICS")

comparison = attacks.groupby("window_type").agg(
    windows=("label", "size"),
    median_flows=("flow_count", "median"),
    median_attack_fraction=("attack_flow_fraction", "median"),
    mean_attack_fraction=("attack_flow_fraction", "mean"),
)

print(comparison.round(4).to_string())

print("\n[6] DATA QUALITY FLAGS")

mixed_count = int(
    df["window_type"].eq("MIXED_ATTACK").sum()
)

attack_count = int(df["label"].sum())

flags = {
    "attack_prevalence": float(df["label"].mean()),
    "mixed_attack_windows": mixed_count,
    "mixed_fraction_of_attack_windows": (
        mixed_count / attack_count
        if attack_count else 0
    ),
    "captures_with_no_attack_windows": [
        capture
        for capture, group in df.groupby("capture")
        if group["label"].sum() == 0
    ],
    "feature_count": len(features),
    "total_windows": len(df),
    "attack_windows": attack_count
}

print(json.dumps(flags, indent=2))

report = {
    "window_distribution": {
        str(k): int(v)
        for k, v in df["window_type"].value_counts().items()
    },
    "capture_distribution": distribution.to_dict(),
    "attack_purity": purity.reset_index().to_dict(
        orient="records"
    ),
    "feature_separability": feature_results,
    "mixed_vs_pure": comparison.reset_index().to_dict(
        orient="records"
    ),
    "quality_flags": flags,
    "notes": [
        "Feature orientation selected on each capture is diagnostic only.",
        "Feature separability is not held-out generalization.",
        "Mixed-label windows are not necessarily incorrect labels.",
        "No model or production configuration was modified."
    ]
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 90)
print("STEP 212 COMPLETE")
print("Report saved:", REPORT)
print("No training performed.")
print("Production models unchanged.")
