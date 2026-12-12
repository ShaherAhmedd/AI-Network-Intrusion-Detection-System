from pathlib import Path
import json
import math

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"

DIAGNOSTICS = ROOT / "outputs/attack_diagnostics.json"
BASELINE = OUT / "step113_training_feature_distributions.json"
REPORT = OUT / "step117_https_alert_feature_diagnostic.json"

TARGET_PROBABILITY = 0.650022
TOLERANCE = 0.00001

print("=" * 72)
print("STEP 117 - HTTPS ALERT FEATURE DIAGNOSTIC")
print("=" * 72)

if not DIAGNOSTICS.exists():
    raise FileNotFoundError(
        f"Attack diagnostic file not found: {DIAGNOSTICS}"
    )

if not BASELINE.exists():
    raise FileNotFoundError(BASELINE)

records = json.loads(
    DIAGNOSTICS.read_text(encoding="utf-8-sig")
)

baseline = json.loads(
    BASELINE.read_text(encoding="utf-8-sig")
)

if not isinstance(records, list):
    raise RuntimeError(
        "Expected attack diagnostics to contain a JSON array."
    )

training = {
    item["feature"]: item
    for item in baseline["distributions"]
}

matches = []

for index, record in enumerate(records):
    probability = record.get("attack_probability")

    if not isinstance(probability, (int, float)):
        continue

    if abs(float(probability) - TARGET_PROBABILITY) <= TOLERANCE:
        matches.append((index, record))

print("\nTotal saved diagnostic records:", len(records))
print("Matching alert records:", len(matches))

if not matches:
    print("\nNo matching diagnostic record found.")
    print(
        "This does not invalidate the live alert. "
        "Its feature vector may not have been retained."
    )
    print("\nSTEP 117 INCONCLUSIVE")
    raise SystemExit(0)

# Prefer the most recently appended matching record.
record_index, record = matches[-1]

features = record.get("features")

if not isinstance(features, dict):
    raise RuntimeError(
        "Matching diagnostic record has no feature dictionary."
    )

print("\nMATCHED DIAGNOSTIC")
print("-" * 72)
print("Record index:", record_index)
print("Timestamp:", record.get("timestamp"))
print("Classification:", record.get("classification"))
print("Attack probability:", record.get("attack_probability"))
print("Feature count:", len(features))

comparisons = []
outside = []

for name, reference in training.items():
    if name not in features:
        continue

    value = features[name]

    if not isinstance(value, (int, float)):
        continue

    value = float(value)

    if not math.isfinite(value):
        continue

    p01 = float(reference["p01"])
    p99 = float(reference["p99"])

    if value < p01:
        status = "BELOW_P01"
    elif value > p99:
        status = "ABOVE_P99"
    else:
        status = "WITHIN_P01_P99"

    item = {
        "feature": name,
        "live_value": value,
        "training_median": float(reference["median"]),
        "training_p01": p01,
        "training_p99": p99,
        "status": status
    }

    comparisons.append(item)

    if status != "WITHIN_P01_P99":
        outside.append(item)

print("\nFEATURES OUTSIDE TRAINING P01-P99")
print("-" * 72)

if not outside:
    print("None.")
else:
    for item in outside:
        print(
            f"{item['feature']}: "
            f"live={item['live_value']:.6g}, "
            f"train_median={item['training_median']:.6g}, "
            f"P01={item['training_p01']:.6g}, "
            f"P99={item['training_p99']:.6g}, "
            f"status={item['status']}"
        )

focus = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Avg Packet Size",
    "ACK Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "Active Mean",
    "Idle Mean",
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes"
]

lookup = {
    item["feature"]: item
    for item in comparisons
}

print("\nKEY HTTPS FLOW FEATURES")
print("-" * 72)

for name in focus:
    if name not in lookup:
        continue

    item = lookup[name]

    print(
        f"{name}: "
        f"{item['live_value']:.6g} "
        f"[{item['status']}]"
    )

report = {
    "step": 117,
    "matched_record_index": record_index,
    "matching_records": len(matches),
    "attack_probability": record.get("attack_probability"),
    "feature_count": len(features),
    "features_compared": len(comparisons),
    "outside_training_p01_p99": len(outside),
    "outlier_features": outside,
    "key_features": {
        name: lookup[name]
        for name in focus
        if name in lookup
    },
    "all_comparisons": comparisons,
    "production_modified": False,
    "diagnostic_log_modified": False
}

OUT.mkdir(parents=True, exist_ok=True)

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 117 COMPLETE")
print("=" * 72)
print("Features compared:", len(comparisons))
print("Outside training P01-P99:", len(outside))
print("Production files modified: NO")
print("Diagnostic log modified: NO")
print("Report:", REPORT)
