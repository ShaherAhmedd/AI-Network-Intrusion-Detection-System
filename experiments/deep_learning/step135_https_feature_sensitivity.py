from pathlib import Path
import json
import math
import joblib
import pandas as pd

ROOT = Path.cwd()

REPORT = ROOT / "experiments/deep_learning/step117_https_alert_feature_diagnostic.json"
MODEL = ROOT / "models/intrusion_detection_hgb.joblib"
SCHEMA = ROOT / "models/feature_schema.json"
OUTPUT = ROOT / "experiments/deep_learning/step135_https_feature_sensitivity.json"

data = json.loads(REPORT.read_text(encoding="utf-8-sig"))
schema = json.loads(SCHEMA.read_text(encoding="utf-8-sig"))
model = joblib.load(MODEL)

feature_names = schema["feature_names"]

comparisons = {
    item["feature"]: item
    for item in data["all_comparisons"]
}

assert len(feature_names) == 63
assert set(feature_names) == set(comparisons)

original_values = {
    name: float(comparisons[name]["live_value"])
    for name in feature_names
}

training_medians = {
    name: float(comparisons[name]["training_median"])
    for name in feature_names
}

assert all(
    math.isfinite(value)
    for value in original_values.values()
)

assert all(
    math.isfinite(value)
    for value in training_medians.values()
)

classes = list(model.classes_)
assert 1 in classes, f"Attack class 1 not found: {classes}"
attack_index = classes.index(1)

def predict_attack_probability(values):
    frame = pd.DataFrame(
        [[values[name] for name in feature_names]],
        columns=feature_names
    )

    return float(
        model.predict_proba(frame)[0][attack_index]
    )

baseline = predict_attack_probability(original_values)
recorded = float(data["attack_probability"])

print("=" * 76)
print("STEP 135 - HTTPS ALERT FEATURE SENSITIVITY")
print("=" * 76)

print(f"\nRecorded attack probability:   {recorded:.8f}")
print(f"Reproduced attack probability: {baseline:.8f}")
print(f"Absolute difference:          {abs(baseline-recorded):.10f}")

if not math.isclose(
    baseline,
    recorded,
    rel_tol=1e-5,
    abs_tol=1e-5
):
    raise AssertionError(
        "Original HTTPS prediction could not be reproduced. "
        "Stopping sensitivity analysis."
    )

print("\nPASS: Original HTTPS prediction reproduced.")

results = []

for name in feature_names:
    modified = dict(original_values)
    modified[name] = training_medians[name]

    probability = predict_attack_probability(modified)

    results.append({
        "feature": name,
        "original_value": original_values[name],
        "training_median": training_medians[name],
        "modified_attack_probability": probability,
        "probability_change": probability - baseline,
        "absolute_change": abs(probability - baseline),
        "outlier_status": comparisons[name].get("status"),
    })

results.sort(
    key=lambda item: item["absolute_change"],
    reverse=True
)

print("\nTOP 20 MOST SENSITIVE FEATURES")
print("-" * 76)

for rank, item in enumerate(results[:20], 1):
    print(
        f"{rank:2}. {item['feature']}"
    )
    print(
        f"    Original: {item['original_value']:.6f} | "
        f"Median: {item['training_median']:.6f}"
    )
    print(
        f"    Attack probability: {baseline:.6f} -> "
        f"{item['modified_attack_probability']:.6f} | "
        f"Change: {item['probability_change']:+.6f}"
    )
    print(
        f"    Distribution status: {item['outlier_status']}"
    )

decreasing = [
    item for item in results
    if item["probability_change"] < -1e-9
]

increasing = [
    item for item in results
    if item["probability_change"] > 1e-9
]

print("\nSUMMARY")
print("-" * 76)
print("Features tested:", len(results))
print("Features decreasing attack probability:", len(decreasing))
print("Features increasing attack probability:", len(increasing))
print(
    "Features with no measurable effect:",
    len(results) - len(decreasing) - len(increasing)
)

OUTPUT.write_text(
    json.dumps({
        "step": 135,
        "analysis_type": "one_feature_at_a_time_median_substitution",
        "recorded_attack_probability": recorded,
        "reproduced_attack_probability": baseline,
        "features_tested": len(results),
        "results": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 135 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
