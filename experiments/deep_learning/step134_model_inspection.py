from pathlib import Path
import json
import joblib

ROOT = Path.cwd()
REPORT = ROOT / "experiments/deep_learning/step117_https_alert_feature_diagnostic.json"
MODEL = ROOT / "models/intrusion_detection_hgb.joblib"
OUTPUT = ROOT / "experiments/deep_learning/step134_model_inspection.json"

data = json.loads(REPORT.read_text(encoding="utf-8-sig"))
model = joblib.load(MODEL)

print("=" * 72)
print("STEP 134 - MODEL AND HTTPS FEATURE INSPECTION")
print("=" * 72)

print("\nMODEL")
print("Type:", type(model).__name__)
print("Classes:", getattr(model, "classes_", "Unavailable"))
print("Feature count:", getattr(model, "n_features_in_", "Unavailable"))
print("Feature names available:", hasattr(model, "feature_names_in_"))

print("\nHTTPS DIAGNOSTIC")
print("Top-level keys:", list(data.keys()))
print("Attack probability:", data.get("attack_probability"))
print("Features compared:", data.get("features_compared"))
print("Outlier count:", data.get("outside_training_p01_p99"))

comparisons = data.get("all_comparisons", [])

feature_values = {}

for item in comparisons:
    if (
        isinstance(item, dict)
        and "feature" in item
        and "live_value" in item
    ):
        feature_values[item["feature"]] = item["live_value"]

schema_path = ROOT / "models/feature_schema.json"
schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))
feature_names = schema["feature_names"]

missing = [
    name for name in feature_names
    if name not in feature_values
]

print("\nFEATURE VECTOR")
print("Schema features:", len(feature_names))
print("Recovered features:", len(feature_values))
print("Missing features:", missing)

complete = (
    len(feature_names) == 63
    and not missing
)

print("Complete HTTPS feature vector:", complete)

result = {
    "step": 134,
    "model_type": type(model).__name__,
    "model_classes": [
        str(x) for x in getattr(model, "classes_", [])
    ],
    "model_feature_count": int(
        getattr(model, "n_features_in_", 0)
    ),
    "https_attack_probability": data.get("attack_probability"),
    "recovered_feature_count": len(feature_values),
    "missing_features": missing,
    "complete_feature_vector": complete,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False,
}

OUTPUT.write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

print("\nSTEP 134 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
