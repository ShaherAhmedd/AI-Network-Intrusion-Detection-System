from pathlib import Path
import json
import numpy as np
import joblib

root = Path("experiments/deep_learning")
old = root / "processed_before_conflict_fix"
new = root / "processed"

schema_path = Path("models/feature_schema.json")
hgb_path = Path("models/intrusion_detection_hgb.joblib")

schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))
features = schema["feature_names"]

print("=" * 70)
print("STEP 48 - PREPROCESSING AND MODEL COMPATIBILITY AUDIT")
print("=" * 70)

print("\n1. FEATURE SCHEMA")

print("Feature count:", len(features))
assert len(features) == 63

hgb = joblib.load(hgb_path)

if hasattr(hgb, "feature_names_in_"):
    hgb_features = list(hgb.feature_names_in_)
    print("HGB feature count:", len(hgb_features))
    print("HGB feature order matches schema:", hgb_features == features)

    assert hgb_features == features, (
        "HGB feature order differs from saved schema!"
    )
else:
    print("HGB does not expose feature_names_in_.")
    assert hgb.n_features_in_ == len(features)

print("\n2. OLD VS CORRECTED DATA")

results = {}

for split in ["train", "val", "test"]:
    X_old = np.load(old / f"X_{split}.npy", mmap_mode="r")
    X_new = np.load(new / f"X_{split}.npy", mmap_mode="r")

    y_old = np.load(old / f"y_{split}.npy", mmap_mode="r")
    y_new = np.load(new / f"y_{split}.npy", mmap_mode="r")

    assert X_old.shape == X_new.shape
    assert y_old.shape == y_new.shape

    changed_labels = int(np.count_nonzero(y_old != y_new))

    changed_rows = 0
    chunk_size = 10000

    for start in range(0, len(X_old), chunk_size):
        end = min(start + chunk_size, len(X_old))

        changed_rows += int(
            np.count_nonzero(
                ~np.all(
                    np.isclose(
                        X_old[start:end],
                        X_new[start:end],
                        rtol=1e-6,
                        atol=1e-6,
                        equal_nan=True
                    ),
                    axis=1
                )
            )
        )

    results[split] = {
        "rows": len(X_new),
        "changed_feature_rows": changed_rows,
        "changed_labels": changed_labels
    }

    print(f"\n{split.upper()}")
    print("Rows:", len(X_new))
    print("Changed feature rows:", changed_rows)
    print("Changed labels:", changed_labels)

print("\n3. PREPROCESSOR COMPATIBILITY")

for name in ["imputer", "scaler"]:
    old_obj = joblib.load(old / f"{name}.joblib")
    new_obj = joblib.load(new / f"{name}.joblib")

    print(
        f"{name}:",
        "feature count",
        old_obj.n_features_in_,
        "->",
        new_obj.n_features_in_
    )

    assert new_obj.n_features_in_ == 63

output = root / "preprocessing_compatibility_audit.json"
output.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 70)
print("AUDIT COMPLETE")
print("Saved:", output)
print("No models or datasets modified.")
print("=" * 70)
