from pathlib import Path
import json
import inspect
import importlib.util
import re

import joblib
import numpy as np
import torch

ROOT = Path.cwd()
DL = ROOT / "experiments" / "deep_learning"
MODEL_DIR = DL / "models"
PROCESSED = DL / "processed"

print("=" * 75)
print("STEP 190 - MLP INTEGRATION COMPATIBILITY")
print("=" * 75)

# 1. Model artifacts
print("\n[1] MODEL ARTIFACTS")

paths = {
    "MLP checkpoint": MODEL_DIR / "mlp_best.pt",
    "Imputer": PROCESSED / "imputer.joblib",
    "Scaler": PROCESSED / "scaler.joblib",
    "Feature schema": ROOT / "models" / "feature_schema.json",
    "Test features": PROCESSED / "X_test.npy",
}

for name, path in paths.items():
    status = "FOUND" if path.exists() else "MISSING"
    print(f"{name:20s}: {status}")

missing = [name for name, path in paths.items()
           if not path.exists()]

if missing:
    raise RuntimeError(f"Missing artifacts: {missing}")

# 2. Feature schema
print("\n[2] FEATURE SCHEMA")

schema = json.loads(
    paths["Feature schema"].read_text(encoding="utf-8-sig")
)
features = schema["feature_names"]

print("Feature count:", len(features))
print("Unique features:", len(set(features)))
print("First five:", features[:5])
print("Last five:", features[-5:])

assert len(features) == 63
assert len(set(features)) == 63

# 3. Checkpoint structure
print("\n[3] MLP CHECKPOINT STRUCTURE")

checkpoint = torch.load(
    paths["MLP checkpoint"],
    map_location="cpu",
    weights_only=True
)

if isinstance(checkpoint, dict) and "model_state_dict" in checkpoint:
    state = checkpoint["model_state_dict"]
else:
    state = checkpoint

if not isinstance(state, dict):
    raise RuntimeError("Unrecognized checkpoint structure")

for key, value in state.items():
    if isinstance(value, torch.Tensor):
        print(f"{key:35s} {tuple(value.shape)}")

# 4. Preprocessing
print("\n[4] PREPROCESSING")

imputer = joblib.load(paths["Imputer"])
scaler = joblib.load(paths["Scaler"])

print("Imputer:", type(imputer).__name__)
print("Scaler:", type(scaler).__name__)

print(
    "Imputer input features:",
    getattr(imputer, "n_features_in_", "UNKNOWN")
)

print(
    "Scaler input features:",
    getattr(scaler, "n_features_in_", "UNKNOWN")
)

assert getattr(imputer, "n_features_in_", None) == 63
assert getattr(scaler, "n_features_in_", None) == 63

# 5. Existing test matrix
print("\n[5] EXISTING TEST MATRIX")

X_test = np.load(
    paths["Test features"],
    mmap_mode="r",
    allow_pickle=False
)

print("Shape:", X_test.shape)
print("Dtype:", X_test.dtype)

assert X_test.ndim == 2
assert X_test.shape[1] == 63

sample = np.asarray(X_test[:1000], dtype=np.float32)

print("Sample finite:", bool(np.isfinite(sample).all()))
print("Sample records:", len(sample))

# 6. Production integration points
print("\n[6] PRODUCTION INTEGRATION POINTS")

production_files = [
    ROOT / "src" / "live_detection.py",
    ROOT / "src" / "pcap_detection.py",
    ROOT / "src" / "feature_extraction.py",
    ROOT / "src" / "run_detection.py",
]

patterns = re.compile(
    r"def |class |joblib|predict|predict_proba|"
    r"feature_schema|analyze_packet_flow|"
    r"scaler|imputer|HistGradient|"
    r"intrusion_detection_hgb",
    re.IGNORECASE
)

for path in production_files:
    print("\n---", path.name, "---")

    if not path.exists():
        print("FILE NOT FOUND")
        continue

    lines = path.read_text(
        encoding="utf-8-sig"
    ).splitlines()

    matches = [
        (number, line.strip())
        for number, line in enumerate(lines, 1)
        if patterns.search(line)
    ]

    for number, line in matches[:65]:
        print(f"{number:4}: {line[:150]}")

    if len(matches) > 65:
        print(
            f"... {len(matches) - 65} additional matches omitted"
        )

print("\n" + "=" * 75)
print("STEP 190 COMPLETE")
print("No production models or files modified.")
print("=" * 75)
