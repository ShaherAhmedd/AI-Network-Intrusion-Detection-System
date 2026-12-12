from pathlib import Path
import json
import numpy as np
import joblib

ROOT = Path.cwd()
DL = ROOT / "experiments/deep_learning"
PROCESSED = DL / "processed"

schema = json.loads(
    (ROOT / "models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)

features = schema["feature_names"]
scaler = joblib.load(PROCESSED / "scaler.joblib")

X_train = np.load(
    PROCESSED / "X_train.npy",
    mmap_mode="r",
    allow_pickle=False
)

y_train = np.load(
    PROCESSED / "y_train.npy",
    mmap_mode="r",
    allow_pickle=False
)

print("=" * 75)
print("STEP 196 - TCP FLAG COMPATIBILITY")
print("=" * 75)

flag_features = [
    name for name in features
    if "Flag Count" in name
]

for name in flag_features:
    index = features.index(name)

    print(f"\n{name}")
    print("Scaler mean:", float(scaler.mean_[index]))
    print("Scaler std:", float(scaler.scale_[index]))

    for label, title in [(0, "BENIGN"), (1, "ATTACK")]:
        values = np.asarray(
            X_train[:, index][y_train == label],
            dtype=np.float64
        )

        raw_values = (
            values * scaler.scale_[index]
            + scaler.mean_[index]
        )

        print(
            title,
            "| Raw median:",
            round(float(np.median(raw_values)), 5),
            "| Raw max:",
            round(float(np.max(raw_values)), 5),
            "| Nonzero %:",
            round(float(np.mean(np.abs(raw_values) > 0.5) * 100), 4)
        )

print("\n" + "=" * 75)
print("RAW RST VALUE BEHIND THE OBSERVED SCALED VALUE")
print("=" * 75)

index = features.index("RST Flag Count")
observed_scaled = 57.823

raw_rst = (
    observed_scaled * scaler.scale_[index]
    + scaler.mean_[index]
)

print("Observed scaled RST:", observed_scaled)
print("Equivalent raw RST:", round(float(raw_rst), 6))

print("\n" + "=" * 75)
print("PRODUCTION FLAG CALCULATION")
print("=" * 75)

path = ROOT / "src/feature_extraction.py"
lines = path.read_text(encoding="utf-8-sig").splitlines()

for start, end in [(202, 324), (1124, 1175)]:
    print(f"\n--- Lines {start}-{end} ---")
    for i in range(start, min(end, len(lines)) + 1):
        print(f"{i:4}: {lines[i-1]}")

print("\n" + "=" * 75)
print("STEP 196 COMPLETE - READ ONLY")
print("=" * 75)
