from pathlib import Path
import json
import numpy as np

ROOT = Path("experiments/deep_learning/unseen_attacks")
SCHEMA = Path("models/feature_schema.json")

features = json.loads(
    SCHEMA.read_text(encoding="utf-8-sig")
)["feature_names"]

rng = np.random.default_rng(42)

def sample_group(X, y, label, limit=15000):
    indices = np.flatnonzero(y == label)
    if len(indices) > limit:
        indices = rng.choice(indices, limit, replace=False)
    values = np.asarray(X[np.sort(indices)], dtype=np.float32)
    return np.nan_to_num(values, nan=0, posinf=0, neginf=0)

def summary(x):
    return np.median(x, axis=0)

print("=" * 75)
print("STEP 188 - UNSEEN FEATURE DISTRIBUTION ANALYSIS")
print("=" * 75)

for experiment in ("unseen_bot", "unseen_portscan"):
    folder = ROOT / experiment

    X_train = np.load(folder / "X_train.npy", mmap_mode="r")
    y_train = np.load(folder / "y_train.npy")
    X_test = np.load(folder / "X_test.npy", mmap_mode="r")
    y_test = np.load(folder / "y_test.npy")

    train_benign = sample_group(X_train, y_train, 0)
    train_attack = sample_group(X_train, y_train, 1)
    unseen_attack = sample_group(X_test, y_test, 1)
    test_benign = sample_group(X_test, y_test, 0)

    tb = summary(train_benign)
    ta = summary(train_attack)
    ua = summary(unseen_attack)
    ub = summary(test_benign)

    distance_to_attack = np.abs(ua - ta)
    distance_to_benign = np.abs(ua - tb)

    closer_to_benign = distance_to_benign < distance_to_attack

    print(f"\n{'=' * 75}")
    print("EXPERIMENT:", experiment.upper())
    print("=" * 75)

    print("Training benign sampled:", len(train_benign))
    print("Training attack sampled:", len(train_attack))
    print("Unseen attack sampled:", len(unseen_attack))
    print("Test benign sampled:", len(test_benign))

    print(
        "\nFeatures with unseen attack median closer "
        "to training benign:",
        int(closer_to_benign.sum()), "/", len(features)
    )

    print("\nTOP 15 FEATURES WITH LARGEST ATTACK DISTRIBUTION SHIFT")
    print("-" * 100)

    order = np.argsort(distance_to_attack)[::-1][:15]

    for index in order:
        print(
            f"{features[index][:36]:36s} | "
            f"TrainAttack={ta[index]:9.3f} | "
            f"UnseenAttack={ua[index]:9.3f} | "
            f"TrainBenign={tb[index]:9.3f} | "
            f"TestBenign={ub[index]:9.3f}"
        )

    print("\nMEDIAN DISTANCES (scaled feature space)")
    print(
        "Unseen attack -> Training attack:",
        round(float(np.mean(distance_to_attack)), 4)
    )
    print(
        "Unseen attack -> Training benign:",
        round(float(np.mean(distance_to_benign)), 4)
    )

print("\nSTEP 188 COMPLETE - NO MODELS OR DATA MODIFIED")
