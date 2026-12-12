from pathlib import Path
from contextlib import redirect_stdout
import io
import sys
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
DL = ROOT / "experiments" / "deep_learning"

sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(DL))

import live_detection
import pcap_detection
from mlp_inference_adapter import MLPInferenceAdapter

adapter = MLPInferenceAdapter(threshold=0.5)

X_train = np.load(
    DL / "processed" / "X_train.npy",
    mmap_mode="r",
    allow_pickle=False
)
y_train = np.load(
    DL / "processed" / "y_train.npy",
    mmap_mode="r",
    allow_pickle=False
)

rng = np.random.default_rng(42)

def training_sample(label, limit=10000):
    idx = np.flatnonzero(y_train == label)
    idx = np.sort(rng.choice(
        idx, min(limit, len(idx)), replace=False
    ))
    return np.asarray(X_train[idx], dtype=np.float32)

benign = training_sample(0)
attack = training_sample(1)

print("=" * 72)
print("STEP 195 - REAL PCAP FEATURE DIAGNOSIS")
print("=" * 72)

for filename in [
    "ids_lab_capture.pcap",
    "portscan_attack.pcap"
]:
    path = ROOT / "captures" / filename
    collected = []

    original = live_detection.detect_network_flow

    def collect_flow(features):
        collected.append(dict(features))
        return {
            "prediction": 0,
            "classification": "BENIGN",
            "attack_probability": 0.0,
            "model": "DIAGNOSTIC_ONLY"
        }

    try:
        live_detection.detect_network_flow = collect_flow

        with redirect_stdout(io.StringIO()):
            pcap_detection.analyze_pcap(str(path))
    finally:
        live_detection.detect_network_flow = original

    if not collected:
        print(filename, "- NO FLOWS")
        continue

    X = adapter.preprocess(collected)
    probabilities = np.asarray(
        adapter.predict_scaled(X)
    )

    print("\n" + "=" * 72)
    print("CAPTURE:", filename)
    print("=" * 72)

    print("Flows:", len(X))
    print("Feature count:", X.shape[1])
    print(
        "Unique scaled feature vectors:",
        len(np.unique(X, axis=0))
    )

    print("\nMLP ATTACK PROBABILITIES")
    print("Minimum:", f"{probabilities.min():.8e}")
    print("Median: ", f"{np.median(probabilities):.8e}")
    print("P90:    ", f"{np.percentile(probabilities,90):.8e}")
    print("Maximum:", f"{probabilities.max():.8e}")

    print("Predicted ATTACK:", int((probabilities >= 0.5).sum()))

    b_median = np.median(benign, axis=0)
    a_median = np.median(attack, axis=0)
    p_median = np.median(X, axis=0)

    dist_b = np.abs(p_median - b_median)
    dist_a = np.abs(p_median - a_median)

    print("\nAVERAGE MEDIAN FEATURE DISTANCE")
    print("PCAP -> Training BENIGN:", round(float(dist_b.mean()), 5))
    print("PCAP -> Training ATTACK:", round(float(dist_a.mean()), 5))

    print("\nTOP 12 FEATURES DIFFERENT FROM TRAINING BENIGN")
    print("-" * 92)

    order = np.argsort(dist_b)[::-1][:12]

    for index in order:
        name = adapter.features[index]
        print(
            f"{name[:33]:33s} | "
            f"PCAP={p_median[index]:10.3f} | "
            f"BENIGN={b_median[index]:10.3f} | "
            f"ATTACK={a_median[index]:10.3f}"
        )

    low = np.percentile(benign, 1, axis=0)
    high = np.percentile(benign, 99, axis=0)

    outside = (X < low) | (X > high)

    print("\nFEATURE OUTLIER CHECK")
    print(
        "Mean fraction of features outside sampled "
        "training-BENIGN 1st-99th percentiles:",
        f"{100 * outside.mean():.2f}%"
    )

    print("\nFIRST 5 MLP PROBABILITIES")
    for p in probabilities[:5]:
        print(f"{p:.8e}")

print("\nSTEP 195 COMPLETE")
print("Production code and model checkpoints unchanged.")
