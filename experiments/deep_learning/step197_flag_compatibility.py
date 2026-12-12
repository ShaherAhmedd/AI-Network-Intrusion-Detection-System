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

flag_names = [
    name for name in adapter.features
    if name.endswith("Flag Count")
]

captures = [
    ROOT / "captures" / "ids_lab_capture.pcap",
    ROOT / "captures" / "portscan_attack.pcap",
]


def collect_features(capture):
    collected = []
    original = live_detection.detect_network_flow

    def collector(features):
        collected.append(dict(features))

        return {
            "prediction": 0,
            "classification": "BENIGN",
            "attack_probability": 0.0,
            "model": "DIAGNOSTIC_ONLY",
        }

    try:
        live_detection.detect_network_flow = collector

        with redirect_stdout(io.StringIO()):
            pcap_detection.analyze_pcap(str(capture))

    finally:
        live_detection.detect_network_flow = original

    return collected


def evaluate(records, label):
    X = adapter.preprocess(records)
    probs = np.asarray(adapter.predict_scaled(X))

    print(f"\n{label}")
    print("-" * 60)
    print("Flows:", len(probs))
    print("Predicted ATTACK:", int((probs >= 0.5).sum()))
    print("Probability median:", f"{np.median(probs):.8e}")
    print("Probability P90:   ", f"{np.percentile(probs, 90):.8e}")
    print("Probability max:   ", f"{np.max(probs):.8e}")

    return probs


print("=" * 75)
print("STEP 197 - TCP FLAG COMPATIBILITY EXPERIMENT")
print("=" * 75)

print("\nFlag features under investigation:")
for name in flag_names:
    print(" -", name)

for capture in captures:
    print("\n" + "=" * 75)
    print("CAPTURE:", capture.name)
    print("=" * 75)

    if not capture.exists():
        print("MISSING CAPTURE")
        continue

    records = collect_features(capture)

    if not records:
        print("NO FLOWS")
        continue

    print("\nRAW FLAG COUNTS")
    for name in flag_names:
        values = np.asarray(
            [float(r[name]) for r in records]
        )

        print(
            f"{name:25s}",
            "Min:", f"{values.min():.0f}",
            "Max:", f"{values.max():.0f}",
            "Flows > 1:", int((values > 1).sum()),
        )

    # A: Unmodified production features
    original_probs = evaluate(
        records,
        "A - ORIGINAL FEATURES"
    )

    # B: Modify only RST
    rst_records = [r.copy() for r in records]

    if "RST Flag Count" in adapter.features:
        for record in rst_records:
            record["RST Flag Count"] = int(
                float(record["RST Flag Count"]) > 0
            )

    rst_probs = evaluate(
        rst_records,
        "B - RST BINARY ONLY"
    )

    # C: Modify all available TCP Flag Count features
    binary_records = [r.copy() for r in records]

    for record in binary_records:
        for name in flag_names:
            record[name] = int(float(record[name]) > 0)

    binary_probs = evaluate(
        binary_records,
        "C - ALL FLAG COUNTS BINARY"
    )

    print("\nCOMPARISON")
    print("-" * 60)

    for name, probs in [
        ("RST Only", rst_probs),
        ("All Flags", binary_probs),
    ]:
        changed_predictions = int(np.sum(
            (original_probs >= 0.5) != (probs >= 0.5)
        ))

        changed_scores = int(np.sum(
            ~np.isclose(
                original_probs,
                probs,
                atol=1e-12,
                rtol=0
            )
        ))

        print(
            f"{name:12s} | "
            f"Changed predictions: {changed_predictions} | "
            f"Changed scores (>1e-12): {changed_scores}"
        )

print("\n" + "=" * 75)
print("STEP 197 COMPLETE")
print("No training performed.")
print("No production files or checkpoints modified.")
print("=" * 75)
