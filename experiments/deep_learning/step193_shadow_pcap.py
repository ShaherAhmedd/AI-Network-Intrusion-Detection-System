from pathlib import Path
from collections import Counter
from contextlib import redirect_stdout
import io
import sys
import json
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments" / "deep_learning"))

import live_detection
import pcap_detection
from mlp_inference_adapter import MLPInferenceAdapter

print("=" * 75)
print("STEP 193 - MLP / HGB PCAP SHADOW COMPARISON")
print("=" * 75)

mlp = MLPInferenceAdapter(threshold=0.5)

# Preserve the existing production inference function.
original_detect = live_detection.detect_network_flow

captures = [
    ROOT / "captures" / "ids_lab_capture.pcap",
    ROOT / "captures" / "portscan_attack.pcap",
]

for capture in captures:
    print("\n" + "=" * 75)
    print("CAPTURE:", capture.name)
    print("=" * 75)

    if not capture.exists():
        print("SKIPPED: PCAP file not found")
        continue

    comparisons = []
    mlp_errors = []
    captured_output = io.StringIO()

    def shadow_detect(features):
        # HGB remains authoritative.
        hgb_result = original_detect(features)

        try:
            mlp_result = mlp.predict_raw(features)[0]

            comparisons.append({
                "hgb_prediction": int(
                    hgb_result["prediction"]
                ),
                "hgb_probability": float(
                    hgb_result["attack_probability"]
                ),
                "mlp_prediction": int(
                    mlp_result["prediction"]
                ),
                "mlp_probability": float(
                    mlp_result["attack_probability"]
                ),
            })

        except Exception as exc:
            mlp_errors.append(
                f"{type(exc).__name__}: {exc}"
            )

        return hgb_result

    live_detection.detect_network_flow = shadow_detect

    try:
        with redirect_stdout(captured_output):
            pcap_detection.analyze_pcap(str(capture))

    except Exception:
        print("PCAP analysis failed:")
        traceback.print_exc()

    finally:
        live_detection.detect_network_flow = original_detect

    counts = Counter(
        (r["hgb_prediction"], r["mlp_prediction"])
        for r in comparisons
    )

    print("\nFlows compared:", len(comparisons))

    print(
        "HGB ATTACK:",
        sum(r["hgb_prediction"] for r in comparisons)
    )

    print(
        "MLP ATTACK:",
        sum(r["mlp_prediction"] for r in comparisons)
    )

    print("\nAGREEMENT MATRIX")
    print("HGB BENIGN / MLP BENIGN:", counts[(0, 0)])
    print("HGB BENIGN / MLP ATTACK:", counts[(0, 1)])
    print("HGB ATTACK / MLP BENIGN:", counts[(1, 0)])
    print("HGB ATTACK / MLP ATTACK:", counts[(1, 1)])

    disagreements = [
        r for r in comparisons
        if r["hgb_prediction"] != r["mlp_prediction"]
    ]

    print("\nTotal disagreements:", len(disagreements))
    print("MLP inference errors:", len(mlp_errors))

    if mlp_errors:
        print("First errors:", mlp_errors[:5])

    print("\nFIRST 10 DISAGREEMENTS")

    for result in disagreements[:10]:
        print(
            "HGB:",
            result["hgb_prediction"],
            f"P={result['hgb_probability']:.5f}",
            "| MLP:",
            result["mlp_prediction"],
            f"P={result['mlp_probability']:.5f}",
        )

    print("\nPCAP ANALYSIS OUTPUT - LAST 15 LINES")

    output_lines = captured_output.getvalue().splitlines()

    for line in output_lines[-15:]:
        print(line)

print("\n" + "=" * 75)
print("STEP 193 COMPLETE")
print("HGB remained authoritative.")
print("No model checkpoints or production code modified.")
print("=" * 75)
