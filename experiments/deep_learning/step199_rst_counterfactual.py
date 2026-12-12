from pathlib import Path
from contextlib import redirect_stdout
import io
import sys
import numpy as np

ROOT = Path.cwd()
DL = ROOT / "experiments/deep_learning"

sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(DL))

import live_detection
import pcap_detection
from mlp_inference_adapter import MLPInferenceAdapter

model = MLPInferenceAdapter()

def collect(path):
    records = []
    original = live_detection.detect_network_flow

    def callback(features):
        records.append(dict(features))
        return {
            "prediction": 0,
            "classification": "BENIGN",
            "attack_probability": 0.0,
            "model": "DIAGNOSTIC"
        }

    try:
        live_detection.detect_network_flow = callback
        with redirect_stdout(io.StringIO()):
            pcap_detection.analyze_pcap(str(path))
    finally:
        live_detection.detect_network_flow = original

    return records

def test(records, name):
    X = model.preprocess(records)
    p = np.asarray(model.predict_scaled(X))

    print(f"\n{name}")
    print("Detected attacks:", int((p >= 0.5).sum()))
    print("Median probability:", f"{np.median(p):.8e}")
    print("Max probability:", f"{np.max(p):.8e}")
    print("Flows with P >= 0.1:", int((p >= 0.1).sum()))
    return p

for filename in [
    "ids_lab_capture.pcap",
    "portscan_attack.pcap"
]:
    print("\n" + "=" * 65)
    print(filename)
    print("=" * 65)

    records = collect(ROOT / "captures" / filename)

    baseline = test(records, "ORIGINAL")

    no_rst = [r.copy() for r in records]
    for r in no_rst:
        r["RST Flag Count"] = 0

    modified = test(no_rst, "RST = 0 (COUNTERFACTUAL)")

    changed = np.count_nonzero(
        (baseline >= 0.5) != (modified >= 0.5)
    )

    print("\nChanged classifications:", int(changed))

    print(
        "Max absolute probability change:",
        float(np.max(np.abs(baseline - modified)))
    )

print("\nSTEP 199 COMPLETE - PRODUCTION UNCHANGED")
