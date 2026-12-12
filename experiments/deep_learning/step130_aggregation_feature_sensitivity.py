from pathlib import Path
import sys
import json
import math

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from feature_extraction import BinaryFlagCompatibilityTracker

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

FLAGS = {
    "FIN": False,
    "SYN": False,
    "RST": False,
    "PSH": False,
    "ACK": True,
    "URG": False,
    "ECE": False,
    "CWE": False,
}

def build_features(lengths):
    tracker = BinaryFlagCompatibilityTracker()

    for index, length in enumerate(lengths):
        tracker.update(
            direction="Forward",
            packet_length=length,
            timestamp=1.0 + index * 0.001,
            protocol=6,
            tcp_flags=FLAGS,
            header_length=20,
            tcp_payload_length=length,
            tcp_window_size=65535,
        )

    features = tracker.get_features()

    assert len(features) == 63

    for value in features.values():
        assert isinstance(value, (int, float))
        assert math.isfinite(value)

    return features

aggregated = build_features([28640])
segmented = build_features([1432] * 20)

changes = []

for name in aggregated:
    old = float(aggregated[name])
    new = float(segmented[name])

    if not math.isclose(
        old, new, rel_tol=1e-12, abs_tol=1e-12
    ):
        changes.append({
            "feature": name,
            "aggregated": old,
            "segmented": new,
            "absolute_difference": abs(old - new),
        })

print("=" * 72)
print("STEP 130 - TCP AGGREGATION FEATURE SENSITIVITY")
print("=" * 72)

print("Total payload bytes: 28640")
print("Aggregated packets: 1")
print("Segmented packets: 20")
print("Features per representation: 63")
print("Changed features:", len(changes))

print("\nCHANGED FEATURES")
print("-" * 72)

for item in changes:
    print(
        f"{item['feature']}: "
        f"aggregated={item['aggregated']:.6f} | "
        f"segmented={item['segmented']:.6f}"
    )

report = {
    "step": 130,
    "experiment_type": "synthetic_sensitivity_analysis",
    "total_payload_bytes": 28640,
    "aggregated_packet_count": 1,
    "segmented_packet_count": 20,
    "feature_count": 63,
    "changed_feature_count": len(changes),
    "changes": changes,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False,
}

path = OUT / "step130_aggregation_feature_sensitivity.json"

path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 130 COMPLETE")
print("Report:", path)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
