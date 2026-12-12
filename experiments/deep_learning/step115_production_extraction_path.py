from pathlib import Path
import sys
import json
import inspect

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
import feature_extraction

print("=" * 72)
print("STEP 115 - PRODUCTION EXTRACTION PATH INSPECTION")
print("=" * 72)

targets = [
    ("live_detection", "analyze_packet_flow"),
    ("live_detection", "NetworkFlowManager"),
    ("live_detection", "AutoDetectionFlowManager"),
    ("feature_extraction", "BinaryFlagCompatibilityTracker"),
    ("feature_extraction", "packet_to_tracker_input_v2")
]

results = []

for module_name, object_name in targets:
    module = (
        live_detection
        if module_name == "live_detection"
        else feature_extraction
    )

    obj = getattr(module, object_name, None)

    if obj is None:
        print(f"\nMISSING: {module_name}.{object_name}")
        continue

    source = inspect.getsource(obj)

    print("\n" + "-" * 72)
    print(f"{module_name}.{object_name}")
    print("-" * 72)

    if object_name == "AutoDetectionFlowManager":
        # Avoid printing unrelated implementation details.
        lines = source.splitlines()
        for line in lines:
            if any(
                term in line
                for term in (
                    "def __init__",
                    "def add_packet",
                    "def detach_expired_flows",
                    "def expire_flows",
                    "def _detach_one",
                    "termination_aware",
                    "inactivity_timeout"
                )
            ):
                print(line)
    elif object_name == "NetworkFlowManager":
        lines = source.splitlines()
        for line in lines:
            if any(
                term in line
                for term in (
                    "def get_flow_key",
                    "def add_packet",
                    "def analyze_flows",
                    "return",
                    "flow_key"
                )
            ):
                print(line)
    elif object_name == "BinaryFlagCompatibilityTracker":
        print(source)
    elif object_name == "packet_to_tracker_input_v2":
        print(source)
    else:
        print(source)

    results.append({
        "module": module_name,
        "object": object_name,
        "source": source
    })

report_path = (
    ROOT /
    "experiments/deep_learning/"
    "step115_production_extraction_path.json"
)

report_path.parent.mkdir(
    parents=True,
    exist_ok=True
)

report_path.write_text(
    json.dumps(
        {
            "step": 115,
            "objects": results,
            "production_modified": False
        },
        indent=2
    ),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 115 COMPLETE")
print("=" * 72)

print("Production files modified: NO")
print("Model modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
