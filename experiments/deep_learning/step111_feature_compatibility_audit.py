from pathlib import Path
import ast
import json
from collections import Counter

ROOT = Path.cwd()
SRC = ROOT / "src"
MODELS = ROOT / "models"
OUT = ROOT / "experiments/deep_learning"

SCHEMA = MODELS / "feature_schema.json"
EXTRACTOR = SRC / "feature_extraction.py"
INFERENCE = SRC / "inference.py"

for path in (SCHEMA, EXTRACTOR, INFERENCE):
    if not path.exists():
        raise FileNotFoundError(path)

schema = json.loads(
    SCHEMA.read_text(encoding="utf-8-sig")
)

def find_feature_names(value):
    if isinstance(value, list):
        if value and all(isinstance(x, str) for x in value):
            return value

    if isinstance(value, dict):
        for key in (
            "feature_names",
            "features",
            "columns",
            "feature_columns"
        ):
            if key in value:
                found = find_feature_names(value[key])
                if found:
                    return found

        for item in value.values():
            found = find_feature_names(item)
            if found:
                return found

    return []

features = find_feature_names(schema)

print("=" * 72)
print("STEP 111 - FEATURE EXTRACTION COMPATIBILITY AUDIT")
print("=" * 72)

print("\nMODEL FEATURE SCHEMA")
print("-" * 72)
print("Expected feature count:", len(features))

for index, feature in enumerate(features, 1):
    print(f"{index:2d}. {feature}")

source = EXTRACTOR.read_text(encoding="utf-8-sig")
tree = ast.parse(source)

classes = []
functions = []

for node in tree.body:
    if isinstance(node, ast.ClassDef):
        methods = [
            child.name
            for child in node.body
            if isinstance(child, ast.FunctionDef)
        ]

        classes.append({
            "name": node.name,
            "methods": methods
        })

    elif isinstance(node, ast.FunctionDef):
        functions.append(node.name)

print("\nEXTRACTOR CLASSES AND METHODS")
print("-" * 72)

for item in classes:
    print("\nCLASS:", item["name"])
    print("METHODS:", ", ".join(item["methods"]))

print("\nTOP-LEVEL EXTRACTION FUNCTIONS")
print("-" * 72)

for name in functions:
    print(name)

print("\nPOTENTIALLY SENSITIVE FEATURE GROUPS")
print("-" * 72)

groups = {
    "flow_duration": [],
    "packet_length": [],
    "interarrival_time": [],
    "active_idle": [],
    "tcp_flags": [],
    "window_header": [],
    "rates": []
}

for feature in features:
    name = feature.lower()

    if "duration" in name:
        groups["flow_duration"].append(feature)

    if "packet length" in name or "pkt len" in name:
        groups["packet_length"].append(feature)

    if "iat" in name:
        groups["interarrival_time"].append(feature)

    if "active" in name or "idle" in name:
        groups["active_idle"].append(feature)

    if "flag" in name:
        groups["tcp_flags"].append(feature)

    if "window" in name or "header" in name:
        groups["window_header"].append(feature)

    if "/s" in name or "bytes/s" in name or "pkts/s" in name:
        groups["rates"].append(feature)

for group, names in groups.items():
    print(f"\n{group}: {len(names)}")
    for name in names:
        print("  -", name)

report = {
    "step": 111,
    "feature_count": len(features),
    "features": features,
    "extractor_classes": classes,
    "extractor_functions": functions,
    "sensitive_feature_groups": groups,
    "production_modified": False,
    "network_capture_started": False
}

OUT.mkdir(parents=True, exist_ok=True)

report_path = OUT / "step111_feature_compatibility_audit.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 111 COMPLETE")
print("=" * 72)

print("Production files modified: NO")
print("Model modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
