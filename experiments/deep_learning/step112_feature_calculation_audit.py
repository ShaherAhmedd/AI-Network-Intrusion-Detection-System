from pathlib import Path
import ast
import json

ROOT = Path.cwd()
SOURCE = ROOT / "src/feature_extraction.py"
OUT = ROOT / "experiments/deep_learning"

source = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(source)
lines = source.splitlines()

TARGET_CLASSES = {
    "DirectionalPacketStats",
    "FlowTimingStats",
    "FlowFeatureTracker",
    "ExtendedFlowFeatureTracker",
    "ProtocolExtendedTracker",
    "HeaderLengthExtendedTracker",
    "ActiveIdleExtendedTracker",
    "ActiveIdleFeatureTracker",
    "ActiveIdleCompatibilityTracker",
    "SampleStdCompatibilityTracker",
    "BinaryFlagCompatibilityTracker",
    "TCPFlagStats",
    "ForwardTCPFlagStats",
    "TCPWindowTrackingTracker"
}

TARGET_FUNCTIONS = {
    "packet_to_tracker_input_v2",
    "segment_active_idle",
    "segment_active_idle_experimental"
}

records = []

print("=" * 72)
print("STEP 112 - FEATURE CALCULATION SOURCE AUDIT")
print("=" * 72)

for node in tree.body:

    if isinstance(node, ast.ClassDef):
        if node.name not in TARGET_CLASSES:
            continue

        print("\n" + "=" * 72)
        print("CLASS:", node.name)
        print("=" * 72)

        for method in node.body:
            if not isinstance(method, ast.FunctionDef):
                continue

            if method.name not in {
                "__init__",
                "update",
                "get_features",
                "calculate_stats",
                "calculate_iat_stats",
                "get_active_idle_periods",
                "calculate_period_stats"
            }:
                continue

            code = "\n".join(
                lines[method.lineno - 1:method.end_lineno]
            )

            print(
                f"\n--- {node.name}.{method.name} "
                f"(lines {method.lineno}-{method.end_lineno}) ---"
            )
            print(code)

            records.append({
                "class": node.name,
                "method": method.name,
                "start_line": method.lineno,
                "end_line": method.end_lineno,
                "source": code
            })

    elif isinstance(node, ast.FunctionDef):
        if node.name not in TARGET_FUNCTIONS:
            continue

        code = "\n".join(
            lines[node.lineno - 1:node.end_lineno]
        )

        print("\n" + "=" * 72)
        print("FUNCTION:", node.name)
        print("=" * 72)
        print(code)

        records.append({
            "function": node.name,
            "start_line": node.lineno,
            "end_line": node.end_lineno,
            "source": code
        })

report = {
    "step": 112,
    "source_file": str(SOURCE),
    "sections": records,
    "production_modified": False
}

OUT.mkdir(parents=True, exist_ok=True)

report_path = OUT / "step112_feature_calculation_audit.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 112 SUMMARY")
print("=" * 72)

print("Sections inspected:", len(records))
print("Production files modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
print("\nSTEP 112 COMPLETE")
