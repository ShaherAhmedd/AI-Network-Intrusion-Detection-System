from pathlib import Path
import ast
import json

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
OUTPUT = ROOT / "experiments/deep_learning/step141_worker_integration_audit.json"

source = SOURCE.read_text(encoding="utf-8-sig")
lines = source.splitlines()
tree = ast.parse(source)

targets = {
    "NetworkFlowManager": [
        "get_flow_key",
        "add_packet",
    ],
    "AutoDetectionFlowManager": [
        "__init__",
        "add_packet",
        "expire_flows",
        "detach_expired_flows",
        "_detach_one",
    ],
    "LiveDetectionEngine": [
        "__init__",
        "process_packet",
        "check_expired_flows",
        "_expiration_loop",
        "start",
        "stop",
    ],
}

results = {}

print("=" * 76)
print("STEP 141 - PRODUCTION WORKER INTEGRATION AUDIT")
print("=" * 76)

for node in tree.body:
    if not isinstance(node, ast.ClassDef):
        continue

    if node.name not in targets:
        continue

    print(f"\nCLASS: {node.name}")
    print("=" * 76)

    methods = {
        child.name: child
        for child in node.body
        if isinstance(
            child,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        )
    }

    results[node.name] = {}

    for method_name in targets[node.name]:
        method = methods.get(method_name)

        if method is None:
            print(f"\n{method_name}: NOT DEFINED")
            results[node.name][method_name] = None
            continue

        start = method.lineno
        end = method.end_lineno

        print(f"\nMETHOD: {method_name}")
        print(f"LINES: {start}-{end}")
        print("-" * 76)

        for number in range(start, end + 1):
            print(f"{number:5}: {lines[number - 1]}")

        results[node.name][method_name] = {
            "start": start,
            "end": end,
        }

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 141,
        "source": str(SOURCE.relative_to(ROOT)),
        "methods": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 141 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
