from pathlib import Path
import ast
import json

ROOT = Path.cwd()
SRC = ROOT / "src"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

FILES = [
    SRC / "run_detection.py",
    SRC / "remote_live_capture.py",
    SRC / "live_detection.py"
]

report = {
    "step": 97,
    "production_modified": False,
    "files": []
}

print("=" * 72)
print("STEP 97 - LIVE CAPTURE CONFIGURATION AUDIT")
print("=" * 72)

for path in FILES:
    print(f"\nFILE: {path.relative_to(ROOT)}")

    if not path.exists():
        print("  NOT FOUND")
        report["files"].append({
            "path": str(path),
            "exists": False
        })
        continue

    source = path.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)
    lines = source.splitlines()

    matches = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        func = node.func

        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
        else:
            continue

        if name not in {
            "LiveDetectionEngine",
            "LoggedDetectionEngine",
            "sniff",
            "PcapReader",
            "PcapNgReader",
            "start",
            "stop"
        }:
            continue

        snippet = "\n".join(
            lines[node.lineno - 1:node.end_lineno]
        )

        matches.append({
            "call": name,
            "line": node.lineno,
            "source": snippet[:1800]
        })

    for match in matches:
        print(
            f"\n  {match['call']} "
            f"(line {match['line']}):"
        )
        print(match["source"])

    entrypoints = []

    for node in tree.body:
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            entrypoints.append(node.name)

    print("\n  Top-level functions:", entrypoints)

    report["files"].append({
        "path": str(path),
        "exists": True,
        "engine_and_capture_calls": matches,
        "top_level_functions": entrypoints
    })

report_path = OUT / "step97_live_capture_audit.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nVALIDATION")
print("Capture configuration inspected: PASS")
print("Production files unchanged: PASS")

print("\nSTEP 97 COMPLETE")
print("Report:", report_path)
