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
    SRC / "controlled_live_capture.py"
]

report = {
    "step": 99,
    "production_modified": False,
    "files": []
}

def source_segment(source, node):
    return ast.get_source_segment(source, node) or ""

for path in FILES:
    if not path.exists():
        raise FileNotFoundError(path)

    source = path.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)

    imports = []
    path_operations = []
    cli_arguments = []
    external_calls = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(
                alias.name for alias in node.names
            )

        elif isinstance(node, ast.ImportFrom):
            imports.append(
                node.module or "<relative>"
            )

        elif isinstance(node, ast.Call):
            expression = source_segment(source, node)

            if isinstance(node.func, ast.Attribute):
                name = node.func.attr
            elif isinstance(node.func, ast.Name):
                name = node.func.id
            else:
                continue

            if name == "add_argument":
                cli_arguments.append(expression[:500])

            if name in {
                "Path", "open", "resolve", "chdir",
                "join", "read_text", "write_text"
            }:
                path_operations.append(expression[:500])

            if name in {
                "Popen", "run", "connect", "exec_command",
                "sniff", "start_remote_capture",
                "stream_packets"
            }:
                external_calls.append(expression[:700])

    item = {
        "file": str(path.relative_to(ROOT)),
        "imports": sorted(set(imports)),
        "path_operations": path_operations,
        "cli_arguments": cli_arguments,
        "external_calls": external_calls,
        "uses___file__": "__file__" in source,
        "uses_relative_paths": any(
            text in source
            for text in [
                'Path("',
                "Path('",
                'open("',
                "open('"
            ]
        )
    }

    report["files"].append(item)

    print("=" * 72)
    print("FILE:", item["file"])
    print("=" * 72)

    print("\nIMPORTS")
    for value in item["imports"]:
        print(" ", value)

    print("\nFILE-RELATIVE PATH USAGE")
    print("Uses __file__:", item["uses___file__"])
    print(
        "Potential relative paths:",
        item["uses_relative_paths"]
    )

    for expression in path_operations[:15]:
        print(" ", expression)

    print("\nCLI ARGUMENTS")
    for expression in cli_arguments:
        print(" ", expression)

    print("\nEXTERNAL OPERATIONS")
    for expression in external_calls[:12]:
        print(" ", expression)

report_path = OUT / "step99_runtime_compatibility.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 99 COMPLETE")
print("=" * 72)

print("Source inspection: PASS")
print("Network capture started: NO")
print("Production files modified: NO")
print("Report:", report_path)
