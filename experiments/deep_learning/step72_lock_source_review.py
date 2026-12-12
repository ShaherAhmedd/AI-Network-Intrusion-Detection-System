import ast
from pathlib import Path

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
OUTPUT = (
    ROOT
    / "experiments/deep_learning/step72_lock_source_review.txt"
)

source = SOURCE.read_text(encoding="utf-8-sig")
lines = source.splitlines()
tree = ast.parse(source)

sections = []

for node in ast.walk(tree):
    if not isinstance(
        node,
        (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        continue

    if node.name not in {
        "__init__",
        "process_packet",
        "check_expired_flows",
        "_expiration_loop",
        "start",
        "stop",
        "get_results",
        "analyze_packet_flow",
    }:
        continue

    start = node.lineno
    end = node.end_lineno

    snippet = "\n".join(
        f"{i:04d}: {lines[i - 1]}"
        for i in range(start, end + 1)
    )

    sections.append(
        f"\n{'=' * 72}\n"
        f"METHOD: {node.name} ({start}-{end})\n"
        f"{'=' * 72}\n"
        f"{snippet}\n"
    )

# Include class boundaries so we can identify
# which methods belong to each component.
classes = [
    f"{node.name}: lines {node.lineno}-{node.end_lineno}"
    for node in tree.body
    if isinstance(node, ast.ClassDef)
]

report = (
    "STEP 72 - LIVE DETECTION LOCK REVIEW\n\n"
    + "CLASSES\n"
    + "\n".join(classes)
    + "\n\nMETHODS\n"
    + "\n".join(sections)
)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(report, encoding="utf-8")

print("=" * 72)
print("STEP 72 - LOCK SOURCE REVIEW")
print("=" * 72)
print("Methods extracted:", len(sections))
print("Output:", OUTPUT)
print("Production source unchanged.")
print("\n" + report)
