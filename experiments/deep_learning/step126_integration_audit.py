from pathlib import Path
import ast

ROOT = Path.cwd()
FILES = [
    ROOT / "src" / "feature_extraction.py",
    ROOT / "src" / "live_detection.py",
]

KEYWORDS = (
    "packet_to_tracker_input",
    "BinaryFlagCompatibilityTracker",
    "analyze_packet_flow",
    "transport.payload",
    "tcp.payload",
    "payload_length",
    "packet_length",
    "len(bytes(",
)

print("=" * 72)
print("STEP 126 - PRODUCTION PAYLOAD INTEGRATION AUDIT")
print("=" * 72)

for path in FILES:
    print(f"\nFILE: {path.relative_to(ROOT)}")
    print("-" * 72)

    if not path.exists():
        print("FILE NOT FOUND")
        continue

    source = path.read_text(encoding="utf-8-sig")
    lines = source.splitlines()

    try:
        tree = ast.parse(source)
        print("Python syntax: VALID")
    except SyntaxError as exc:
        print(f"Python syntax: INVALID ({exc})")
        continue

    functions = []

    for node in ast.walk(tree):
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            if any(
                word in node.name.lower()
                for word in ("packet", "flow", "tracker")
            ):
                functions.append(
                    (node.lineno, node.name)
                )

    print("\nRelevant functions:")
    for lineno, name in sorted(functions):
        print(f"  Line {lineno}: {name}")

    matched = set()

    for index, line in enumerate(lines):
        if any(word in line for word in KEYWORDS):
            matched.add(index)

    print("\nRelevant source contexts:")

    displayed = set()

    for index in sorted(matched):
        start = max(0, index - 5)
        end = min(len(lines), index + 7)

        if all(i in displayed for i in range(start, end)):
            continue

        print(f"\n--- Lines {start + 1}-{end} ---")

        for i in range(start, end):
            if i not in displayed:
                print(f"{i + 1:4}: {lines[i]}")
                displayed.add(i)

print("\nSTEP 126 COMPLETE")
print("Production files modified: NO")
print("Network settings modified: NO")
