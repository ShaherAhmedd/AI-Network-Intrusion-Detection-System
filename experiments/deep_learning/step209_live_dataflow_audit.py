from pathlib import Path
import ast
import re

ROOT = Path.cwd()
FILES = [
    "src/feature_extraction.py",
    "src/live_detection.py",
    "src/pcap_detection.py",
    "src/behavioral_detection.py",
]

TERMS = {
    "Network identity": [
        r"src_ip", r"dst_ip", r"src_port", r"dst_port",
        r"source_ip", r"destination_ip", r"destination_port",
    ],
    "Time and windows": [
        r"timestamp", r"start_time", r"first_seen",
        r"window", r"duration",
    ],
    "TCP flags": [
        r"syn", r"ack", r"rst", r"tcp_flags",
    ],
    "Packet statistics": [
        r"fwd", r"bwd", r"forward", r"backward",
        r"packet_count", r"byte_count",
    ],
    "Pipeline connections": [
        r"extract", r"process", r"detect",
        r"behavior", r"feature", r"predict",
    ],
}

print("=" * 85)
print("STEP 209 - LIVE FEATURE EXTRACTION DATA FLOW")
print("=" * 85)

for relative in FILES:
    path = ROOT / relative

    print("\n" + "=" * 85)
    print("FILE:", relative)
    print("=" * 85)

    if not path.exists():
        print("FILE NOT FOUND")
        continue

    source = path.read_text(
        encoding="utf-8-sig",
        errors="replace"
    )

    lines = source.splitlines()

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        print("SYNTAX ERROR:", exc)
        continue

    print("\n[1] FUNCTIONS / CLASSES")

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            print(f"  Function: {node.name} (line {node.lineno})")
        elif isinstance(node, ast.ClassDef):
            print(f"  Class: {node.name} (line {node.lineno})")

    print("\n[2] FEATURE SIGNAL REFERENCES")

    for category, patterns in TERMS.items():
        matches = []

        for number, line in enumerate(lines, 1):
            if any(
                re.search(pattern, line, re.IGNORECASE)
                for pattern in patterns
            ):
                matches.append((number, line.strip()))

        print(f"\n  {category}: {len(matches)} matching lines")

        for number, line in matches[:18]:
            print(f"    L{number}: {line[:150]}")

        if len(matches) > 18:
            print(f"    ... {len(matches) - 18} additional lines")

    print("\n[3] IMPORTS")

    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                print(" ", item.name)

        elif isinstance(node, ast.ImportFrom):
            print(
                " ",
                node.module,
                "->",
                ", ".join(item.name for item in node.names)
            )

print("\n" + "=" * 85)
print("STEP 209 COMPLETE - READ ONLY")
print("No datasets, models, or production files modified.")
