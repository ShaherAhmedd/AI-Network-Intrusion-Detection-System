from pathlib import Path
import json

ROOT = Path.cwd()

FILES = [
    ROOT / "src/feature_extraction.py",
    ROOT / "src/live_detection.py",
]

OUTPUT = (
    ROOT
    / "experiments/deep_learning"
    / "step137_direction_header_source_audit.json"
)

TERMS = [
    "class BinaryFlagCompatibilityTracker",
    "def update(",
    "def get_features(",
    "def packet_to_tracker_input_v2(",
    "def analyze_packet_flow(",
    "direction=",
    "direction =",
    "Forward",
    "Backward",
    "Fwd Header Length",
    "Bwd Header Length",
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes",
    "header_length",
    "tcp_window_size",
]

results = {}

print("=" * 76)
print("STEP 137 - DIRECTION AND HEADER SOURCE AUDIT")
print("=" * 76)

for path in FILES:
    print("\nFILE:", path.relative_to(ROOT))
    print("-" * 76)

    if not path.exists():
        print("FILE NOT FOUND")
        continue

    lines = path.read_text(
        encoding="utf-8-sig"
    ).splitlines()

    matches = []

    for index, line in enumerate(lines):
        if any(term in line for term in TERMS):
            matches.append(index)

    selected = set()

    for index in matches:
        start = max(0, index - 5)
        end = min(len(lines), index + 9)

        selected.update(range(start, end))

    if len(selected) > 650:
        print(
            "Large number of matches; "
            "showing first 650 selected lines."
        )
        selected = set(sorted(selected)[:650])

    previous = -2

    for index in sorted(selected):
        if index > previous + 1:
            print("...")

        print(f"{index + 1:5}: {lines[index]}")
        previous = index

    results[str(path.relative_to(ROOT))] = {
        "total_lines": len(lines),
        "matching_lines": [
            index + 1 for index in matches
        ],
    }

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps({
        "step": 137,
        "source_audit": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 137 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
