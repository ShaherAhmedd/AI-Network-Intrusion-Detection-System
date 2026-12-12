from pathlib import Path
import json
import re

ROOT = Path.cwd()
SRC = ROOT / "src"
OUTPUT = ROOT / "experiments/deep_learning/step138_flow_grouping_audit.json"

PATTERNS = [
    r"class\s+\w*Flow\w*",
    r"def\s+get_flow_key",
    r"def\s+analyze_packet_flow",
    r"analyze_packet_flow\s*\(",
    r"get_flow_key\s*\(",
    r"sorted\s*\(",
    r"\.sort\s*\(",
    r"packet\.time",
    r"pkt\.time",
    r"flow_timeout",
    r"idle_timeout",
    r"timeout",
    r"self\.flows",
]

compiled = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in PATTERNS
]

print("=" * 76)
print("STEP 138 - FLOW GROUPING AND PACKET ORDERING AUDIT")
print("=" * 76)

results = {}

for path in sorted(SRC.rglob("*.py")):
    lines = path.read_text(
        encoding="utf-8-sig"
    ).splitlines()

    matches = [
        index
        for index, line in enumerate(lines)
        if any(pattern.search(line) for pattern in compiled)
    ]

    if not matches:
        continue

    relative = str(path.relative_to(ROOT))

    print("\n" + "=" * 76)
    print("FILE:", relative)
    print("=" * 76)

    selected = set()

    for index in matches:
        selected.update(
            range(
                max(0, index - 7),
                min(len(lines), index + 13)
            )
        )

    # Avoid overwhelming output from unrelated timeout references.
    selected = sorted(selected)

    if len(selected) > 500:
        print("Output limited to first 500 selected lines.")
        selected = selected[:500]

    previous = -2

    for index in selected:
        if index > previous + 1:
            print("...")

        print(f"{index + 1:5}: {lines[index]}")
        previous = index

    results[relative] = {
        "total_lines": len(lines),
        "matching_line_numbers": [
            index + 1 for index in matches
        ],
    }

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps({
        "step": 138,
        "files": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 138 COMPLETE")
print("Files with relevant matches:", len(results))
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
