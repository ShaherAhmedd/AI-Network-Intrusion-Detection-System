from pathlib import Path
from collections import Counter
import json

ROOT = Path.cwd()

SOURCE = (
    ROOT /
    "experiments/deep_learning/step119_live_payload_audit.json"
)

OUT = (
    ROOT /
    "experiments/deep_learning/step120_segment_pattern.json"
)

data = json.loads(
    SOURCE.read_text(encoding="utf-8")
)

packets = data["largest_packets"]

print("=" * 72)
print("STEP 120 - TCP SEGMENT AGGREGATION PATTERN")
print("=" * 72)

print("\nLargest recorded payloads:")
print("-" * 72)

results = []

for packet in packets:
    size = int(packet["payload_bytes"])

    multiplier = size / 1432
    exact = size % 1432 == 0

    print(
        f"{size:>7} bytes | "
        f"{multiplier:>6.2f} segments | "
        f"exact multiple: {exact}"
    )

    results.append({
        "payload_bytes": size,
        "segment_size": 1432,
        "segment_multiplier": multiplier,
        "exact_multiple": exact
    })

exact_count = sum(
    item["exact_multiple"]
    for item in results
)

print("\nPATTERN SUMMARY")
print("-" * 72)

print("Packets examined:", len(results))
print("Exact multiples of 1432:", exact_count)

if results:
    print(
        "Exact-multiple fraction:",
        f"{exact_count / len(results):.2%}"
    )

report = {
    "step": 120,
    "candidate_segment_size": 1432,
    "packets_examined": len(results),
    "exact_multiples": exact_count,
    "results": results,
    "production_modified": False,
    "network_settings_modified": False
}

OUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 120 COMPLETE")
print("Report:", OUT)
print("Production files modified: NO")
print("Network settings modified: NO")
