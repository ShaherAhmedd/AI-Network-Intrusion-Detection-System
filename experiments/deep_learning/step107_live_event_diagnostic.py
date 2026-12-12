from pathlib import Path
from collections import Counter
import json
import statistics

ROOT = Path.cwd()

LOG = ROOT / "outputs/step106_live_baseline.jsonl"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

print("=" * 72)
print("STEP 107 - LIVE EVENT SCHEMA DIAGNOSTIC")
print("=" * 72)

if not LOG.exists():
    raise FileNotFoundError(LOG)

events = []

with LOG.open("r", encoding="utf-8") as file:
    for line_number, line in enumerate(file, 1):
        if not line.strip():
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Invalid JSON at line {line_number}: {exc}"
            )

        events.append(event)

print("\nTotal events:", len(events))

if not events:
    raise RuntimeError("No events found.")

print("\nFIRST EVENT STRUCTURE")
print("-" * 72)

first = events[0]

if not isinstance(first, dict):
    raise RuntimeError(
        "Expected JSON objects, found another structure."
    )

for key, value in first.items():
    if isinstance(value, dict):
        print(f"{key}: nested object")
        print("  Nested keys:", list(value.keys()))
    elif isinstance(value, list):
        print(f"{key}: list ({len(value)} items)")
    elif any(
        word in key.lower()
        for word in ("ip", "address", "host", "payload")
    ):
        print(f"{key}: <redacted>")
    else:
        print(f"{key}: {str(value)[:150]}")

print("\nEVENT FIELD FREQUENCIES")
print("-" * 72)

field_counts = Counter()

for event in events:
    if isinstance(event, dict):
        field_counts.update(event.keys())

for key, count in field_counts.most_common():
    print(f"{key}: {count}/{len(events)}")

print("\nCLASSIFICATION FIELDS")
print("-" * 72)

candidate_fields = [
    "event_type",
    "attack_type",
    "classification",
    "detection_method",
    "prediction",
    "label",
    "is_attack",
    "severity",
    "type"
]

distributions = {}

for field in candidate_fields:
    values = Counter()

    for event in events:
        if not isinstance(event, dict):
            continue

        if field in event:
            value = event[field]

            if isinstance(value, (str, int, float, bool)):
                values[str(value)] += 1

    if values:
        distributions[field] = dict(values)
        print(f"{field}: {dict(values)}")

print("\nNUMERIC CONFIDENCE FIELDS")
print("-" * 72)

confidence_fields = [
    "confidence",
    "probability",
    "attack_probability",
    "score"
]

confidence_stats = {}

for field in confidence_fields:
    values = [
        float(event[field])
        for event in events
        if isinstance(event, dict)
        and isinstance(event.get(field), (int, float))
        and not isinstance(event.get(field), bool)
    ]

    if values:
        confidence_stats[field] = {
            "count": len(values),
            "minimum": min(values),
            "median": statistics.median(values),
            "maximum": max(values)
        }

        print(field, confidence_stats[field])

report = {
    "step": 107,
    "total_events": len(events),
    "first_event_keys": list(first.keys()),
    "field_counts": dict(field_counts),
    "classifications": distributions,
    "confidence_stats": confidence_stats,
    "production_modified": False
}

report_path = OUT / "step107_live_event_diagnostic.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 107 COMPLETE")
print("=" * 72)

print("Event log modified: NO")
print("Production source modified: NO")
print("Report:", report_path)
