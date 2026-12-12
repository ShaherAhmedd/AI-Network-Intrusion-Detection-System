from pathlib import Path
import json

ROOT = Path.cwd()

LOG = ROOT / "outputs/step108_live_optimized.jsonl"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

if not LOG.exists():
    raise FileNotFoundError(LOG)

events = []

with LOG.open("r", encoding="utf-8") as file:
    for line_number, line in enumerate(file, 1):
        if not line.strip():
            continue

        event = json.loads(line)

        if not isinstance(event, dict):
            raise RuntimeError(
                f"Unexpected event structure at line {line_number}"
            )

        events.append(event)

attacks = [
    event for event in events
    if event.get("prediction") == 1
    or event.get("classification") == "ATTACK"
]

print("=" * 72)
print("STEP 109 - LIVE ATTACK PREDICTION DIAGNOSTIC")
print("=" * 72)

print("\nTotal events:", len(events))
print("Attack predictions:", len(attacks))

safe_fields = [
    "timestamp",
    "protocol",
    "source_port",
    "destination_port",
    "classification",
    "prediction",
    "attack_probability",
    "packets_processed",
    "model",
    "expiration_reason"
]

safe_results = []

for index, event in enumerate(attacks, 1):
    print(f"\nATTACK PREDICTION #{index}")
    print("-" * 72)

    safe_event = {
        field: event.get(field)
        for field in safe_fields
        if field in event
    }

    for key, value in safe_event.items():
        print(f"{key}: {value}")

    safe_results.append(safe_event)

report = {
    "step": 109,
    "total_events": len(events),
    "attack_predictions": len(attacks),
    "attack_details": safe_results,
    "addresses_redacted": True,
    "production_modified": False
}

report_path = OUT / "step109_live_attack_diagnostic.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 109 COMPLETE")
print("=" * 72)

print("Production source modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
