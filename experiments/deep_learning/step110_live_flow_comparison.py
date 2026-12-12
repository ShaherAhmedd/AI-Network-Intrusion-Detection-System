from pathlib import Path
from collections import Counter
import json
import statistics

ROOT = Path.cwd()
LOG = ROOT / "outputs/step108_live_optimized.jsonl"
OUT = ROOT / "experiments/deep_learning"

events = []

with LOG.open("r", encoding="utf-8") as file:
    for line in file:
        if line.strip():
            events.append(json.loads(line))

ml_events = [
    e for e in events
    if "prediction" in e
]

benign = [
    e for e in ml_events
    if e.get("prediction") == 0
]

attacks = [
    e for e in ml_events
    if e.get("prediction") == 1
]

def stats(values):
    if not values:
        return None

    values = sorted(values)

    return {
        "count": len(values),
        "minimum": min(values),
        "median": statistics.median(values),
        "maximum": max(values)
    }

def packet_counts(group):
    return [
        int(e["packets_processed"])
        for e in group
        if isinstance(e.get("packets_processed"), (int, float))
    ]

def probabilities(group):
    return [
        float(e["attack_probability"])
        for e in group
        if isinstance(e.get("attack_probability"), (int, float))
    ]

print("=" * 72)
print("STEP 110 - LIVE FLOW ANOMALY COMPARISON")
print("=" * 72)

print("\nML flows:", len(ml_events))
print("Benign:", len(benign))
print("Attack predictions:", len(attacks))

print("\nBENIGN FLOW STATISTICS")
print("Packet counts:", stats(packet_counts(benign)))
print("Attack probabilities:", stats(probabilities(benign)))

print("\nATTACK FLOW STATISTICS")
print("Packet counts:", stats(packet_counts(attacks)))
print("Attack probabilities:", stats(probabilities(attacks)))

print("\nTOP 10 FLOWS BY PACKET COUNT")
print("-" * 72)

ranked = sorted(
    ml_events,
    key=lambda e: e.get("packets_processed", 0),
    reverse=True
)

top_flows = []

for index, event in enumerate(ranked[:10], 1):
    safe = {
        "rank": index,
        "protocol": event.get("protocol"),
        "source_port": event.get("source_port"),
        "destination_port": event.get("destination_port"),
        "packets_processed": event.get("packets_processed"),
        "prediction": event.get("prediction"),
        "attack_probability": event.get("attack_probability"),
        "expiration_reason": event.get("expiration_reason")
    }

    top_flows.append(safe)

    print(
        f"{index:2d}. "
        f"Packets={safe['packets_processed']} | "
        f"Prediction={safe['prediction']} | "
        f"Probability={safe['attack_probability']} | "
        f"Protocol={safe['protocol']} | "
        f"Ports={safe['source_port']}->{safe['destination_port']} | "
        f"Reason={safe['expiration_reason']}"
    )

print("\nEXPIRATION REASONS BY CLASSIFICATION")
print("-" * 72)

for name, group in [
    ("BENIGN", benign),
    ("ATTACK", attacks)
]:
    reasons = Counter(
        e.get("expiration_reason", "UNKNOWN")
        for e in group
    )

    print(name, dict(reasons))

report = {
    "step": 110,
    "total_ml_flows": len(ml_events),
    "benign_flows": len(benign),
    "attack_predictions": len(attacks),
    "benign_packet_stats": stats(packet_counts(benign)),
    "attack_packet_stats": stats(packet_counts(attacks)),
    "benign_probability_stats": stats(probabilities(benign)),
    "attack_probability_stats": stats(probabilities(attacks)),
    "top_flows": top_flows,
    "production_modified": False
}

report_path = OUT / "step110_live_flow_comparison.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 110 COMPLETE")
print("=" * 72)

print("Production files modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
