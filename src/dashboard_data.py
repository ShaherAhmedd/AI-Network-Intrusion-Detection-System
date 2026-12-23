import json
from pathlib import Path

import pandas as pd


def get_dashboard_data(log_path):
    """Load ML, behavioral, prevention, and firewall events."""

    path = Path(log_path)

    if not path.exists():
        raw_events = []
    else:
        try:
            raw_events = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw_events = []

    if not isinstance(raw_events, list):
        raw_events = []

    raw_events = [e for e in raw_events if isinstance(e, dict)]

    events = pd.DataFrame(raw_events)

    if events.empty:
        events = pd.DataFrame(columns=[
            "timestamp", "event_type", "classification",
            "prediction", "source_ip", "destination_ip",
            "attack_probability", "protocol"
        ])

    if "event_type" not in events.columns:
        events["event_type"] = "ML"
    else:
        events["event_type"] = events["event_type"].fillna("ML")

    if "timestamp" in events.columns:
        events["timestamp"] = pd.to_datetime(
            events["timestamp"], utc=True, errors="coerce"
        )
        events = events.sort_values(
            "timestamp", ascending=False
        ).reset_index(drop=True)

    ml = events[events["event_type"] == "ML"].copy()
    behavioral = events[events["event_type"] == "BEHAVIORAL"].copy()
    prevention = events[events["event_type"] == "PREVENTION"].copy()
    firewall = events[events["event_type"] == "FIREWALL"].copy()

    if "classification" not in ml.columns:
        ml["classification"] = None

    if "prediction" not in ml.columns:
        ml["prediction"] = None

    classifications = ml["classification"].astype(str).str.upper()
    predictions = ml["prediction"].astype(str).str.upper()

    benign_mask = (
        classifications.eq("BENIGN")
        | predictions.isin(["0", "0.0", "BENIGN"])
    )
    attack_mask = (
        classifications.eq("ATTACK")
        | predictions.isin(["1", "1.0", "ATTACK"])
    )

    if "attack_probability" in ml.columns:
        probabilities = pd.to_numeric(
            ml["attack_probability"], errors="coerce"
        )
        avg_probability = float(
            probabilities.mean()
        ) if probabilities.notna().any() else 0.0
    else:
        avg_probability = 0.0

    actual_blocks = 0
    if not firewall.empty and "enforced" in firewall.columns:
        actual_blocks = int(
            firewall["enforced"].fillna(False)
            .astype(str).str.lower().eq("true").sum()
        )

    summary = {
        "total_events": len(events),
        "total_flows": len(ml),
        "benign_flows": int(benign_mask.sum()),
        "attack_flows": int(attack_mask.sum()),
        "behavioral_alerts": len(behavioral),
        "prevention_events": len(prevention),
        "firewall_events": len(firewall),
        "actual_blocks": actual_blocks,
        "average_attack_probability": avg_probability,
    }

    if "protocol" in ml.columns:
        protocol_distribution = (
            ml["protocol"].dropna().value_counts().to_dict()
        )
    else:
        protocol_distribution = {}

    event_distribution = (
        events["event_type"].value_counts().to_dict()
    )

    return {
        "events": events,
        "ml_events": ml,
        "behavioral_events": behavioral,
        "prevention_events": prevention,
        "firewall_events": firewall,
        "summary": summary,
        "protocol_distribution": protocol_distribution,
        "event_distribution": event_distribution,
    }
