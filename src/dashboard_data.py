
import json
from pathlib import Path

import pandas as pd


def get_dashboard_data(log_path):
    """
    Load AI detection events for the Streamlit dashboard.
    """

    log_path = Path(log_path)

    if log_path.exists():
        with open(log_path, "r", encoding="utf-8") as file:
            events = json.load(file)
    else:
        events = []

    columns = [
        "timestamp",
        "source_ip",
        "source_port",
        "destination_ip",
        "destination_port",
        "protocol",
        "classification",
        "prediction",
        "attack_probability",
        "packets_processed",
        "model",
        "expiration_reason"
    ]

    if not events:
        return {
            "events": pd.DataFrame(columns=columns),
            "summary": {
                "total_flows": 0,
                "benign_flows": 0,
                "attack_flows": 0,
                "average_attack_probability": 0.0
            },
            "protocol_distribution": {}
        }

    df = pd.DataFrame(events)

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True
    )

    df = df.sort_values(
        "timestamp",
        ascending=False
    ).reset_index(drop=True)

    summary = {
        "total_flows": len(df),
        "benign_flows": int((df["prediction"] == 0).sum()),
        "attack_flows": int((df["prediction"] == 1).sum()),
        "average_attack_probability": float(
            df["attack_probability"].mean()
        )
    }

    protocol_distribution = (
        df["protocol"].value_counts().to_dict()
    )

    return {
        "events": df,
        "summary": summary,
        "protocol_distribution": protocol_distribution
    }
