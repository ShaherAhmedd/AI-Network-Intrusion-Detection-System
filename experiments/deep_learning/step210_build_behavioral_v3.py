from pathlib import Path
import csv
import json
import re

import numpy as np
import pandas as pd

ROOT = Path.cwd()
SOURCE = ROOT / "data_metadata" / "TrafficLabelling"
BASE = ROOT / "experiments" / "deep_learning"
OUT = BASE / "behavioral_v3"
V2 = BASE / "behavioral_v2" / "behavioral_windows_60s.csv"

if OUT.exists():
    raise FileExistsError(
        f"Refusing to overwrite existing V3 directory: {OUT}"
    )

files = sorted(SOURCE.glob("*.csv"))

if len(files) != 8:
    raise RuntimeError(
        f"Expected 8 source CSV files, found {len(files)}"
    )

def normalize(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())

def resolve_columns(df):
    lookup = {normalize(c): c for c in df.columns}

    aliases = {
        "src_ip": ["Source IP"],
        "dst_ip": ["Destination IP"],
        "dst_port": ["Destination Port"],
        "timestamp": ["Timestamp"],
        "label": ["Label"],
        "fwd_packets": ["Total Fwd Packets"],
        "bwd_packets": ["Total Backward Packets", "Total Bwd Packets"],
        "fwd_bytes": [
            "Total Length of Fwd Packets",
            "Fwd Packets Length Total"
        ],
        "bwd_bytes": [
            "Total Length of Bwd Packets",
            "Bwd Packets Length Total"
        ],
        "duration": ["Flow Duration"],
        "syn": ["SYN Flag Count"],
        "ack": ["ACK Flag Count"],
        "rst": ["RST Flag Count"],
        "protocol": ["Protocol"],
    }

    resolved = {}

    for key, options in aliases.items():
        match = next(
            (lookup[normalize(x)] for x in options
             if normalize(x) in lookup),
            None
        )

        if match is None:
            raise KeyError(
                f"Missing required column {key}: {options}"
            )

        resolved[key] = match

    return resolved

def safe_ratio(numerator, denominator):
    return numerator / denominator.replace(0, np.nan)

all_windows = []
capture_stats = []

print("=" * 85)
print("STEP 210 - BEHAVIORAL V3 DATASET BUILDER")
print("=" * 85)

for file in files:
    print(f"\nProcessing: {file.name}", flush=True)

    try:
        df = pd.read_csv(
            file,
            encoding="utf-8-sig",
            low_memory=False
        )
    except UnicodeDecodeError:
        df = pd.read_csv(
            file,
            encoding="cp1252",
            low_memory=False
        )

    raw_rows = len(df)
    df = df.dropna(how="all").copy()

    cols = resolve_columns(df)

    data = pd.DataFrame()

    data["source_ip"] = df[cols["src_ip"]].astype("string")
    data["destination_ip"] = df[cols["dst_ip"]].astype("string")

    data["destination_port"] = pd.to_numeric(
        df[cols["dst_port"]], errors="coerce"
    )

    data["timestamp"] = pd.to_datetime(
        df[cols["timestamp"]],
        format="mixed",
        dayfirst=True,
        errors="coerce"
    )

    data["label"] = (
        df[cols["label"]]
        .astype("string")
        .str.strip()
        .str.upper()
        .ne("BENIGN")
        .astype("int8")
    )

    numeric = [
        "fwd_packets", "bwd_packets",
        "fwd_bytes", "bwd_bytes",
        "duration", "syn", "ack", "rst",
        "protocol"
    ]

    for name in numeric:
        data[name] = pd.to_numeric(
            df[cols[name]], errors="coerce"
        )

    data = data.dropna(
        subset=[
            "source_ip", "destination_ip",
            "destination_port", "timestamp"
        ]
    ).copy()

    for name in numeric:
        data[name] = (
            data[name]
            .replace([np.inf, -np.inf], np.nan)
            .fillna(0)
        )

    data["window_start"] = data["timestamp"].dt.floor("60s")

    data["tcp"] = (data["protocol"] == 6).astype("int8")

    group = data.groupby(
        ["source_ip", "window_start"],
        sort=False,
        observed=True
    )

    windows = group.agg(
        flow_count=("label", "size"),
        unique_destination_ips=("destination_ip", "nunique"),
        unique_destination_ports=("destination_port", "nunique"),
        total_fwd_packets=("fwd_packets", "sum"),
        total_bwd_packets=("bwd_packets", "sum"),
        total_fwd_bytes=("fwd_bytes", "sum"),
        total_bwd_bytes=("bwd_bytes", "sum"),
        mean_flow_duration=("duration", "mean"),
        tcp_flow_ratio=("tcp", "mean"),
        syn_sum=("syn", "sum"),
        ack_sum=("ack", "sum"),
        rst_sum=("rst", "sum"),
        attack_flow_count=("label", "sum"),
    ).reset_index()

    windows["label"] = (
        windows["attack_flow_count"] > 0
    ).astype("int8")

    windows["benign_flow_count"] = (
        windows["flow_count"] - windows["attack_flow_count"]
    )

    windows["attack_flow_fraction"] = (
        windows["attack_flow_count"] /
        windows["flow_count"].clip(lower=1)
    )

    # Preserve V2 feature definitions.
    windows["syn_flow_ratio"] = (
        windows["syn_sum"] /
        windows["flow_count"].clip(lower=1)
    )

    windows["rst_flow_ratio"] = (
        windows["rst_sum"] /
        windows["flow_count"].clip(lower=1)
    )

    windows["flows_per_second"] = (
        windows["flow_count"] / 60.0
    )

    # New V3 features.
    windows["unique_destination_port_ratio"] = (
        windows["unique_destination_ports"] /
        windows["flow_count"].clip(lower=1)
    )

    windows["unique_destination_ip_ratio"] = (
        windows["unique_destination_ips"] /
        windows["flow_count"].clip(lower=1)
    )

    windows["syn_to_ack_ratio"] = (
        windows["syn_sum"] /
        windows["ack_sum"].clip(lower=1)
    )

    windows["backward_to_forward_packet_ratio"] = (
        windows["total_bwd_packets"] /
        windows["total_fwd_packets"].clip(lower=1)
    )

    windows["mean_packets_per_flow"] = (
        (
            windows["total_fwd_packets"] +
            windows["total_bwd_packets"]
        ) / windows["flow_count"].clip(lower=1)
    )

    windows["mean_bytes_per_flow"] = (
        (
            windows["total_fwd_bytes"] +
            windows["total_bwd_bytes"]
        ) / windows["flow_count"].clip(lower=1)
    )

    windows["capture"] = file.stem

    mixed = (
        (windows["attack_flow_count"] > 0) &
        (windows["benign_flow_count"] > 0)
    )

    capture_stats.append({
        "capture": file.stem,
        "raw_rows": raw_rows,
        "valid_flows": len(data),
        "windows": len(windows),
        "attack_windows": int(windows["label"].sum()),
        "mixed_windows": int(mixed.sum())
    })

    all_windows.append(windows)

    print(
        f"  Flows: {len(data):,} | "
        f"Windows: {len(windows):,} | "
        f"Attack: {windows['label'].sum():,} | "
        f"Mixed: {mixed.sum():,}"
    )

dataset = pd.concat(all_windows, ignore_index=True)

features = [
    "flow_count",
    "unique_destination_ips",
    "unique_destination_ports",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "mean_flow_duration",
    "tcp_flow_ratio",
    "syn_flow_ratio",
    "rst_flow_ratio",
    "flows_per_second",
    "unique_destination_port_ratio",
    "unique_destination_ip_ratio",
    "syn_to_ack_ratio",
    "backward_to_forward_packet_ratio",
    "mean_packets_per_flow",
    "mean_bytes_per_flow",
]

if len(features) != 18:
    raise AssertionError("Expected exactly 18 features")

values = dataset[features].to_numpy(dtype=np.float64)

if not np.isfinite(values).all():
    raise RuntimeError("V3 contains NaN or Infinity")

comparison = {}

if V2.exists():
    old = pd.read_csv(
        V2,
        usecols=["capture", "label"]
    )

    old_counts = old.groupby("capture").agg(
        windows=("label", "size"),
        attacks=("label", "sum")
    )

    new_counts = dataset.groupby("capture").agg(
        windows=("label", "size"),
        attacks=("label", "sum")
    )

    comparison = {
        "v2_windows": int(len(old)),
        "v3_windows": int(len(dataset)),
        "v2_attacks": int(old["label"].sum()),
        "v3_attacks": int(dataset["label"].sum()),
        "per_capture_equal": bool(old_counts.equals(new_counts))
    }

    print("\nV2 vs V3:")
    print(json.dumps(comparison, indent=2))

    if not comparison["per_capture_equal"]:
        raise RuntimeError(
            "V3 window counts differ from V2. "
            "Investigate before saving."
        )

metadata = {
    "version": "behavioral_v3",
    "window_seconds": 60,
    "feature_count": len(features),
    "features": features,
    "diagnostic_only": [
        "source_ip",
        "window_start",
        "attack_flow_count",
        "benign_flow_count",
        "attack_flow_fraction",
        "capture"
    ],
    "capture_stats": capture_stats,
    "v2_comparison": comparison,
}

OUT.mkdir(parents=True, exist_ok=False)

dataset.to_csv(
    OUT / "behavioral_windows_60s.csv",
    index=False
)

(OUT / "metadata.json").write_text(
    json.dumps(metadata, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 85)
print("STEP 210 COMPLETE")
print("=" * 85)
print("Total windows:", len(dataset))
print("Attack windows:", int(dataset["label"].sum()))
print("Features:", len(features))
print("Saved to:", OUT)
print("Production models unchanged.")
