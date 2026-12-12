from pathlib import Path
import json
import numpy as np
import pandas as pd

ROOT = Path.cwd()
INPUT = ROOT / "data_metadata"
OUTPUT = ROOT / "experiments" / "deep_learning" / "behavioral_v2"
OUTPUT.mkdir(parents=True, exist_ok=True)

WINDOW_SECONDS = 60

required = [
    "Source IP",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "SYN Flag Count",
    "RST Flag Count",
    "Label",
]

feature_names = [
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
]

files = sorted(INPUT.rglob("*.csv"))
assert len(files) == 8, f"Expected 8 CSVs, got {len(files)}"

all_windows = []

print("=" * 70)
print("STEP 202 - CROSS-FLOW BEHAVIORAL DATASET")
print("=" * 70)

for file in files:
    print("\nProcessing:", file.name, flush=True)

    # Load only the columns needed for behavioral learning.
    try:
        df = pd.read_csv(
            file,
            usecols=lambda c: c.strip() in required,
            low_memory=False,
            encoding="utf-8-sig",
        )
        used_encoding = "utf-8-sig"

    except UnicodeDecodeError:
        print(
            "UTF-8 decoding failed; retrying with cp1252.",
            flush=True
        )
        df = pd.read_csv(
            file,
            usecols=lambda c: c.strip() in required,
            low_memory=False,
            encoding="cp1252",
        )
        used_encoding = "cp1252"

    print("Encoding:", used_encoding)

    df.columns = df.columns.str.strip()

    missing = sorted(set(required) - set(df.columns))
    if missing:
        raise ValueError(f"{file.name} missing columns: {missing}")

    original_count = len(df)

    # Remove CSV records where every selected field is empty.
    # These are empty records, not valid network flows.
    empty_rows = int(df.isna().all(axis=1).sum())
    df = df.dropna(how="all").copy()

    print("Empty CSV records excluded:", empty_rows)
    print("Actual data records:", len(df))

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"].astype("string").str.strip(),
        format="mixed",
        dayfirst=True,
        errors="coerce",
    )

    invalid_dates = int(df["Timestamp"].isna().sum())

    if invalid_dates > original_count * 0.01:
        raise ValueError(
            f"Too many invalid timestamps in {file.name}: "
            f"{invalid_dates}/{original_count}"
        )

    df = df.dropna(subset=["Timestamp", "Source IP"])

    numeric_columns = [
        "Destination Port",
        "Protocol",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "SYN Flag Count",
        "RST Flag Count",
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(df[col], errors="coerce")
        df[col] = df[col].replace([np.inf, -np.inf], np.nan)
        df[col] = df[col].fillna(0)
        df[col] = df[col].clip(lower=0)

    df["Source IP"] = df["Source IP"].astype(str)
    df["Destination IP"] = df["Destination IP"].astype(str)

    labels = df["Label"].astype(str).str.strip().str.upper()
    df["is_attack"] = (labels != "BENIGN").astype(np.int8)

    df["is_tcp"] = (df["Protocol"] == 6).astype(np.int8)
    df["has_syn"] = (df["SYN Flag Count"] > 0).astype(np.int8)
    df["has_rst"] = (df["RST Flag Count"] > 0).astype(np.int8)

    # Non-overlapping 60-second windows, separated by capture.
    df["window_start"] = df["Timestamp"].dt.floor("60s")

    grouped = df.groupby(
        ["Source IP", "window_start"],
        sort=False,
        dropna=True,
    ).agg(
        flow_count=("is_attack", "size"),
        unique_destination_ips=("Destination IP", "nunique"),
        unique_destination_ports=("Destination Port", "nunique"),
        total_fwd_packets=("Total Fwd Packets", "sum"),
        total_bwd_packets=("Total Backward Packets", "sum"),
        total_fwd_bytes=("Total Length of Fwd Packets", "sum"),
        total_bwd_bytes=("Total Length of Bwd Packets", "sum"),
        mean_flow_duration=("Flow Duration", "mean"),
        tcp_flow_ratio=("is_tcp", "mean"),
        syn_flow_ratio=("has_syn", "mean"),
        rst_flow_ratio=("has_rst", "mean"),
        attack_flows=("is_attack", "sum"),
    ).reset_index()

    grouped["flows_per_second"] = (
        grouped["flow_count"] / WINDOW_SECONDS
    )

    grouped["label"] = (
        grouped["attack_flows"] > 0
    ).astype(np.int8)

    grouped["capture"] = file.stem

    mixed = int((
        (grouped["attack_flows"] > 0) &
        (grouped["attack_flows"] < grouped["flow_count"])
    ).sum())

    # IPs, timestamps, and attack counts are not model inputs.
    output = grouped[["capture"] + feature_names + ["label"]].copy()
    all_windows.append(output)

    print("Raw flows:", f"{original_count:,}")
    print("Invalid timestamps:", invalid_dates)
    print("Behavior windows:", f"{len(output):,}")
    print("Attack windows:", int(output["label"].sum()))
    print("Mixed-label windows:", mixed, flush=True)

    del df, grouped, output

dataset = pd.concat(all_windows, ignore_index=True)

assert list(dataset.columns) == (
    ["capture"] + feature_names + ["label"]
)
assert dataset[feature_names].notna().all().all()
assert np.isfinite(
    dataset[feature_names].to_numpy(dtype=np.float64)
).all()

out_file = OUTPUT / "behavioral_windows_60s.csv"

if out_file.exists():
    raise FileExistsError(
        "Output already exists; refusing to overwrite."
    )

dataset.to_csv(out_file, index=False)

metadata = {
    "window_seconds": WINDOW_SECONDS,
    "grouping": "capture + source_ip + fixed_time_window",
    "label_definition": "1 if any attack flow exists in window",
    "features": feature_names,
    "total_windows": int(len(dataset)),
    "benign_windows": int((dataset["label"] == 0).sum()),
    "attack_windows": int((dataset["label"] == 1).sum()),
    "captures": dataset.groupby("capture")["label"].agg(
        ["count", "sum"]
    ).reset_index().to_dict(orient="records"),
    "status": "experimental_dataset_not_yet_validated",
}

(OUTPUT / "metadata.json").write_text(
    json.dumps(metadata, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 70)
print("STEP 202 COMPLETE")
print("=" * 70)
print("Total behavioral windows:", len(dataset))
print("BENIGN windows:", metadata["benign_windows"])
print("ATTACK windows:", metadata["attack_windows"])
print("Features:", len(feature_names))
print("\nWINDOW DISTRIBUTION BY CAPTURE")

print(
    dataset.groupby("capture")["label"]
    .agg(["count", "sum"])
    .rename(columns={"count": "windows", "sum": "attacks"})
    .to_string()
)

print("\nSaved:", out_file)
print("No existing models or datasets modified.")
