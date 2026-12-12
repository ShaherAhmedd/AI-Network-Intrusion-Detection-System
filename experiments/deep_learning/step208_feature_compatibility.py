from pathlib import Path
import ast
import csv
import json
import re

ROOT = Path.cwd()
CSV_DIR = ROOT / "data_metadata" / "TrafficLabelling"
SRC_DIR = ROOT / "src"
SCHEMA = ROOT / "models" / "feature_schema.json"

print("=" * 85)
print("STEP 208 - BEHAVIORAL V3 FEATURE COMPATIBILITY AUDIT")
print("=" * 85)

# --------------------------------------------------
# 1. Inspect actual CICIDS2017 CSV columns
# --------------------------------------------------

csv_files = sorted(CSV_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError(
        f"No CICIDS2017 CSV files found in {CSV_DIR}"
    )

print("\n[1] CICIDS2017 CSV FEATURES")
print("-" * 85)

all_columns = set()

for path in csv_files:
    with path.open(
        "r",
        encoding="utf-8-sig",
        errors="replace",
        newline=""
    ) as f:
        reader = csv.reader(f)
        columns = [
            c.strip()
            for c in next(reader)
            if c.strip()
        ]

    all_columns.update(columns)

    print(f"\n{path.name}")
    print(f"Columns: {len(columns)}")

print("\nTOTAL UNIQUE CSV COLUMNS:", len(all_columns))

# --------------------------------------------------
# 2. Inspect Python source for extraction capabilities
# --------------------------------------------------

print("\n[2] LIVE EXTRACTION SOURCE FILES")
print("-" * 85)

keywords = [
    "pcap", "flow", "packet", "extract",
    "feature", "sniff", "scapy", "cic"
]

source_files = sorted(
    p for p in SRC_DIR.rglob("*.py")
    if any(k in p.name.lower() for k in keywords)
)

for path in source_files:
    print(path.relative_to(ROOT))

# --------------------------------------------------
# 3. Identify behavioral feature signals
# --------------------------------------------------

signals = {
    "source_ip": [
        r"src_ip", r"source_ip", r"srcip",
        r"\.src\b", r"source ip"
    ],
    "destination_ip": [
        r"dst_ip", r"destination_ip", r"dstip",
        r"\.dst\b", r"destination ip"
    ],
    "destination_port": [
        r"dst_port", r"destination_port",
        r"dport", r"destination port"
    ],
    "timestamp": [
        r"timestamp", r"start_time",
        r"first_seen", r"flow_start"
    ],
    "syn_flag": [
        r"syn", r"tcp_flags", r"flag_count"
    ],
    "ack_flag": [
        r"ack", r"tcp_flags", r"flag_count"
    ],
    "rst_flag": [
        r"rst", r"reset", r"tcp_flags"
    ],
    "forward_packets": [
        r"fwd.*packet", r"forward.*packet"
    ],
    "backward_packets": [
        r"bwd.*packet", r"backward.*packet"
    ],
    "forward_bytes": [
        r"fwd.*length", r"fwd.*byte",
        r"forward.*byte"
    ],
    "backward_bytes": [
        r"bwd.*length", r"bwd.*byte",
        r"backward.*byte"
    ],
    "flow_duration": [
        r"flow.duration", r"duration"
    ],
}

python_files = sorted(SRC_DIR.rglob("*.py"))

print("\n[3] POTENTIAL LIVE EXTRACTION SIGNALS")
print("-" * 85)

matches = {}

for signal, patterns in signals.items():
    found = []

    for path in python_files:
        text = path.read_text(
            encoding="utf-8-sig",
            errors="replace"
        )

        matched = [
            pattern
            for pattern in patterns
            if re.search(pattern, text, re.IGNORECASE)
        ]

        if matched:
            found.append({
                "file": str(path.relative_to(ROOT)),
                "patterns": matched
            })

    matches[signal] = found

    status = "REFERENCED" if found else "NOT FOUND"

    print(f"\n{signal}: {status}")

    for item in found[:5]:
        print("  ", item["file"])
        print("    ", ", ".join(item["patterns"]))

# --------------------------------------------------
# 4. Check dataset support for proposed V3 features
# --------------------------------------------------

print("\n[4] BEHAVIORAL V3 FEATURE CANDIDATES")
print("-" * 85)

normalized = {
    re.sub(r"[^a-z0-9]", "", c.lower()): c
    for c in all_columns
}

requirements = {
    "unique_destination_port_ratio": [
        "Destination Port", "Source IP"
    ],
    "unique_destination_ip_ratio": [
        "Destination IP", "Source IP"
    ],
    "syn_to_ack_ratio": [
        "SYN Flag Count", "ACK Flag Count"
    ],
    "backward_to_forward_packet_ratio": [
        "Total Fwd Packets", "Total Backward Packets"
    ],
    "mean_packets_per_flow": [
        "Total Fwd Packets", "Total Backward Packets"
    ],
    "mean_bytes_per_flow": [
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets"
    ],
}

candidate_results = {}

for feature, required in requirements.items():
    missing = []

    for column in required:
        key = re.sub(r"[^a-z0-9]", "", column.lower())

        if key not in normalized:
            missing.append(column)

    supported = len(missing) == 0

    candidate_results[feature] = {
        "csv_supported": supported,
        "missing_columns": missing
    }

    print(
        f"{feature:42} "
        f"{'CSV AVAILABLE' if supported else 'CSV MISSING'}"
    )

    if missing:
        print("  Missing:", ", ".join(missing))

# --------------------------------------------------
# 5. Inspect production feature schema
# --------------------------------------------------

print("\n[5] PRODUCTION FEATURE SCHEMA")
print("-" * 85)

if SCHEMA.exists():
    schema = json.loads(
        SCHEMA.read_text(encoding="utf-8")
    )

    if isinstance(schema, list):
        features = schema
    elif isinstance(schema, dict):
        features = next(
            (
                value for value in schema.values()
                if isinstance(value, list)
                and all(isinstance(x, str) for x in value)
            ),
            []
        )
    else:
        features = []

    print("Feature count:", len(features))
    print("First 15 features:", features[:15])
else:
    print("Schema file not found.")

# --------------------------------------------------
# 6. Final compatibility summary
# --------------------------------------------------

print("\n[6] SUMMARY")
print("-" * 85)

print("CICIDS2017 captures:", len(csv_files))
print("Live source files inspected:", len(python_files))
print(
    "Candidate features supported by CSV:",
    sum(
        x["csv_supported"]
        for x in candidate_results.values()
    ),
    "/",
    len(candidate_results)
)

print("\nIMPORTANT:")
print("Source-code keyword matches are only evidence of references.")
print("They do NOT prove the live pipeline exports those signals.")
print("Runtime feature compatibility must be verified before integration.")

print("\nSTEP 208 COMPLETE - READ ONLY")
