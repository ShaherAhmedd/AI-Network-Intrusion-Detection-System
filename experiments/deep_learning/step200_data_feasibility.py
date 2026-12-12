from pathlib import Path
import pandas as pd

ROOT = Path.cwd()

print("=" * 70)
print("STEP 200 - CROSS-FLOW TRAINING DATA FEASIBILITY")
print("=" * 70)

for path in sorted((ROOT / "data").glob("*.parquet")):
    columns = list(pd.read_parquet(path).columns)

    interesting = [
        c for c in columns
        if any(term in c.lower() for term in (
            "ip", "port", "timestamp",
            "time stamp", "flow id", "label",
            "protocol"
        ))
    ]

    print("\nFILE:", path.name)
    print("Total columns:", len(columns))
    print("Potential metadata:", interesting)

print("\nAVAILABLE PCAP FILES")

for path in sorted((ROOT / "captures").glob("*.pcap")):
    print(
        path.name,
        "|",
        round(path.stat().st_size / 1024, 2),
        "KB"
    )

print("\nSTEP 200 COMPLETE - READ ONLY")
