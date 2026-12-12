from pathlib import Path
import pandas as pd

data_dir = Path("DATA")
files = sorted(data_dir.glob("*.parquet"))

print("=" * 70)
print("STEP 53 - ATTACK CATEGORY INVENTORY")
print("=" * 70)

total = 0

for file in files:
    df = pd.read_parquet(file, columns=["Label"])

    counts = df["Label"].value_counts(dropna=False)

    print(f"\nFILE: {file.name}")
    print(f"ROWS: {len(df):,}")
    print(counts.to_string())

    total += len(df)

print("\n" + "=" * 70)
print("TOTAL ORIGINAL RECORDS:", f"{total:,}")
print("=" * 70)
