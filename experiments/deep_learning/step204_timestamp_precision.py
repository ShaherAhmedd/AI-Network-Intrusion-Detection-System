from pathlib import Path
import pandas as pd

root = Path("data_metadata")
files = sorted(root.rglob("*.csv"))

print("=" * 75)
print("STEP 204 - TIMESTAMP PRECISION VERIFICATION")
print("=" * 75)

for path in files:
    try:
        df = pd.read_csv(
            path,
            usecols=lambda c: c.strip() == "Timestamp",
            encoding="utf-8-sig",
            low_memory=False
        )
    except UnicodeDecodeError:
        df = pd.read_csv(
            path,
            usecols=lambda c: c.strip() == "Timestamp",
            encoding="cp1252",
            low_memory=False
        )

    df.columns = df.columns.str.strip()

    raw = df["Timestamp"].dropna().astype(str).str.strip()
    raw = raw[raw.ne("")]

    parsed = pd.to_datetime(
        raw,
        format="mixed",
        dayfirst=True,
        errors="coerce"
    ).dropna()

    with_seconds = int((parsed.dt.second != 0).sum())
    total = len(parsed)

    print(f"\n{path.name}")
    print("Valid timestamps:", f"{total:,}")
    print("Nonzero seconds:", f"{with_seconds:,}")
    print("Percentage:", f"{100 * with_seconds / total:.4f}%" if total else "N/A")
    print("Examples:", raw.head(3).tolist())

print("\nSTEP 204 COMPLETE - READ ONLY")
