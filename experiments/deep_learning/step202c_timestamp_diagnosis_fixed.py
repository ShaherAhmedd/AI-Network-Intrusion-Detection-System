from pathlib import Path
import pandas as pd

root = Path("data_metadata")

matches = list(root.rglob(
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
))

if len(matches) != 1:
    raise RuntimeError(
        f"Expected exactly one WebAttacks CSV, found {len(matches)}: "
        f"{matches}"
    )

path = matches[0]

print("=" * 70)
print("STEP 202C - WEBATTACKS TIMESTAMP DIAGNOSIS")
print("=" * 70)
print("File:", path)

df = pd.read_csv(
    path,
    usecols=lambda c: c.strip() in {"Timestamp", "Label"},
    encoding="cp1252",
    low_memory=False
)

df.columns = df.columns.str.strip()

raw = df["Timestamp"].astype("string").str.strip()

print("\nTotal rows:", len(raw))
print("Missing raw timestamps:", int(raw.isna().sum()))

formats = {
    "Mixed / dayfirst=True": dict(
        format="mixed", dayfirst=True
    ),
    "Mixed / dayfirst=False": dict(
        format="mixed", dayfirst=False
    ),
}

for name, options in formats.items():
    parsed = pd.to_datetime(
        raw,
        errors="coerce",
        **options
    )

    print(
        f"{name:27s}",
        "Valid:", int(parsed.notna().sum()),
        "Invalid:", int(parsed.isna().sum())
    )

parsed = pd.to_datetime(
    raw,
    format="mixed",
    dayfirst=True,
    errors="coerce"
)

invalid = parsed.isna()

print("\nFIRST 10 VALID TIMESTAMPS")
for value in raw[~invalid].head(10):
    print(repr(value))

print("\nFIRST 20 INVALID TIMESTAMPS")
for value in raw[invalid].head(20):
    print(repr(value))

print("\nMOST COMMON INVALID VALUES")
print(raw[invalid].value_counts(dropna=False).head(10).to_string())

print("\nINVALID ROW LABEL DISTRIBUTION")
print(
    df.loc[invalid, "Label"]
    .astype("string")
    .str.strip()
    .value_counts(dropna=False)
    .head(15)
    .to_string()
)

print("\nSTEP 202C COMPLETE - READ ONLY")
