from pathlib import Path
import csv

ROOT = Path("data_metadata")

files = sorted(ROOT.rglob("*.csv"))

required = [
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
    "Timestamp",
    "Label",
]

print("=" * 75)
print("STEP 201 - CICIDS2017 METADATA VERIFICATION")
print("=" * 75)

print("CSV files found:", len(files))

for file in files:
    print("\n" + "=" * 75)
    print("FILE:", file.name)
    print("=" * 75)

    with file.open(
        "r",
        encoding="utf-8-sig",
        errors="replace",
        newline=""
    ) as f:
        reader = csv.reader(f)
        columns = [c.strip() for c in next(reader)]

    print("Total columns:", len(columns))

    found = []
    missing = []

    normalized = {
        c.lower().replace(" ", "").replace("_", "")
        for c in columns
    }

    for name in required:
        key = name.lower().replace(" ", "").replace("_", "")

        if key in normalized:
            found.append(name)
        else:
            missing.append(name)

    print("Metadata found:", found)
    print("Metadata missing:", missing)

    print("\nFirst 12 columns:")
    for column in columns[:12]:
        print(" -", column)

    print("\nMetadata status:",
          "PASS" if not missing else "INCOMPLETE")

print("\n" + "=" * 75)
print("STEP 201 COMPLETE - READ ONLY")
print("=" * 75)
