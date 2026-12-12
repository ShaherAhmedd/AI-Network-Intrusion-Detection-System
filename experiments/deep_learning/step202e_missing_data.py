from pathlib import Path
import csv
from collections import Counter

matches = list(
    Path("data_metadata").rglob(
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
    )
)

if len(matches) != 1:
    raise RuntimeError("WebAttacks CSV not found uniquely.")

path = matches[0]

print("=" * 70)
print("STEP 202E - MISSING DATA INVESTIGATION")
print("=" * 70)

missing = 0
complete = 0
missing_patterns = Counter()
first_missing = None

with path.open("r", encoding="cp1252", newline="") as f:
    reader = csv.DictReader(f)
    reader.fieldnames = [
        name.strip() for name in reader.fieldnames
    ]

    for index, row in enumerate(reader, start=1):
        timestamp = (row.get("Timestamp") or "").strip()
        label = (row.get("Label") or "").strip()
        source = (row.get("Source IP") or "").strip()

        if not timestamp or not label:
            missing += 1

            pattern = (
                bool(timestamp),
                bool(label),
                bool(source),
            )
            missing_patterns[pattern] += 1

            if first_missing is None:
                first_missing = (index, row.copy())
        else:
            complete += 1

print("Complete records:", complete)
print("Records missing timestamp or label:", missing)

print("\nMISSING PATTERNS")
for pattern, count in missing_patterns.items():
    print(
        "Timestamp present:", pattern[0],
        "| Label present:", pattern[1],
        "| Source IP present:", pattern[2],
        "| Count:", count
    )

if first_missing:
    index, row = first_missing
    print("\nFIRST INCOMPLETE RECORD:", index)
    print("First 12 fields:")
    for key, value in list(row.items())[:12]:
        print(repr(key), "=", repr(value))

    print("\nLast 5 fields:")
    for key, value in list(row.items())[-5:]:
        print(repr(key), "=", repr(value))

print("\nSTEP 202E COMPLETE - READ ONLY")
