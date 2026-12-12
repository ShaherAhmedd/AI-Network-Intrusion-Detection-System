from pathlib import Path
import csv
from collections import Counter

root = Path("data_metadata")

matches = list(root.rglob(
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
))

if len(matches) != 1:
    raise RuntimeError(f"Expected one file, found {len(matches)}")

path = matches[0]

print("=" * 70)
print("STEP 202D - RAW CSV STRUCTURE DIAGNOSIS")
print("=" * 70)
print("File:", path)

counts = Counter()
examples = {}
total = 0

with path.open(
    "r",
    encoding="cp1252",
    newline=""
) as f:

    reader = csv.reader(f)
    header = next(reader)

    print("\nHeader columns:", len(header))

    for row in reader:
        total += 1

        width = len(row)
        counts[width] += 1

        if width not in examples:
            examples[width] = {
                "record": total,
                "first_fields": row[:8],
                "last_fields": row[-3:],
            }

print("\nTotal CSV records:", total)

print("\nROW WIDTH DISTRIBUTION")
for width, count in counts.most_common():
    print(f"{width} fields: {count:,} records")

print("\nEXAMPLES")
for width, example in sorted(examples.items()):
    print("\nField count:", width)
    print("Record number:", example["record"])
    print("First fields:", repr(example["first_fields"]))
    print("Last fields:", repr(example["last_fields"]))

print("\nSTEP 202D COMPLETE - READ ONLY")
