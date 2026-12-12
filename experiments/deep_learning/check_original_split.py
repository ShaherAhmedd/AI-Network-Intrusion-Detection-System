import json
from pathlib import Path

path = Path("notebooks/01_dataset_exploration_clean.ipynb")

nb = json.loads(path.read_text(encoding="utf-8-sig"))

selected = [13, 48, 49, 51, 53, 65, 66, 67, 68, 69, 70, 71, 72]

print("=" * 75)
print("STEP 50 - ORIGINAL NOTEBOOK PIPELINE")
print("=" * 75)

for index in selected:
    cell = nb["cells"][index]

    if cell.get("cell_type") != "code":
        continue

    source = "".join(cell.get("source", []))

    print(f"\n{'=' * 75}")
    print(f"NOTEBOOK CELL {index}")
    print("=" * 75)

    print(source)

print("\nAUDIT COMPLETE - READ ONLY")
