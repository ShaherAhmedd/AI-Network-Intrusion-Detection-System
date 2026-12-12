import json
from pathlib import Path

notebook = Path("notebooks/01_dataset_exploration_clean.ipynb")
nb = json.loads(notebook.read_text(encoding="utf-8-sig"))

terms = [
    "source_mapping =",
    "source_lookup =",
    "df_with_source =",
    "df_prepared =",
    "df_model_ready =",
    "feature_columns =",
]

print("=" * 75)
print("STEP 51 - SOURCE MAPPING AND ROW ORDER AUDIT")
print("=" * 75)

for index, cell in enumerate(nb["cells"]):
    if cell.get("cell_type") != "code":
        continue

    source = "".join(cell.get("source", []))

    if any(term in source for term in terms):
        if index > 67:
            continue

        print(f"\n{'=' * 75}")
        print(f"NOTEBOOK CELL {index}")
        print("=" * 75)
        print(source)

print("\nREAD-ONLY AUDIT COMPLETE")
