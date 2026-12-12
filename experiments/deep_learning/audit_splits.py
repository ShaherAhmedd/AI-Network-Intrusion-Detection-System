import ast
import json
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path.cwd()
NOTEBOOK = ROOT / "notebooks/01_dataset_exploration_clean.ipynb"
PREP = ROOT / "experiments/deep_learning/prepare_data.py"
OUTPUT = ROOT / "experiments/deep_learning/split_audit_output.txt"

terms = [
    "train_test_split(",
    "drop_duplicates(",
    "conflicting",
    "stratify=",
    "random_state=",
    "hist_gradient_boosting.fit(",
    "SimpleImputer(",
    "joblib.dump(",
]

lines = []

def log(message=""):
    lines.append(str(message))

log("=" * 80)
log("STEP 44 - SPLIT AND PREPROCESSING AUDIT")
log("=" * 80)

notebook = json.loads(
    NOTEBOOK.read_text(encoding="utf-8-sig")
)

log("\nPART 1 - ORIGINAL NOTEBOOK")

for index, cell in enumerate(notebook["cells"]):
    if cell.get("cell_type") != "code":
        continue

    source = "".join(cell.get("source", []))

    matches = [
        term for term in terms
        if term.lower() in source.lower()
    ]

    if not matches:
        continue

    source_lines = source.splitlines()
    relevant = set()

    for i, line in enumerate(source_lines):
        if any(t.lower() in line.lower() for t in terms):
            relevant.update(
                range(
                    max(0, i - 8),
                    min(len(source_lines), i + 13)
                )
            )

    log(f"\n--- NOTEBOOK CELL {index} ---")

    for i in sorted(relevant):
        log(f"{i + 1:04d}: {source_lines[i]}")

log("\nPART 2 - DEEP LEARNING PREPROCESSING")

source = PREP.read_text(encoding="utf-8-sig")
ast.parse(source)

log("Python syntax: PASS")

for i, line in enumerate(source.splitlines(), start=1):
    log(f"{i:04d}: {line}")

log("\nPART 3 - SAVED DATASET SHAPES")

import numpy as np

DATA = ROOT / "experiments/deep_learning/processed"

for split in ["train", "val", "test"]:
    X = np.load(DATA / f"X_{split}.npy", mmap_mode="r")
    y = np.load(DATA / f"y_{split}.npy", mmap_mode="r")

    log(f"\n{split.upper()}")
    log(f"X shape: {X.shape}")
    log(f"y shape: {y.shape}")
    log(f"Benign: {np.count_nonzero(y == 0):,}")
    log(f"Attacks: {np.count_nonzero(y == 1):,}")

    assert len(X) == len(y)
    assert X.shape[1] == 63

log("\nAUDIT COMPLETED SUCCESSFULLY")
log("No dataset or model files modified.")

OUTPUT.write_text(
    "\n".join(lines),
    encoding="utf-8"
)

print("=" * 65)
print("AUDIT COMPLETED SUCCESSFULLY")
print("=" * 65)
print(f"Notebook cells inspected: {len(notebook['cells'])}")
print(f"Preprocessing syntax: PASS")
print(f"Audit saved: {OUTPUT}")
print("=" * 65)
