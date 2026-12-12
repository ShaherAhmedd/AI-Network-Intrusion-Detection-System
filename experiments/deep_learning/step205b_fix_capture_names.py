from pathlib import Path
from datetime import datetime
import shutil
import ast

root = Path.cwd()

script = root / "experiments/deep_learning/step205_train_behavioral_mlp.py"
dataset = root / "experiments/deep_learning/behavioral_v2/behavioral_windows_60s.csv"

import pandas as pd

df = pd.read_csv(dataset, usecols=["capture"])
actual = sorted(df["capture"].dropna().unique().tolist())

print("=" * 70)
print("STEP 205B - CAPTURE NAME FIX")
print("=" * 70)

print("\nActual capture names:")
for name in actual:
    print(" -", repr(name))

expected = {
    "Monday": "train",
    "Tuesday": "train",
    "Wednesday": "train",
    "Thursday-WorkingHours-Morning-WebAttacks": "train",
    "Friday-WorkingHours-Afternoon-DDos": "train",
    "Thursday-WorkingHours-Afternoon-Infilteration": "val",
    "Friday-WorkingHours-Afternoon-PortScan": "test",
    "Friday-WorkingHours-Morning": "test",
}

assigned = {}

for prefix, split in expected.items():
    matches = [
        name for name in actual
        if name.startswith(prefix)
    ]

    if len(matches) != 1:
        raise RuntimeError(
            f"Expected exactly one match for {prefix}: {matches}"
        )

    name = matches[0]

    if name in assigned:
        raise RuntimeError(f"Duplicate assignment: {name}")

    assigned[name] = split

if set(assigned) != set(actual):
    raise RuntimeError(
        f"Unassigned captures: {set(actual) - set(assigned)}"
    )

def names_for(split):
    return [name for name, group in assigned.items() if group == split]

train_names = names_for("train")
val_names = names_for("val")
test_names = names_for("test")

print("\nResolved split:")
for split, names in [
    ("TRAIN", train_names),
    ("VAL", val_names),
    ("TEST", test_names),
]:
    print(f"\n{split}:")
    for name in names:
        print(" -", name)

original = script.read_text(encoding="utf-8-sig")

start = original.index("train_names = [")
end = original.index("\ntrain = df[", start)

replacement = (
    "train_names = " + repr(train_names) + "\n"
    + "val_names = " + repr(val_names) + "\n"
    + "test_names = " + repr(test_names) + "\n"
)

modified = original[:start] + replacement + original[end:]

ast.parse(modified)

backup_dir = root / "experiments/deep_learning/backups"
backup_dir.mkdir(parents=True, exist_ok=True)

backup = backup_dir / (
    "step205_before_capture_fix_"
    + datetime.now().strftime("%Y%m%d_%H%M%S")
    + ".py"
)

shutil.copy2(script, backup)

try:
    script.write_text(modified, encoding="utf-8")
except Exception:
    shutil.copy2(backup, script)
    raise

print("\nPatch applied successfully.")
print("Backup:", backup)
print("Dataset unchanged.")
