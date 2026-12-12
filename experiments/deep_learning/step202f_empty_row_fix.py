from pathlib import Path
from datetime import datetime
import shutil
import ast

root = Path.cwd()
script = root / "experiments/deep_learning/step202_build_behavioral_dataset.py"
backup_dir = root / "experiments/deep_learning/backups"
backup_dir.mkdir(parents=True, exist_ok=True)

original = script.read_text(encoding="utf-8-sig")

old = '''    original_count = len(df)

    df["Timestamp"] = pd.to_datetime('''

new = '''    original_count = len(df)

    # Remove CSV records where every selected field is empty.
    # These are empty records, not valid network flows.
    empty_rows = int(df.isna().all(axis=1).sum())
    df = df.dropna(how="all").copy()

    print("Empty CSV records excluded:", empty_rows)
    print("Actual data records:", len(df))

    df["Timestamp"] = pd.to_datetime('''

if original.count(old) != 1:
    raise RuntimeError("Expected insertion point not found; no changes made.")

modified = original.replace(old, new, 1)
ast.parse(modified)

backup = backup_dir / (
    "step202_before_empty_row_fix_"
    + datetime.now().strftime("%Y%m%d_%H%M%S")
    + ".py"
)

shutil.copy2(script, backup)

try:
    script.write_text(modified, encoding="utf-8")
except Exception:
    shutil.copy2(backup, script)
    raise

print("STEP 202F patch applied.")
print("Backup:", backup)
