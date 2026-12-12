from pathlib import Path
from datetime import datetime
import shutil
import ast

root = Path.cwd()

script = root / "experiments/deep_learning/step205_train_behavioral_mlp.py"
base = root / "experiments/deep_learning/behavioral_v2"
backup_dir = root / "experiments/deep_learning/backups"

backup_dir.mkdir(parents=True, exist_ok=True)

original = script.read_text(encoding="utf-8-sig")

old = '''if OUT.exists():
    raise FileExistsError(f"Experiment directory already exists: {OUT}")

OUT.mkdir(parents=True)'''

new = '''# Experiment directory is selected after validating dataset splits.'''

if original.count(old) != 1:
    raise RuntimeError(
        "Expected experiment directory initialization not found."
    )

modified = original.replace(old, new, 1)

anchor = '''assert test.label.sum() > 0'''

replacement = '''assert test.label.sum() > 0

# Reuse an empty experiment directory; never overwrite existing artifacts.
if OUT.exists() and any(OUT.iterdir()):
    index = 2
    while (OUT.parent / f"experiment_{index:03d}").exists():
        index += 1
    OUT = OUT.parent / f"experiment_{index:03d}"

OUT.mkdir(parents=True, exist_ok=True)
print("Experiment output:", OUT)'''

if modified.count(anchor) != 1:
    raise RuntimeError("Expected split validation anchor not found.")

modified = modified.replace(anchor, replacement, 1)

ast.parse(modified)

backup = backup_dir / (
    "step205_before_output_recovery_"
    + datetime.now().strftime("%Y%m%d_%H%M%S")
    + ".py"
)

shutil.copy2(script, backup)

try:
    script.write_text(modified, encoding="utf-8")
except Exception:
    shutil.copy2(backup, script)
    raise

print("=" * 70)
print("STEP 205C - SAFE EXPERIMENT RECOVERY")
print("=" * 70)

existing = base / "experiment_001"

if existing.exists():
    items = list(existing.iterdir())
    print("experiment_001 exists.")
    print("Contents:", [item.name for item in items])
else:
    print("experiment_001 does not exist.")

print("Patch applied successfully.")
print("Backup:", backup)
print("No experiment files deleted.")
print("Production models unchanged.")
