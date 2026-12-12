from pathlib import Path
from datetime import datetime
import shutil
import ast

ROOT = Path.cwd()

script = (
    ROOT / "experiments" / "deep_learning"
    / "step202_build_behavioral_dataset.py"
)

backup_dir = (
    ROOT / "experiments" / "deep_learning"
    / "backups"
)

backup_dir.mkdir(parents=True, exist_ok=True)

backup = backup_dir / (
    "step202_before_encoding_fix_"
    + datetime.now().strftime("%Y%m%d_%H%M%S")
    + ".py"
)

original = script.read_text(encoding="utf-8-sig")

old = '''    df = pd.read_csv(
        file,
        usecols=lambda c: c.strip() in required,
        low_memory=False,
        encoding="utf-8-sig",
    )'''

new = '''    try:
        df = pd.read_csv(
            file,
            usecols=lambda c: c.strip() in required,
            low_memory=False,
            encoding="utf-8-sig",
        )
        used_encoding = "utf-8-sig"

    except UnicodeDecodeError:
        print(
            "UTF-8 decoding failed; retrying with cp1252.",
            flush=True
        )
        df = pd.read_csv(
            file,
            usecols=lambda c: c.strip() in required,
            low_memory=False,
            encoding="cp1252",
        )
        used_encoding = "cp1252"

    print("Encoding:", used_encoding)'''

if original.count(old) != 1:
    raise RuntimeError(
        "Expected CSV loading block not found exactly once. "
        "No changes made."
    )

modified = original.replace(old, new, 1)

ast.parse(modified)

shutil.copy2(script, backup)

try:
    script.write_text(modified, encoding="utf-8")
    ast.parse(script.read_text(encoding="utf-8"))
except Exception:
    shutil.copy2(backup, script)
    raise

print("Encoding fix applied.")
print("Backup:", backup)
print("No CSV files or models modified.")
