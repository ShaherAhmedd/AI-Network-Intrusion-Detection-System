from pathlib import Path
import ast

root = Path.cwd()
source = root / "experiments/deep_learning/step202_build_behavioral_dataset.py"
target = root / "experiments/deep_learning/step203_build_5s_windows.py"

if target.exists():
    raise FileExistsError(f"Refusing to overwrite: {target}")

code = source.read_text(encoding="utf-8-sig")

changes = {
    "WINDOW_SECONDS = 60": "WINDOW_SECONDS = 5",
    'df["Timestamp"].dt.floor("60s")': 'df["Timestamp"].dt.floor("5s")',
    '"behavioral_v2"': '"behavioral_v2_5s"',
    '"behavioral_windows_60s.csv"': '"behavioral_windows_5s.csv"',
}

for old, new in changes.items():
    if code.count(old) != 1:
        raise RuntimeError(f"Expected exactly one occurrence: {old}")
    code = code.replace(old, new, 1)

ast.parse(code)
target.write_text(code, encoding="utf-8")

print("Created independent 5-second builder:", target)
print("Original 60-second builder unchanged.")
