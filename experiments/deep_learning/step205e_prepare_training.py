from pathlib import Path
import ast
import re

root = Path.cwd()

source = root / "experiments/deep_learning/step205_train_behavioral_mlp.py"
target = root / "experiments/deep_learning/step205e_train_behavioral_mlp.py"
base = root / "experiments/deep_learning/behavioral_v2"

if target.exists():
    raise FileExistsError(
        f"Refusing to overwrite existing script: {target}"
    )

code = source.read_text(encoding="utf-8-sig")

# Find the next completely unused experiment directory.
index = 2

while (base / f"experiment_{index:03d}").exists():
    index += 1

experiment_name = f"experiment_{index:03d}"

# Change only the output directory in the copied script.
pattern = r'("experiment_001")'

if len(re.findall(pattern, code)) != 1:
    raise RuntimeError(
        "Expected exactly one experiment_001 output reference."
    )

code = re.sub(
    pattern,
    f'"{experiment_name}"',
    code,
    count=1
)

ast.parse(code)

target.write_text(code, encoding="utf-8")

print("=" * 70)
print("STEP 205E - SAFE TRAINING RECOVERY")
print("=" * 70)
print("Original training script:", source)
print("New training script:", target)
print("New experiment directory:", base / experiment_name)
print("Existing experiment directories preserved.")
print("Production models unchanged.")
