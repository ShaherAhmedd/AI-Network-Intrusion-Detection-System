from pathlib import Path
import ast
import copy
import subprocess
import sys

root = Path.cwd()

source = root / "experiments/deep_learning/step205_train_behavioral_mlp.py"
base = root / "experiments/deep_learning/behavioral_v2"

if not source.is_file():
    raise FileNotFoundError(source)

code = source.read_text(encoding="utf-8-sig")
tree = ast.parse(code)

# Select an unused experiment directory.
index = 2
while (base / f"experiment_{index:03d}").exists():
    index += 1

name = f"experiment_{index:03d}"
output = base / name

# Find the assignment to OUT using Python syntax.
assignments = []

for node in tree.body:
    if isinstance(node, ast.Assign):
        if any(
            isinstance(target, ast.Name) and target.id == "OUT"
            for target in node.targets
        ):
            assignments.append(node)

if len(assignments) != 1:
    raise RuntimeError(
        f"Expected one OUT assignment, found {len(assignments)}."
    )

# Replace only the value of OUT.
assignments[0].value = ast.Call(
    func=ast.Name(id="Path", ctx=ast.Load()),
    args=[ast.Constant(value=str(output))],
    keywords=[]
)

ast.fix_missing_locations(tree)

# Ensure the generated script is syntactically valid.
generated = ast.unparse(tree)
compile(generated, str(source), "exec")

target = root / "experiments/deep_learning" / (
    f"step205f_train_{name}.py"
)

if target.exists():
    raise FileExistsError(target)

target.write_text(generated + "\n", encoding="utf-8")

print("=" * 70)
print("STEP 205F - SAFE TRAINING RECOVERY")
print("=" * 70)
print("Original script:", source)
print("New script:", target)
print("Experiment output:", output)
print("Existing experiments preserved.")
print("Production models unchanged.")
print("=" * 70, flush=True)

result = subprocess.run(
    [sys.executable, str(target)],
    cwd=root,
    check=False
)

sys.exit(result.returncode)
