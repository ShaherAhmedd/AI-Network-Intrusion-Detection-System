from pathlib import Path
import ast
import copy
import subprocess
import sys

ROOT = Path.cwd()
BASE = ROOT / "experiments/deep_learning"

SOURCE = BASE / "step205_train_behavioral_mlp.py"
V2 = BASE / "behavioral_v2"
V3 = BASE / "behavioral_v3"

if not SOURCE.is_file():
    raise FileNotFoundError(SOURCE)

if not (V3 / "behavioral_windows_60s.csv").is_file():
    raise FileNotFoundError("V3 dataset missing")

if not (V3 / "metadata.json").is_file():
    raise FileNotFoundError("V3 metadata missing")

code = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(code)

# Find an unused experiment directory.
index = 1
while (V3 / f"experiment_{index:03d}").exists():
    index += 1

experiment = V3 / f"experiment_{index:03d}"

# Replace only the paths used for dataset and output.
# Fail safely if the script structure differs.
changes = []

class PathTransformer(ast.NodeTransformer):
    def visit_Assign(self, node):
        self.generic_visit(node)

        targets = [
            t.id for t in node.targets
            if isinstance(t, ast.Name)
        ]

        if "DATA" in targets or "DATASET" in targets:
            node.value = ast.Call(
                func=ast.Name(id="Path", ctx=ast.Load()),
                args=[
                    ast.Constant(
                        value=str(V3 / "behavioral_windows_60s.csv")
                    )
                ],
                keywords=[]
            )
            changes.append("dataset")

        if "OUT" in targets:
            node.value = ast.Call(
                func=ast.Name(id="Path", ctx=ast.Load()),
                args=[ast.Constant(value=str(experiment))],
                keywords=[]
            )
            changes.append("output")

        return node

tree = PathTransformer().visit(tree)

if changes.count("dataset") != 1:
    raise RuntimeError(
        f"Dataset path assignment not found uniquely: {changes}"
    )

if changes.count("output") != 1:
    raise RuntimeError(
        f"Output path assignment not found uniquely: {changes}"
    )

ast.fix_missing_locations(tree)

generated = ast.unparse(tree)
compile(generated, str(SOURCE), "exec")

TARGET = BASE / f"step211_train_v3_experiment_{index:03d}.py"

if TARGET.exists():
    raise FileExistsError(TARGET)

TARGET.write_text(generated + "\n", encoding="utf-8")

print("=" * 80)
print("STEP 211 - BEHAVIORAL V3 TRAINING")
print("=" * 80)
print("Source script:", SOURCE)
print("V3 dataset:", V3 / "behavioral_windows_60s.csv")
print("Experiment output:", experiment)
print("Training logic preserved.")
print("Production models unchanged.")
print("=" * 80, flush=True)

result = subprocess.run(
    [sys.executable, str(TARGET)],
    cwd=ROOT,
    check=False
)

sys.exit(result.returncode)
