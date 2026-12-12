from pathlib import Path
import ast
import subprocess
import sys

ROOT = Path.cwd()
BASE = ROOT / "experiments" / "deep_learning"

SOURCE = BASE / "step205_train_behavioral_mlp.py"
V3 = BASE / "behavioral_v3"
DATASET = V3 / "behavioral_windows_60s.csv"

if not SOURCE.is_file():
    raise FileNotFoundError(SOURCE)

if not DATASET.is_file():
    raise FileNotFoundError(DATASET)

code = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(code)

# Find an unused experiment directory.
index = 1

while (V3 / f"experiment_{index:03d}").exists():
    index += 1

experiment = V3 / f"experiment_{index:03d}"

dataset_changes = 0
output_changes = 0

class SafeTransformer(ast.NodeTransformer):

    def visit_Assign(self, node):
        global dataset_changes, output_changes

        targets = [
            target.id
            for target in node.targets
            if isinstance(target, ast.Name)
        ]

        if "DATA" in targets or "DATASET" in targets:
            node.value = ast.Call(
                func=ast.Name(id="Path", ctx=ast.Load()),
                args=[ast.Constant(value=str(DATASET))],
                keywords=[]
            )
            dataset_changes += 1

        elif "OUT" in targets:
            # Only replace the initial experiment output path.
            # Leave later recovery/reassignment logic unchanged.
            if output_changes == 0:
                node.value = ast.Call(
                    func=ast.Name(id="Path", ctx=ast.Load()),
                    args=[ast.Constant(value=str(experiment))],
                    keywords=[]
                )

            output_changes += 1

        return self.generic_visit(node)

tree = SafeTransformer().visit(tree)

if dataset_changes != 1:
    raise RuntimeError(
        f"Expected one dataset assignment, found {dataset_changes}"
    )

if output_changes < 1:
    raise RuntimeError("No OUT assignment found")

ast.fix_missing_locations(tree)

generated = ast.unparse(tree)
compile(generated, str(SOURCE), "exec")

target = BASE / f"step211b_train_v3_experiment_{index:03d}.py"

if target.exists():
    raise FileExistsError(target)

target.write_text(generated + "\n", encoding="utf-8")

print("=" * 80)
print("STEP 211B - BEHAVIORAL V3 TRAINING")
print("=" * 80)
print("V3 dataset:", DATASET)
print("Experiment output:", experiment)
print("Dataset assignments changed:", dataset_changes)
print("OUT assignments inspected:", output_changes)
print("Production models unchanged.")
print("=" * 80, flush=True)

result = subprocess.run(
    [sys.executable, str(target)],
    cwd=ROOT,
    check=False
)

sys.exit(result.returncode)
