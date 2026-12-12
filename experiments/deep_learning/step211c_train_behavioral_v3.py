from pathlib import Path
import ast
import json
import subprocess
import sys

ROOT = Path.cwd()
BASE = ROOT / "experiments" / "deep_learning"
V3 = BASE / "behavioral_v3"

SOURCE = BASE / "step211b_train_v3_experiment_001.py"
DATASET = V3 / "behavioral_windows_60s.csv"
METADATA = V3 / "metadata.json"

for path in [SOURCE, DATASET, METADATA]:
    if not path.is_file():
        raise FileNotFoundError(path)

metadata = json.loads(METADATA.read_text(encoding="utf-8"))
features = metadata["features"]

if len(features) != 18 or len(set(features)) != 18:
    raise RuntimeError("Expected 18 unique V3 features")

index = 2
while (V3 / f"experiment_{index:03d}").exists():
    index += 1

experiment = V3 / f"experiment_{index:03d}"
target = BASE / f"step211c_train_v3_experiment_{index:03d}.py"

if target.exists():
    raise FileExistsError(target)

tree = ast.parse(SOURCE.read_text(encoding="utf-8-sig"))

feature_changes = 0
output_changes = 0

class Transformer(ast.NodeTransformer):
    def visit_Assign(self, node):
        global feature_changes, output_changes

        targets = [
            t.id for t in node.targets
            if isinstance(t, ast.Name)
        ]

        if "features" in targets:
            node.value = ast.List(
                elts=[ast.Constant(value=f) for f in features],
                ctx=ast.Load()
            )
            feature_changes += 1

        elif "OUT" in targets and output_changes == 0:
            node.value = ast.Call(
                func=ast.Name(id="Path", ctx=ast.Load()),
                args=[ast.Constant(value=str(experiment))],
                keywords=[]
            )
            output_changes += 1

        return self.generic_visit(node)

tree = Transformer().visit(tree)

if feature_changes != 1:
    raise RuntimeError(
        f"Expected one features assignment, found {feature_changes}"
    )

if output_changes != 1:
    raise RuntimeError(
        f"Expected one initial OUT assignment, found {output_changes}"
    )

# Confirm architecture dimensions are dynamic.
hardcoded_inputs = []

for node in ast.walk(tree):
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "Linear" and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and first.value == 12:
                    hardcoded_inputs.append(node.lineno)

if hardcoded_inputs:
    raise RuntimeError(
        f"Hardcoded 12-input Linear layers: {hardcoded_inputs}"
    )

ast.fix_missing_locations(tree)
generated = ast.unparse(tree)
compile(generated, str(target), "exec")

target.write_text(generated + "\n", encoding="utf-8")

print("=" * 75)
print("STEP 211C - BEHAVIORAL V3 TRAINING")
print("=" * 75)
print("Dataset:", DATASET)
print("Features:", len(features))
print("Excluded metadata:", metadata["diagnostic_only"])
print("Experiment:", experiment)
print("Original training scripts preserved.")
print("Production models unchanged.")
print("=" * 75, flush=True)

result = subprocess.run(
    [sys.executable, str(target)],
    cwd=ROOT,
    check=False
)

sys.exit(result.returncode)
