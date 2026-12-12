from pathlib import Path
from datetime import datetime
import ast
import shutil
import subprocess
import sys

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
BACKUPS = ROOT / "experiments/deep_learning/backups"
BACKUPS.mkdir(parents=True, exist_ok=True)

original = SOURCE.read_text(encoding="utf-8-sig")
lines = original.splitlines(keepends=True)
tree = ast.parse(original)

engine = next(
    node for node in tree.body
    if isinstance(node, ast.ClassDef)
    and node.name == "LiveDetectionEngine"
)

method = next(
    node for node in engine.body
    if isinstance(node, ast.FunctionDef)
    and node.name == "_expiration_loop"
)

loops = [
    node for node in ast.walk(method)
    if isinstance(node, ast.While)
]

if len(loops) != 1:
    raise RuntimeError(
        f"Expected one worker loop; found {len(loops)}. "
        "No production changes made."
    )

loop = loops[0]

if len(loop.body) != 1:
    raise RuntimeError(
        "Unexpected worker loop body. "
        "No production changes made."
    )

statement = loop.body[0]

if not (
    isinstance(statement, ast.Expr)
    and isinstance(statement.value, ast.Call)
    and isinstance(statement.value.func, ast.Attribute)
    and statement.value.func.attr == "check_expired_flows"
    and isinstance(statement.value.func.value, ast.Name)
    and statement.value.func.value.id == "self"
):
    raise RuntimeError(
        "Worker loop does not contain the expected "
        "expiration call. No production changes made."
    )

indent = " " * statement.col_offset

replacement = [
    f"{indent}try:\n",
    f"{indent}    self.check_expired_flows()\n",
    f"{indent}except Exception:\n",
    f"{indent}    import logging\n",
    f"{indent}    logging.getLogger(__name__).exception(\n",
    f'{indent}        "Flow expiration failed; retrying on next interval."\n',
    f"{indent}    )\n",
]

start = statement.lineno - 1
end = statement.end_lineno

updated_lines = (
    lines[:start]
    + replacement
    + lines[end:]
)

updated = "".join(updated_lines)

ast.parse(updated)

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

backup = BACKUPS / (
    f"live_detection_step168b_{timestamp}.py"
)

shutil.copy2(SOURCE, backup)

try:
    SOURCE.write_text(updated, encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "py_compile",
            str(SOURCE)
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

except Exception:
    shutil.copy2(backup, SOURCE)
    raise

print("=" * 76)
print("STEP 168B - WORKER RESILIENCE PATCH")
print("=" * 76)
print("Backup:", backup)
print("Updated:", SOURCE)
print("Syntax validation: PASS")
print("Exception handling: ADDED")
print("Default lifecycle: UNCHANGED")
print("Model files modified: NO")
print("Network settings modified: NO")
