from pathlib import Path
import ast
import shutil
import subprocess
import sys
from datetime import datetime

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
BACKUP_DIR = ROOT / "experiments/deep_learning/backups"
BACKUP_DIR.mkdir(parents=True, exist_ok=True)

original = SOURCE.read_text(encoding="utf-8-sig")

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

old = '''        while not self.stop_event.wait(self.check_interval):
            self.check_expired_flows()
'''

new = '''        while not self.stop_event.wait(self.check_interval):
            try:
                self.check_expired_flows()
            except Exception:
                # check_expired_flows preserves failed and
                # unprocessed records in its retry queue.
                # Keep the background worker alive so that
                # the next interval can retry them.
                import logging
                logging.getLogger(__name__).exception(
                    "Flow expiration analysis failed; "
                    "worker will retry on the next interval."
                )
'''

method_source = ast.get_source_segment(original, method)

if method_source is None:
    raise RuntimeError("Could not locate expiration method")

if old not in method_source:
    raise RuntimeError(
        "Unexpected expiration loop implementation. "
        "No production changes made."
    )

if method_source.count(old) != 1:
    raise RuntimeError(
        "Expiration loop replacement is ambiguous."
    )

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

backup = BACKUP_DIR / (
    f"live_detection_step168_{timestamp}.py"
)

shutil.copy2(SOURCE, backup)

updated_method = method_source.replace(old, new)

updated = original.replace(
    method_source,
    updated_method,
    1
)

try:
    ast.parse(updated)

    SOURCE.write_text(
        updated,
        encoding="utf-8"
    )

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
print("STEP 168 - BACKGROUND WORKER RESILIENCE FIX")
print("=" * 76)

print("Backup:", backup)
print("Updated:", SOURCE)
print("Syntax validation: PASS")
print("Worker exception handling: ADDED")
print("Default lifecycle policy: UNCHANGED")
print("Model files modified: NO")
print("Network settings modified: NO")
