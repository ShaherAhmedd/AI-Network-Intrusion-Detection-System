from pathlib import Path
from datetime import datetime
import ast
import shutil
import subprocess
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
BACKUPS = EXP / "backups"
BACKUPS.mkdir(parents=True, exist_ok=True)

MAIN = EXP / "step181_lease_retry_integration.py"
WORKER = EXP / "step181_lease_retry_worker.py"
DB = EXP / "step181_lease_retry_integration.sqlite3"

for path in (MAIN, WORKER):
    if not path.exists():
        raise FileNotFoundError(path)

stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

for path in (MAIN, WORKER):
    backup = BACKUPS / f"{path.stem}_before181b_{stamp}.py"
    shutil.copy2(path, backup)
    print("Backed up:", backup)

if DB.exists():
    backup_db = BACKUPS / f"step181_failed_{stamp}.sqlite3"
    shutil.copy2(DB, backup_db)
    print("Preserved failed database:", backup_db)

main_text = MAIN.read_text(encoding="utf-8-sig")
worker_text = WORKER.read_text(encoding="utf-8-sig")

# Patch the generator, not just the generated worker.
# The generator recreates WORKER on every run.

old_imports = """import json
import os
import sqlite3
import sys
import time"""

new_imports = """import json
import os
import sqlite3
import sys
import threading
import time"""

if old_imports not in main_text:
    raise RuntimeError(
        "Could not locate worker imports in STEP 181 generator."
    )

main_text = main_text.replace(
    old_imports,
    new_imports,
    1
)

anchor = """def reconstruct(flow_id):"""

heartbeat_code = '''
def renew(flow_id, attempt, generation):
    # Separate SQLite connection: heartbeat can run
    # while the inference thread is busy.
    heartbeat_db = sqlite3.connect(
        str(DB),
        timeout=15
    )
    heartbeat_db.execute(
        "PRAGMA busy_timeout = 15000"
    )

    try:
        heartbeat_db.execute("BEGIN IMMEDIATE")
        now = time.time()

        updated = heartbeat_db.execute("""
            UPDATE durable_flows
            SET lease_expires = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
              AND generation = ?
              AND lease_owner = ?
              AND lease_expires > ?
        """, (
            now + LEASE,
            flow_id,
            attempt,
            generation,
            OWNER,
            now
        ))

        if updated.rowcount != 1:
            heartbeat_db.rollback()
            return False

        heartbeat_db.commit()
        return True

    except Exception:
        heartbeat_db.rollback()
        raise

    finally:
        heartbeat_db.close()


def infer_with_heartbeat(flow_id, attempt, generation):
    stop_event = threading.Event()
    failures = []

    def heartbeat():
        while not stop_event.wait(0.25):
            try:
                if not renew(flow_id, attempt, generation):
                    failures.append("lease_ownership_lost")
                    return
            except Exception as exc:
                failures.append(repr(exc))
                return

    thread = threading.Thread(
        target=heartbeat,
        daemon=True
    )

    thread.start()

    try:
        result = analyze_packet_flow(
            reconstruct(flow_id)
        )
    finally:
        stop_event.set()
        thread.join(timeout=10)

    if thread.is_alive():
        raise RuntimeError(
            "Heartbeat thread did not stop"
        )

    if failures:
        raise RuntimeError(
            f"Heartbeat failure: {failures}"
        )

    return result


'''

if main_text.count(anchor) != 1:
    raise RuntimeError(
        "Unexpected reconstruct() definition count."
    )

main_text = main_text.replace(
    anchor,
    heartbeat_code + anchor,
    1
)

old_inference = """            result = analyze_packet_flow(
                reconstruct(flow_id)
            )

            accepted = complete("""

new_inference = """            result = infer_with_heartbeat(
                flow_id, attempt, generation
            )

            accepted = complete("""

if main_text.count(old_inference) != 1:
    raise RuntimeError(
        "Could not uniquely identify recovery inference."
    )

main_text = main_text.replace(
    old_inference,
    new_inference,
    1
)

old_lease = "LEASE_SECONDS = 0.8"
new_lease = "LEASE_SECONDS = 3.0"

if main_text.count(old_lease) != 1:
    raise RuntimeError(
        "Could not locate expected test lease."
    )

main_text = main_text.replace(
    old_lease,
    new_lease,
    1
)

# Validate the generator before modifying it.
ast.parse(main_text)

MAIN.write_text(
    main_text,
    encoding="utf-8"
)

# The generator will recreate the worker.
# Remove only the failed experiment's DB.
if DB.exists():
    DB.unlink()

print()
print("=" * 76)
print("STEP 181B - HEARTBEAT REPAIR")
print("=" * 76)
print("Generator syntax: PASS")
print("Lease duration: 3.0 seconds")
print("Heartbeat interval: 0.25 seconds")
print("Failed database: BACKED UP")
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

print("\n[1] RERUN STEP 181")

result = subprocess.run(
    [
        sys.executable,
        str(MAIN)
    ],
    cwd=str(ROOT)
)

if result.returncode != 0:
    raise RuntimeError(
        "STEP 181B failed. Preserve the output for diagnosis."
    )

print("\nSTEP 181B: PASS")
