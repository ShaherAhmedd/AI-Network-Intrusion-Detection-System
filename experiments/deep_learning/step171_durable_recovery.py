from pathlib import Path
import json
import sqlite3
import subprocess
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
EXP.mkdir(parents=True, exist_ok=True)

DB = EXP / "step171_recovery_test.sqlite3"
WORKER = EXP / "step171_recovery_worker.py"
REPORT = EXP / "step171_durable_recovery.json"

# This is an isolated test database, not production storage.
if DB.exists():
    DB.unlink()

WORKER.write_text(
    r'''
import json
import sqlite3
import sys
from pathlib import Path

db_path = Path(sys.argv[1])
mode = sys.argv[2]

connection = sqlite3.connect(str(db_path))

connection.execute("""
CREATE TABLE IF NOT EXISTS pending_flows (
    flow_id INTEGER PRIMARY KEY,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0
)
""")

connection.commit()

if mode == "seed":
    for flow_id in range(12):
        payload = json.dumps({
            "flow_id": flow_id,
            "packet_ids": [flow_id],
            "source": "synthetic_test"
        })

        connection.execute(
            """
            INSERT INTO pending_flows (
                flow_id, payload, status, attempts
            )
            VALUES (?, ?, 'pending', 0)
            """,
            (flow_id, payload)
        )

    connection.commit()

    count = connection.execute(
        "SELECT COUNT(*) FROM pending_flows"
    ).fetchone()[0]

    print("Seeded durable records:", count)

elif mode == "interrupt":
    # Simulate a worker claiming three records.
    # The process exits without marking them complete.
    connection.execute(
        """
        UPDATE pending_flows
        SET status = 'processing',
            attempts = attempts + 1
        WHERE flow_id IN (0, 1, 2)
        """
    )

    connection.commit()

    print("Claimed records: 3")
    print("Simulated interruption: process exits now")

elif mode == "recover":
    # On restart, previously claimed records
    # are returned to the pending state.
    connection.execute(
        """
        UPDATE pending_flows
        SET status = 'pending'
        WHERE status = 'processing'
        """
    )

    connection.commit()

    rows = connection.execute(
        """
        SELECT flow_id, payload
        FROM pending_flows
        WHERE status = 'pending'
        ORDER BY flow_id
        """
    ).fetchall()

    recovered_ids = []

    for flow_id, payload in rows:
        data = json.loads(payload)

        assert data["flow_id"] == flow_id

        recovered_ids.append(flow_id)

        connection.execute(
            """
            UPDATE pending_flows
            SET status = 'completed',
                attempts = attempts + 1
            WHERE flow_id = ?
            """,
            (flow_id,)
        )

    connection.commit()

    print("Recovered IDs:", recovered_ids)
    print("Recovered count:", len(recovered_ids))

else:
    raise ValueError("Unknown worker mode")

connection.close()
''',
    encoding="utf-8"
)


def run_process(mode):
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            mode
        ],
        capture_output=True,
        text=True
    )

    print(result.stdout, end="")

    if result.returncode != 0:
        print(result.stderr)
        raise RuntimeError(
            f"STEP 171 subprocess failed: {mode}"
        )


print("=" * 76)
print("STEP 171 - DURABLE PROCESS RESTART RECOVERY")
print("=" * 76)

print("\n[1] CREATE DURABLE WORK QUEUE")
run_process("seed")

print("\n[2] SIMULATE INTERRUPTED WORKER")
run_process("interrupt")

print("\n[3] RECOVER IN A NEW PROCESS")
run_process("recover")

connection = sqlite3.connect(str(DB))

rows = connection.execute(
    """
    SELECT flow_id, status, attempts
    FROM pending_flows
    ORDER BY flow_id
    """
).fetchall()

connection.close()

ids = [row[0] for row in rows]
statuses = [row[1] for row in rows]

checks = {
    "all_records_present": ids == list(range(12)),
    "all_records_completed": all(
        status == "completed"
        for status in statuses
    ),
    "interrupted_records_retried": all(
        rows[index][2] == 2
        for index in range(3)
    ),
    "other_records_processed_once": all(
        rows[index][2] == 1
        for index in range(3, 12)
    )
}

status = (
    "PASS" if all(checks.values()) else "FAIL"
)

print("\n[4] DURABLE RECOVERY VALIDATION")

for name, passed in checks.items():
    print(
        f"{name}: {'PASS' if passed else 'FAIL'}"
    )

print("\nRecord states:")
for flow_id, record_status, attempts in rows:
    print(
        f"Flow {flow_id:02d}: "
        f"{record_status}, attempts={attempts}"
    )

report = {
    "step": 171,
    "status": status,
    "records": [
        {
            "flow_id": flow_id,
            "status": record_status,
            "attempts": attempts
        }
        for flow_id, record_status, attempts in rows
    ],
    "checks": checks,
    "database": str(DB),
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 171:", status)
print("Database:", DB)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 171 failed.")
