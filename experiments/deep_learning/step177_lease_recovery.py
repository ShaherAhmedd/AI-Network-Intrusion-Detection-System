from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import time
import uuid

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"

SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step177_lease_recovery.sqlite3"
WORKER = EXP / "step177_lease_worker.py"
REPORT = EXP / "step177_lease_recovery.json"

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

# This step uses a dedicated experimental database.
# Refuse to overwrite an earlier run.
if DB.exists():
    raise RuntimeError(
        f"Database already exists: {DB}\n"
        "Archive or rename it before rerunning STEP 177."
    )

source = sqlite3.connect(str(SOURCE))
target = sqlite3.connect(str(DB))

try:
    source.backup(target)

    with target:
        target.execute("""
            ALTER TABLE durable_flows
            ADD COLUMN lease_owner TEXT
        """)

        target.execute("""
            ALTER TABLE durable_flows
            ADD COLUMN lease_expires REAL
        """)

        target.execute("""
            ALTER TABLE durable_flows
            ADD COLUMN generation INTEGER NOT NULL DEFAULT 0
        """)

        target.execute("""
            CREATE TABLE inference_results (
                flow_id INTEGER PRIMARY KEY,
                result_json TEXT NOT NULL,
                lease_owner TEXT NOT NULL,
                generation INTEGER NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE claim_history (
                claim_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                lease_owner TEXT NOT NULL,
                generation INTEGER NOT NULL
            )
        """)

        target.execute("""
            UPDATE durable_flows
            SET status = 'pending',
                attempts = 0,
                lease_owner = NULL,
                lease_expires = NULL,
                generation = 0
        """)
finally:
    source.close()
    target.close()

WORKER.write_text(
    r'''
from pathlib import Path
from scapy.all import IP
import json
import os
import sqlite3
import sys
import time
import uuid

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

db_path = Path(sys.argv[1])
mode = sys.argv[2]

db = sqlite3.connect(str(db_path), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")

LEASE_SECONDS = 2.0


def claim_next(owner):
    now = time.time()

    db.execute("BEGIN IMMEDIATE")

    try:
        row = db.execute("""
            SELECT flow_id, generation
            FROM durable_flows
            WHERE status = 'pending'
               OR (
                   status = 'processing'
                   AND lease_expires <= ?
               )
            ORDER BY flow_id
            LIMIT 1
        """, (now,)).fetchone()

        if row is None:
            db.commit()
            return None

        flow_id, old_generation = row
        generation = old_generation + 1

        cursor = db.execute("""
            UPDATE durable_flows
            SET status = 'processing',
                lease_owner = ?,
                lease_expires = ?,
                generation = ?,
                attempts = attempts + 1
            WHERE flow_id = ?
              AND generation = ?
              AND (
                  status = 'pending'
                  OR (
                      status = 'processing'
                      AND lease_expires <= ?
                  )
              )
        """, (
            owner,
            now + LEASE_SECONDS,
            generation,
            flow_id,
            old_generation,
            now
        ))

        assert cursor.rowcount == 1

        db.execute("""
            INSERT INTO claim_history (
                flow_id, lease_owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, owner, generation))

        db.commit()

        return flow_id, generation

    except Exception:
        db.rollback()
        raise


def reconstruct(flow_id):
    rows = db.execute("""
        SELECT position, timestamp, packet_bytes
        FROM durable_packets
        WHERE flow_id = ?
        ORDER BY position
    """, (flow_id,)).fetchall()

    packets = []

    for position, timestamp, raw in rows:
        assert position == len(packets)

        packet = IP(raw)
        packet.time = float(timestamp)
        packets.append(packet)

    assert packets
    return packets


def complete(flow_id, owner, generation, result):
    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        row = db.execute("""
            SELECT status, lease_owner,
                   generation, lease_expires
            FROM durable_flows
            WHERE flow_id = ?
        """, (flow_id,)).fetchone()

        authorized = (
            row is not None
            and row[0] == "processing"
            and row[1] == owner
            and row[2] == generation
            and row[3] is not None
            and row[3] > now
        )

        if not authorized:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json,
                lease_owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (
            flow_id,
            serialized,
            owner,
            generation
        ))

        cursor = db.execute("""
            UPDATE durable_flows
            SET status = 'completed',
                lease_owner = NULL,
                lease_expires = NULL
            WHERE flow_id = ?
              AND status = 'processing'
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            flow_id,
            owner,
            generation,
            now
        ))

        assert cursor.rowcount == 1
        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


if mode == "crash":
    owner = "crashed-worker"
    claim = claim_next(owner)

    assert claim is not None
    flow_id, generation = claim

    print(
        f"Claimed flow {flow_id}, generation {generation}",
        flush=True
    )

    print(
        "Simulating abrupt worker crash",
        flush=True
    )

    os._exit(42)

elif mode == "recover":
    owner = "recovery-worker"
    completed = []

    deadline = time.monotonic() + 30

    while time.monotonic() < deadline:
        claim = claim_next(owner)

        if claim is None:
            remaining = db.execute("""
                SELECT COUNT(*)
                FROM durable_flows
                WHERE status != 'completed'
            """).fetchone()[0]

            if remaining == 0:
                break

            time.sleep(0.05)
            continue

        flow_id, generation = claim
        result = analyze_packet_flow(
            reconstruct(flow_id)
        )

        success = complete(
            flow_id,
            owner,
            generation,
            result
        )

        assert success
        completed.append(flow_id)

    remaining = db.execute("""
        SELECT COUNT(*)
        FROM durable_flows
        WHERE status != 'completed'
    """).fetchone()[0]

    assert remaining == 0

    print("Recovered/completed flows:", len(completed))
    print("Recovered IDs:", completed)

elif mode == "stale_commit":
    # Simulate a delayed message from the original
    # worker using its obsolete ownership token.
    flow_id = 0
    owner = "crashed-worker"
    generation = 1

    accepted = complete(
        flow_id,
        owner,
        generation,
        {"prediction": "STALE_RESULT"}
    )

    print("Stale commit accepted:", accepted)

    assert accepted is False

else:
    raise ValueError(mode)

db.close()
''',
    encoding="utf-8"
)


def execute(mode, expected_exit=0):
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            mode
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=60
    )

    if result.stdout:
        print(result.stdout, end="")

    if result.stderr:
        print(result.stderr, end="")

    if result.returncode != expected_exit:
        raise RuntimeError(
            f"{mode}: expected exit {expected_exit}, "
            f"got {result.returncode}"
        )


print("=" * 76)
print("STEP 177 - LEASE-BASED WORKER CRASH RECOVERY")
print("=" * 76)

print("\n[1] SIMULATE WORKER CRASH")
execute("crash", expected_exit=42)

db = sqlite3.connect(str(DB))

initial = db.execute("""
    SELECT flow_id, status, attempts,
           lease_owner, generation
    FROM durable_flows
    WHERE flow_id = 0
""").fetchone()

db.close()

print("Abandoned flow:", initial)

assert initial[1] == "processing"
assert initial[2] == 1
assert initial[3] == "crashed-worker"
assert initial[4] == 1

print("\n[2] WAIT FOR LEASE EXPIRATION")
time.sleep(2.5)

print("\n[3] RECOVER WITH NEW WORKER")
execute("recover")

print("\n[4] ATTEMPT STALE WORKER COMMIT")
execute("stale_commit")

print("\n[5] DATABASE VALIDATION")

db = sqlite3.connect(str(DB))

flows = db.execute("""
    SELECT flow_id, status, attempts,
           lease_owner, lease_expires,
           generation
    FROM durable_flows
    ORDER BY flow_id
""").fetchall()

results = db.execute("""
    SELECT flow_id, result_json,
           lease_owner, generation
    FROM inference_results
    ORDER BY flow_id
""").fetchall()

history = db.execute("""
    SELECT flow_id, lease_owner, generation
    FROM claim_history
    ORDER BY claim_id
""").fetchall()

packet_count = db.execute(
    "SELECT COUNT(*) FROM durable_packets"
).fetchone()[0]

db.close()

flow_zero_claims = [
    row for row in history
    if row[0] == 0
]

checks = {
    "all_20_flows_present": (
        [row[0] for row in flows] == list(range(20))
    ),
    "all_flows_completed": all(
        row[1] == "completed"
        for row in flows
    ),
    "exactly_one_result_per_flow": (
        [row[0] for row in results] == list(range(20))
    ),
    "crashed_flow_reclaimed": (
        flows[0][2] == 2
        and flows[0][5] == 2
    ),
    "crashed_flow_has_two_claims": (
        len(flow_zero_claims) == 2
        and flow_zero_claims[0][1] == "crashed-worker"
        and flow_zero_claims[1][1] == "recovery-worker"
    ),
    "recovered_result_has_new_owner": (
        results[0][2] == "recovery-worker"
        and results[0][3] == 2
    ),
    "other_flows_processed_once": all(
        row[2] == 1
        for row in flows[1:]
    ),
    "leases_cleared_after_completion": all(
        row[3] is None and row[4] is None
        for row in flows
    ),
    "all_packets_preserved": packet_count == 40,
    "no_stale_result_overwrite": (
        "STALE_RESULT" not in results[0][1]
    )
}

for name, passed in checks.items():
    print(
        f"{name}: {'PASS' if passed else 'FAIL'}"
    )

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 177,
    "status": status,
    "flow_count": len(flows),
    "result_count": len(results),
    "packet_count": packet_count,
    "flow_zero_claim_history": flow_zero_claims,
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

print("\n" + "=" * 76)
print("STEP 177:", status)
print("Results:", len(results))
print("Packets preserved:", packet_count)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 177 failed.")
