from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step181_lease_retry_integration.sqlite3"
WORKER = EXP / "step181_lease_retry_worker.py"
REPORT = EXP / "step181_lease_retry_integration.json"

MAX_ATTEMPTS = 3
LEASE_SECONDS = 3.0

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

if DB.exists():
    raise RuntimeError(
        f"Experimental database already exists: {DB}\n"
        "Archive or rename it before rerunning STEP 181."
    )

source = sqlite3.connect(str(SOURCE))
target = sqlite3.connect(str(DB))

try:
    source.backup(target)

    with target:
        target.execute(
            "ALTER TABLE durable_flows ADD COLUMN lease_owner TEXT"
        )
        target.execute(
            "ALTER TABLE durable_flows ADD COLUMN lease_expires REAL"
        )
        target.execute(
            "ALTER TABLE durable_flows "
            "ADD COLUMN generation INTEGER NOT NULL DEFAULT 0"
        )

        target.execute("""
            CREATE TABLE inference_results (
                flow_id INTEGER PRIMARY KEY,
                result_json TEXT NOT NULL,
                owner TEXT NOT NULL,
                generation INTEGER NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE dead_letters (
                flow_id INTEGER PRIMARY KEY,
                attempts INTEGER NOT NULL,
                reason TEXT NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE attempt_history (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                attempt INTEGER NOT NULL,
                owner TEXT NOT NULL,
                outcome TEXT NOT NULL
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
import threading
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

DB = Path(sys.argv[1])
MODE = sys.argv[2]
OWNER = sys.argv[3]
TARGET = int(sys.argv[4])
MAX_ATTEMPTS = int(sys.argv[5])
LEASE = float(sys.argv[6])

db = sqlite3.connect(str(DB), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")


def expire_exhausted():
    # Atomically terminalize expired claims that
    # have already consumed their retry budget.
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        rows = db.execute("""
            SELECT flow_id, attempts, lease_owner
            FROM durable_flows
            WHERE status = 'processing'
              AND lease_expires <= ?
              AND attempts >= ?
            ORDER BY flow_id
        """, (now, MAX_ATTEMPTS)).fetchall()

        for flow_id, attempts, old_owner in rows:
            updated = db.execute("""
                UPDATE durable_flows
                SET status = 'dead_letter',
                    lease_owner = NULL,
                    lease_expires = NULL
                WHERE flow_id = ?
                  AND status = 'processing'
                  AND lease_expires <= ?
                  AND attempts >= ?
            """, (flow_id, now, MAX_ATTEMPTS))

            assert updated.rowcount == 1

            db.execute("""
                INSERT INTO dead_letters (
                    flow_id, attempts, reason
                )
                VALUES (?, ?, ?)
            """, (
                flow_id,
                attempts,
                "Lease expired after maximum attempts"
            ))

            db.execute("""
                UPDATE attempt_history
                SET outcome = 'dead_letter'
                WHERE flow_id = ?
                  AND attempt = ?
                  AND outcome = 'claimed'
            """, (flow_id, attempts))

        db.commit()
        return len(rows)

    except Exception:
        db.rollback()
        raise


def claim(target=None):
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        query = """
            SELECT flow_id, attempts, generation,
                   status, lease_owner
            FROM durable_flows
            WHERE (
                status = 'pending'
                OR (
                    status = 'processing'
                    AND lease_expires <= ?
                )
            )
            AND attempts < ?
        """

        params = [now, MAX_ATTEMPTS]

        if target is not None:
            query += " AND flow_id = ?"
            params.append(target)

        query += " ORDER BY flow_id LIMIT 1"

        row = db.execute(query, params).fetchone()

        if row is None:
            db.commit()
            return None

        flow_id, attempts, generation, status, old_owner = row
        new_attempt = attempts + 1
        new_generation = generation + 1

        if status == "processing":
            db.execute("""
                UPDATE attempt_history
                SET outcome = 'expired'
                WHERE flow_id = ?
                  AND attempt = ?
                  AND outcome = 'claimed'
            """, (flow_id, attempts))

        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'processing',
                attempts = ?,
                generation = ?,
                lease_owner = ?,
                lease_expires = ?
            WHERE flow_id = ?
              AND attempts = ?
              AND generation = ?
              AND (
                  status = 'pending'
                  OR (
                      status = 'processing'
                      AND lease_expires <= ?
                  )
              )
        """, (
            new_attempt,
            new_generation,
            OWNER,
            now + LEASE,
            flow_id,
            attempts,
            generation,
            now
        ))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO attempt_history (
                flow_id, attempt, owner, outcome
            )
            VALUES (?, ?, ?, 'claimed')
        """, (flow_id, new_attempt, OWNER))

        db.commit()
        return flow_id, new_attempt, new_generation

    except Exception:
        db.rollback()
        raise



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


def complete(flow_id, attempt, generation, result):
    serialized = json.dumps(
        result, default=str, sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'completed',
                lease_owner = NULL,
                lease_expires = NULL
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
              AND generation = ?
              AND lease_owner = ?
              AND lease_expires > ?
        """, (
            flow_id, attempt, generation, OWNER, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (flow_id, serialized, OWNER, generation))

        db.execute("""
            UPDATE attempt_history
            SET outcome = 'completed'
            WHERE flow_id = ?
              AND attempt = ?
              AND owner = ?
              AND outcome = 'claimed'
        """, (flow_id, attempt, OWNER))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


try:
    if MODE == "crash":
        claimed = claim(TARGET)
        assert claimed is not None

        flow_id, attempt, generation = claimed

        print(
            f"CRASH flow={flow_id} "
            f"attempt={attempt} generation={generation}",
            flush=True
        )

        os._exit(42)

    elif MODE == "recover":
        terminalized = expire_exhausted()
        completed = []

        while True:
            claimed = claim()

            if claimed is None:
                break

            flow_id, attempt, generation = claimed

            result = infer_with_heartbeat(
                flow_id, attempt, generation
            )

            accepted = complete(
                flow_id, attempt, generation, result
            )

            assert accepted
            completed.append(flow_id)

        print(json.dumps({
            "terminalized": terminalized,
            "completed": completed
        }), flush=True)

    elif MODE == "stale":
        # Obsolete generation-1 token must not
        # complete either terminal flow.
        rejected = []

        for flow_id in (0, 1):
            accepted = complete(
                flow_id, 1, 1,
                {"prediction": "STALE"}
            )

            rejected.append(not accepted)

        assert all(rejected)
        print("Stale commits rejected: 2", flush=True)

    else:
        raise ValueError(MODE)

finally:
    db.close()
''',
    encoding="utf-8"
)


def run(mode, owner, target=-1, expected_exit=0):
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            mode,
            owner,
            str(target),
            str(MAX_ATTEMPTS),
            str(LEASE_SECONDS)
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
            f"{mode}/{owner}: expected exit "
            f"{expected_exit}, got {result.returncode}"
        )


print("=" * 76)
print("STEP 181 - LEASE EXPIRATION + BOUNDED RETRIES")
print("=" * 76)

print("\n[1] SIMULATE TWO CRASHES ON TRANSIENT FLOW 0")

for attempt in range(1, 3):
    run(
        "crash",
        f"transient-crash-{attempt}",
        target=0,
        expected_exit=42
    )
    time.sleep(LEASE_SECONDS + 0.3)

print("\n[2] SIMULATE THREE CRASHES ON PERMANENT FLOW 1")

for attempt in range(1, 4):
    run(
        "crash",
        f"permanent-crash-{attempt}",
        target=1,
        expected_exit=42
    )
    time.sleep(LEASE_SECONDS + 0.3)

print("\n[3] RECOVER ALL ELIGIBLE WORK")

run("recover", "recovery-worker")

print("\n[4] VERIFY TERMINAL STATES SURVIVE RESTART")

with sqlite3.connect(str(DB)) as check_db:
    before_restart = {
        table: check_db.execute(
            f"SELECT * FROM {table} ORDER BY 1"
        ).fetchall()
        for table in (
            "durable_flows",
            "inference_results",
            "dead_letters",
            "attempt_history"
        )
    }

run("recover", "recovery-worker-restart")

with sqlite3.connect(str(DB)) as check_db:
    after_restart = {
        table: check_db.execute(
            f"SELECT * FROM {table} ORDER BY 1"
        ).fetchall()
        for table in before_restart
    }

print("\n[5] VERIFY STALE WORKERS ARE FENCED")

run("stale", "obsolete-worker")

print("\n[6] FINAL DATABASE VALIDATION")

with sqlite3.connect(str(DB)) as db:
    flows = db.execute("""
        SELECT flow_id, status, attempts, generation,
               lease_owner, lease_expires
        FROM durable_flows
        ORDER BY flow_id
    """).fetchall()

    results = db.execute("""
        SELECT flow_id, result_json, owner, generation
        FROM inference_results
        ORDER BY flow_id
    """).fetchall()

    dead = db.execute("""
        SELECT flow_id, attempts, reason
        FROM dead_letters
        ORDER BY flow_id
    """).fetchall()

    history = db.execute("""
        SELECT flow_id, attempt, owner, outcome
        FROM attempt_history
        ORDER BY flow_id, attempt
    """).fetchall()

    packet_count = db.execute(
        "SELECT COUNT(*) FROM durable_packets"
    ).fetchone()[0]

flow_zero_history = [
    row for row in history if row[0] == 0
]

flow_one_history = [
    row for row in history if row[0] == 1
]

checks = {
    "all_20_flows_present": (
        [row[0] for row in flows] == list(range(20))
    ),
    "transient_flow_recovered_on_third_attempt": (
        flows[0][1:4] == ("completed", 3, 3)
    ),
    "permanent_flow_dead_lettered_after_three_crashes": (
        flows[1][1:4] == ("dead_letter", 3, 3)
    ),
    "transient_flow_history_correct": (
        [row[3] for row in flow_zero_history]
        == ["expired", "expired", "completed"]
    ),
    "permanent_flow_history_correct": (
        [row[3] for row in flow_one_history]
        == ["expired", "expired", "dead_letter"]
    ),
    "other_flows_completed_once": all(
        row[1] == "completed" and row[2] == 1
        for row in flows[2:]
    ),
    "nineteen_durable_results": (
        [row[0] for row in results]
        == [0] + list(range(2, 20))
    ),
    "exactly_one_dead_letter": (
        len(dead) == 1
        and dead[0][0] == 1
        and dead[0][1] == 3
    ),
    "dead_letter_reason_recorded": (
        len(dead) == 1
        and "Lease expired" in dead[0][2]
    ),
    "no_result_for_dead_letter": (
        1 not in [row[0] for row in results]
    ),
    "all_leases_cleared": all(
        row[4] is None and row[5] is None
        for row in flows
    ),
    "no_pending_or_processing_flows": all(
        row[1] in ("completed", "dead_letter")
        for row in flows
    ),
    "terminal_states_unchanged_after_restart": (
        before_restart == after_restart
    ),
    "all_results_valid_json": all(
        json.loads(row[1]) is not None
        for row in results
    ),
    "all_40_packets_preserved": (
        packet_count == 40
    ),
    "stale_result_not_saved": all(
        "STALE" not in row[1]
        for row in results
    )
}

print("Transient flow history:", flow_zero_history)
print("Permanent flow history:", flow_one_history)
print("Dead-letter records:", dead)
print("Completed flows:", sum(
    row[1] == "completed" for row in flows
))
print("Durable results:", len(results))
print("Packets preserved:", packet_count)

for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 181,
    "status": status,
    "max_attempts": MAX_ATTEMPTS,
    "lease_seconds": LEASE_SECONDS,
    "completed_count": sum(
        row[1] == "completed" for row in flows
    ),
    "dead_letter_count": len(dead),
    "result_count": len(results),
    "packet_count": packet_count,
    "transient_flow_history": flow_zero_history,
    "permanent_flow_history": flow_one_history,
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
print("STEP 181:", status)
print("Completed flows:", report["completed_count"])
print("Dead-lettered flows:", report["dead_letter_count"])
print("Durable results:", report["result_count"])
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 181 failed.")
