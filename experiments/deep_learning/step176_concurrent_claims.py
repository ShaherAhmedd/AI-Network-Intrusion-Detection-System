from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step176_concurrent_claims.sqlite3"
WORKER = EXP / "step176_claim_worker.py"
REPORT = EXP / "step176_concurrent_claims.json"

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

# Never overwrite an existing experimental database.
if DB.exists():
    raise RuntimeError(
        f"Test database already exists: {DB}\n"
        "Rename or archive it before rerunning STEP 176."
    )

source = sqlite3.connect(str(SOURCE))
target = sqlite3.connect(str(DB))

try:
    source.backup(target)

    with target:
        target.execute("""
            CREATE TABLE inference_results (
                flow_id INTEGER PRIMARY KEY,
                result_json TEXT NOT NULL,
                worker_id INTEGER NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE claim_log (
                flow_id INTEGER PRIMARY KEY,
                worker_id INTEGER NOT NULL
            )
        """)

        target.execute("""
            UPDATE durable_flows
            SET status = 'pending',
                attempts = 0
        """)
finally:
    source.close()
    target.close()

WORKER.write_text(
    r'''
from pathlib import Path
from scapy.all import IP
import json
import sqlite3
import sys
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

db_path = Path(sys.argv[1])
worker_id = int(sys.argv[2])

db = sqlite3.connect(str(db_path), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")

claimed = []
completed = []


def claim_next():
    # SQLite serializes write transactions.
    # The selection and claim occur atomically.
    db.execute("BEGIN IMMEDIATE")

    try:
        row = db.execute("""
            SELECT flow_id
            FROM durable_flows
            WHERE status = 'pending'
            ORDER BY flow_id
            LIMIT 1
        """).fetchone()

        if row is None:
            db.commit()
            return None

        flow_id = row[0]

        cursor = db.execute("""
            UPDATE durable_flows
            SET status = 'processing',
                attempts = attempts + 1
            WHERE flow_id = ?
              AND status = 'pending'
        """, (flow_id,))

        assert cursor.rowcount == 1

        db.execute("""
            INSERT INTO claim_log (flow_id, worker_id)
            VALUES (?, ?)
        """, (flow_id, worker_id))

        db.commit()
        return flow_id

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


def complete(flow_id, result):
    serialized = json.dumps(
        result, default=str, sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        row = db.execute("""
            SELECT status
            FROM durable_flows
            WHERE flow_id = ?
        """, (flow_id,)).fetchone()

        assert row == ("processing",)

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, worker_id
            )
            VALUES (?, ?, ?)
        """, (flow_id, serialized, worker_id))

        cursor = db.execute("""
            UPDATE durable_flows
            SET status = 'completed'
            WHERE flow_id = ?
              AND status = 'processing'
        """, (flow_id,))

        assert cursor.rowcount == 1
        db.commit()

    except Exception:
        db.rollback()
        raise


try:
    while True:
        flow_id = claim_next()

        if flow_id is None:
            # Other workers may still be processing.
            outstanding = db.execute("""
                SELECT COUNT(*)
                FROM durable_flows
                WHERE status != 'completed'
            """).fetchone()[0]

            if outstanding == 0:
                break

            time.sleep(0.02)
            continue

        claimed.append(flow_id)

        packets = reconstruct(flow_id)
        result = analyze_packet_flow(packets)

        complete(flow_id, result)
        completed.append(flow_id)

    print(json.dumps({
        "worker_id": worker_id,
        "claimed": claimed,
        "completed": completed
    }))

finally:
    db.close()
''',
    encoding="utf-8"
)

print("=" * 76)
print("STEP 176 - CONCURRENT SQLITE ATOMIC CLAIMS")
print("=" * 76)

print("\n[1] START FOUR INDEPENDENT WORKERS")

processes = []

for worker_id in range(4):
    process = subprocess.Popen(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            str(worker_id)
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT)
    )
    processes.append((worker_id, process))

worker_reports = []
worker_errors = []

for worker_id, process in processes:
    try:
        stdout, stderr = process.communicate(timeout=45)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        worker_errors.append(
            f"Worker {worker_id} timed out"
        )
        continue

    if process.returncode != 0:
        worker_errors.append({
            "worker_id": worker_id,
            "exit_code": process.returncode,
            "stderr": stderr
        })
        print(f"Worker {worker_id} failed:")
        print(stderr)
        continue

    data = json.loads(stdout.strip())
    worker_reports.append(data)

    print(
        f"Worker {worker_id}: "
        f"claimed={len(data['claimed'])}, "
        f"completed={len(data['completed'])}"
    )

print("\n[2] DATABASE VALIDATION")

db = sqlite3.connect(str(DB))

flows = db.execute("""
    SELECT flow_id, status, attempts
    FROM durable_flows
    ORDER BY flow_id
""").fetchall()

claims = db.execute("""
    SELECT flow_id, worker_id
    FROM claim_log
    ORDER BY flow_id
""").fetchall()

results = db.execute("""
    SELECT flow_id, result_json, worker_id
    FROM inference_results
    ORDER BY flow_id
""").fetchall()

packet_count = db.execute(
    "SELECT COUNT(*) FROM durable_packets"
).fetchone()[0]

db.close()

expected = list(range(20))

claimed_ids = [row[0] for row in claims]
result_ids = [row[0] for row in results]

all_worker_claims = [
    flow_id
    for worker in worker_reports
    for flow_id in worker["claimed"]
]

all_worker_completions = [
    flow_id
    for worker in worker_reports
    for flow_id in worker["completed"]
]

checks = {
    "four_workers_finished": (
        len(worker_reports) == 4
        and not worker_errors
    ),
    "all_flows_present": (
        [row[0] for row in flows] == expected
    ),
    "all_flows_completed": all(
        status == "completed"
        for _, status, _ in flows
    ),
    "each_flow_claimed_once": (
        claimed_ids == expected
        and sorted(all_worker_claims) == expected
    ),
    "each_flow_inferred_once": (
        sorted(all_worker_completions) == expected
    ),
    "each_flow_attempted_once": all(
        attempts == 1
        for _, _, attempts in flows
    ),
    "exactly_one_result_per_flow": (
        result_ids == expected
    ),
    "result_worker_matches_claim": all(
        result_worker == claim_worker
        for (_, claim_worker), (
            _, _, result_worker
        ) in zip(claims, results)
    ),
    "results_valid_json": all(
        json.loads(serialized) is not None
        for _, serialized, _ in results
    ),
    "all_packets_preserved": packet_count == 40
}

for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 176,
    "status": status,
    "worker_reports": worker_reports,
    "worker_errors": worker_errors,
    "flow_count": len(flows),
    "claim_count": len(claims),
    "result_count": len(results),
    "packet_count": packet_count,
    "checks": checks,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 176:", status)
print("Flows:", len(flows))
print("Claims:", len(claims))
print("Durable results:", len(results))
print("Packets preserved:", packet_count)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError(
        "STEP 176 failed. Review the worker errors and checks."
    )
