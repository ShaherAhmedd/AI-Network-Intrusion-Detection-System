from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step178_lease_renewal.sqlite3"
WORKER = EXP / "step178_lease_worker.py"
REPORT = EXP / "step178_lease_renewal.json"

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

if DB.exists():
    raise RuntimeError(
        f"Experimental database already exists: {DB}\n"
        "Archive or rename it before rerunning STEP 178."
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
                owner TEXT NOT NULL,
                generation INTEGER NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE claim_history (
                claim_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                owner TEXT NOT NULL,
                generation INTEGER NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE renewal_history (
                renewal_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                owner TEXT NOT NULL,
                generation INTEGER NOT NULL,
                renewed_at REAL NOT NULL,
                expires_at REAL NOT NULL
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

LEASE = 1.5
HEARTBEAT_INTERVAL = 0.25


def connect():
    db = sqlite3.connect(str(DB), timeout=15)
    db.execute("PRAGMA busy_timeout = 15000")
    return db


def claim(db, owner):
    db.execute("BEGIN IMMEDIATE")
    try:
        now = time.time()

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

        updated = db.execute("""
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
            owner, now + LEASE, generation,
            flow_id, old_generation, now
        ))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO claim_history (
                flow_id, owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, owner, generation))

        db.commit()
        return flow_id, generation

    except Exception:
        db.rollback()
        raise


def renew(db, flow_id, owner, generation):
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()
        expiry = now + LEASE

        updated = db.execute("""
            UPDATE durable_flows
            SET lease_expires = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            expiry, flow_id, owner, generation, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO renewal_history (
                flow_id, owner, generation,
                renewed_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            flow_id, owner, generation, now, expiry
        ))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


def reconstruct(db, flow_id):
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


def complete(db, flow_id, owner, generation, result):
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
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            flow_id, owner, generation, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (
            flow_id, serialized, owner, generation
        ))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


def heartbeat(flow_id, generation, stop_event, failures):
    db = connect()

    try:
        while not stop_event.wait(HEARTBEAT_INTERVAL):
            try:
                if not renew(db, flow_id, OWNER, generation):
                    failures.append("ownership_lost")
                    return
            except Exception as exc:
                failures.append(repr(exc))
                return
    finally:
        db.close()


db = connect()

try:
    if MODE == "slow":
        claimed = claim(db, OWNER)
        assert claimed is not None

        flow_id, generation = claimed
        assert flow_id == 0

        print(
            f"SLOW_CLAIMED flow={flow_id} generation={generation}",
            flush=True
        )

        stop_event = threading.Event()
        failures = []

        thread = threading.Thread(
            target=heartbeat,
            args=(flow_id, generation, stop_event, failures),
            daemon=True
        )

        thread.start()

        try:
            result = analyze_packet_flow(
                reconstruct(db, flow_id)
            )

            # Simulate inference exceeding the initial
            # lease duration while heartbeat renews.
            time.sleep(4.0)

        finally:
            stop_event.set()
            thread.join(timeout=5)

        assert not thread.is_alive()
        assert not failures, failures

        accepted = complete(
            db, flow_id, OWNER, generation, result
        )

        assert accepted

        print(
            "Slow inference completed with valid ownership",
            flush=True
        )

    elif MODE == "competitor":
        completed = []
        deadline = time.monotonic() + 35

        while time.monotonic() < deadline:
            claimed = claim(db, OWNER)

            if claimed is None:
                remaining = db.execute("""
                    SELECT COUNT(*)
                    FROM durable_flows
                    WHERE status != 'completed'
                """).fetchone()[0]

                if remaining == 0:
                    break

                time.sleep(0.05)
                continue

            flow_id, generation = claimed

            # Ordinary inference is expected to fit
            # inside the lease for this small test.
            result = analyze_packet_flow(
                reconstruct(db, flow_id)
            )

            accepted = complete(
                db, flow_id, OWNER, generation, result
            )

            assert accepted, (
                f"Competitor {OWNER} lost flow {flow_id}"
            )

            completed.append(flow_id)

        remaining = db.execute("""
            SELECT COUNT(*)
            FROM durable_flows
            WHERE status != 'completed'
        """).fetchone()[0]

        assert remaining == 0

        print(json.dumps({
            "owner": OWNER,
            "completed": completed
        }), flush=True)

    elif MODE == "stale":
        accepted_renewal = renew(
            db, 0, "obsolete-worker", 1
        )

        accepted_completion = complete(
            db, 0, "obsolete-worker", 1,
            {"prediction": "STALE"}
        )

        print(json.dumps({
            "stale_renewal_accepted": accepted_renewal,
            "stale_completion_accepted": accepted_completion
        }), flush=True)

        assert not accepted_renewal
        assert not accepted_completion

    else:
        raise ValueError(MODE)

finally:
    db.close()
''',
    encoding="utf-8"
)


def launch(mode, owner):
    return subprocess.Popen(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            mode,
            owner
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT)
    )


def collect(name, process, timeout=50):
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        raise RuntimeError(f"{name} timed out")

    if stdout:
        print(f"\n{name} output:")
        print(stdout.strip())

    if process.returncode != 0:
        raise RuntimeError(
            f"{name} failed (exit {process.returncode}):\n{stderr}"
        )

    return stdout


print("=" * 76)
print("STEP 178 - LEASE RENEWAL AND CONCURRENT RECOVERY")
print("=" * 76)

print("\n[1] START SLOW WORKER")

slow = launch("slow", "slow-worker")

# Wait for the slow worker to claim flow 0
# before launching competing workers.
claimed = False
deadline = time.monotonic() + 15

while time.monotonic() < deadline:
    with sqlite3.connect(str(DB)) as db:
        row = db.execute("""
            SELECT status, lease_owner
            FROM durable_flows
            WHERE flow_id = 0
        """).fetchone()

    if row == ("processing", "slow-worker"):
        claimed = True
        break

    if slow.poll() is not None:
        break

    time.sleep(0.05)

if not claimed:
    stdout, stderr = slow.communicate()
    raise RuntimeError(
        "Slow worker did not claim flow 0.\n"
        + stdout + "\n" + stderr
    )

print("Slow worker owns flow 0")

print("\n[2] START THREE COMPETING WORKERS")

competitors = [
    (
        f"competitor-{index}",
        launch("competitor", f"competitor-{index}")
    )
    for index in range(3)
]

processes = [("slow-worker", slow)] + competitors

try:
    for name, process in processes:
        collect(name, process)
except Exception:
    for _, process in processes:
        if process.poll() is None:
            process.kill()
    for _, process in processes:
        process.communicate()
    raise

print("\n[3] TEST OBSOLETE OWNERSHIP TOKEN")

stale = launch("stale", "obsolete-worker")
collect("stale-worker", stale)

print("\n[4] VALIDATE DURABLE DATABASE")

db = sqlite3.connect(str(DB))

flows = db.execute("""
    SELECT flow_id, status, attempts,
           lease_owner, lease_expires, generation
    FROM durable_flows
    ORDER BY flow_id
""").fetchall()

results = db.execute("""
    SELECT flow_id, result_json, owner, generation
    FROM inference_results
    ORDER BY flow_id
""").fetchall()

claims = db.execute("""
    SELECT flow_id, owner, generation
    FROM claim_history
    ORDER BY claim_id
""").fetchall()

renewals = db.execute("""
    SELECT flow_id, owner, generation,
           renewed_at, expires_at
    FROM renewal_history
    ORDER BY renewal_id
""").fetchall()

packet_count = db.execute(
    "SELECT COUNT(*) FROM durable_packets"
).fetchone()[0]

db.close()

slow_renewals = [
    row for row in renewals
    if row[0] == 0 and row[1] == "slow-worker"
]

flow_zero_claims = [
    row for row in claims if row[0] == 0
]

result_ids = [row[0] for row in results]
claim_ids = [row[0] for row in claims]

checks = {
    "all_20_flows_completed": (
        len(flows) == 20
        and all(row[1] == "completed" for row in flows)
    ),
    "exactly_one_result_per_flow": (
        result_ids == list(range(20))
    ),
    "exactly_one_claim_per_flow": (
        sorted(claim_ids) == list(range(20))
    ),
    "slow_flow_not_reclaimed": (
        flow_zero_claims == [(0, "slow-worker", 1)]
    ),
    "slow_flow_renewed_multiple_times": (
        len(slow_renewals) >= 4
    ),
    "slow_result_owned_by_original_worker": (
        results[0][2] == "slow-worker"
        and results[0][3] == 1
    ),
    "no_unnecessary_retries": all(
        row[2] == 1 for row in flows
    ),
    "all_leases_cleared": all(
        row[3] is None and row[4] is None
        for row in flows
    ),
    "no_stale_result_overwrite": (
        "STALE" not in results[0][1]
    ),
    "all_40_packets_preserved": (
        packet_count == 40
    ),
    "results_are_valid_json": all(
        json.loads(row[1]) is not None
        for row in results
    )
}

print("Flow 0 claims:", flow_zero_claims)
print("Flow 0 lease renewals:", len(slow_renewals))
print("Total claims:", len(claims))
print("Durable results:", len(results))
print("Packets preserved:", packet_count)

for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 178,
    "status": status,
    "flow_count": len(flows),
    "result_count": len(results),
    "claim_count": len(claims),
    "slow_renewal_count": len(slow_renewals),
    "packet_count": packet_count,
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
print("STEP 178:", status)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 178 failed.")
