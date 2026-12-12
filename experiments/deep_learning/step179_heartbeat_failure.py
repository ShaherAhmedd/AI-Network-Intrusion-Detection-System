from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step179_heartbeat_failure.sqlite3"
WORKER = EXP / "step179_heartbeat_worker.py"
REPORT = EXP / "step179_heartbeat_failure.json"

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

if DB.exists():
    raise RuntimeError(
        f"Experimental database already exists: {DB}\n"
        "Archive or rename it before rerunning STEP 179."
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
import sqlite3
import sys
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

DB = Path(sys.argv[1])
MODE = sys.argv[2]
OWNER = sys.argv[3]

LEASE_SECONDS = 1.5

db = sqlite3.connect(str(DB), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")


def claim():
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

        flow_id, previous_generation = row
        generation = previous_generation + 1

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
            OWNER,
            now + LEASE_SECONDS,
            generation,
            flow_id,
            previous_generation,
            now
        ))

        assert cursor.rowcount == 1

        db.execute("""
            INSERT INTO claim_history (
                flow_id, owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, OWNER, generation))

        db.commit()
        return flow_id, generation

    except Exception:
        db.rollback()
        raise


def renew(flow_id, generation):
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        cursor = db.execute("""
            UPDATE durable_flows
            SET lease_expires = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            now + LEASE_SECONDS,
            flow_id,
            OWNER,
            generation,
            now
        ))

        if cursor.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO renewal_history (
                flow_id, owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, OWNER, generation))

        db.commit()
        return True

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


def complete(flow_id, generation, result):
    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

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
            OWNER,
            generation,
            now
        ))

        if cursor.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (
            flow_id,
            serialized,
            OWNER,
            generation
        ))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


try:
    if MODE == "faulty":
        claimed = claim()
        assert claimed is not None

        flow_id, generation = claimed
        assert flow_id == 0
        assert generation == 1

        result = analyze_packet_flow(
            reconstruct(flow_id)
        )

        # Simulate one successful heartbeat followed
        # by a permanent heartbeat failure.
        assert renew(flow_id, generation)

        print(
            "Heartbeat succeeded once; "
            "renewal now deliberately disabled",
            flush=True
        )

        # The inference worker remains alive.
        # It does not renew ownership again.
        time.sleep(4.0)

        accepted = complete(
            flow_id,
            generation,
            result
        )

        print(
            "Original worker stale commit accepted:",
            accepted,
            flush=True
        )

        assert accepted is False

    elif MODE == "recovery":
        completed = []
        deadline = time.monotonic() + 45

        while time.monotonic() < deadline:
            claimed = claim()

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

            result = analyze_packet_flow(
                reconstruct(flow_id)
            )

            accepted = complete(
                flow_id,
                generation,
                result
            )

            assert accepted, (
                f"Recovery lost ownership of flow {flow_id}"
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

    elif MODE == "obsolete_renewal":
        accepted = renew(0, 1)

        print(
            "Obsolete renewal accepted:",
            accepted,
            flush=True
        )

        assert accepted is False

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


def collect(name, process, timeout=60):
    try:
        stdout, stderr = process.communicate(
            timeout=timeout
        )
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise RuntimeError(f"{name} timed out")

    if stdout:
        print(f"\n{name}:")
        print(stdout.strip())

    if process.returncode != 0:
        raise RuntimeError(
            f"{name} exited with {process.returncode}\n"
            f"{stderr}"
        )

    return stdout


print("=" * 76)
print("STEP 179 - HEARTBEAT FAILURE AND FENCED RECOVERY")
print("=" * 76)

print("\n[1] START WORKER WITH INJECTED HEARTBEAT FAILURE")

faulty = launch("faulty", "faulty-worker")
recovery = None

try:
    # Wait until the original worker has claimed flow 0
    # and successfully renewed exactly once.
    observed = False
    deadline = time.monotonic() + 15

    while time.monotonic() < deadline:
        with sqlite3.connect(str(DB)) as check_db:
            row = check_db.execute("""
                SELECT status, lease_owner, generation
                FROM durable_flows
                WHERE flow_id = 0
            """).fetchone()

            renewal_count = check_db.execute("""
                SELECT COUNT(*)
                FROM renewal_history
                WHERE flow_id = 0
                  AND owner = 'faulty-worker'
            """).fetchone()[0]

        if (
            row == ("processing", "faulty-worker", 1)
            and renewal_count == 1
        ):
            observed = True
            break

        if faulty.poll() is not None:
            break

        time.sleep(0.05)

    if not observed:
        raise RuntimeError(
            "Faulty worker did not complete its first renewal"
        )

    print("Flow 0 claimed by faulty-worker")
    print("One successful heartbeat recorded")
    print("Further heartbeats disabled")

    print("\n[2] START COMPETING RECOVERY WORKER")

    recovery = launch("recovery", "recovery-worker")

    recovery_output = collect(
        "recovery-worker",
        recovery
    )

    print("\n[3] VERIFY ORIGINAL WORKER IS FENCED")

    faulty_output = collect(
        "faulty-worker",
        faulty
    )

    assert (
        "Original worker stale commit accepted: False"
        in faulty_output
    )

    print("\n[4] VERIFY OBSOLETE LEASE CANNOT BE RENEWED")

    stale = launch(
        "obsolete_renewal",
        "faulty-worker"
    )

    stale_output = collect(
        "obsolete-renewal",
        stale
    )

    assert "Obsolete renewal accepted: False" in stale_output

finally:
    for process in [faulty, recovery]:
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate()

print("\n[5] DATABASE VALIDATION")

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
    SELECT flow_id, owner, generation
    FROM renewal_history
    ORDER BY renewal_id
""").fetchall()

packet_count = db.execute(
    "SELECT COUNT(*) FROM durable_packets"
).fetchone()[0]

db.close()

flow_zero_claims = [
    row for row in claims if row[0] == 0
]

faulty_renewals = [
    row for row in renewals
    if row[0] == 0 and row[1] == "faulty-worker"
]

checks = {
    "all_20_flows_completed": (
        len(flows) == 20
        and all(row[1] == "completed" for row in flows)
    ),
    "exactly_one_result_per_flow": (
        [row[0] for row in results] == list(range(20))
    ),
    "failed_heartbeat_stopped_renewal": (
        len(faulty_renewals) == 1
    ),
    "expired_flow_reclaimed": (
        flow_zero_claims == [
            (0, "faulty-worker", 1),
            (0, "recovery-worker", 2)
        ]
    ),
    "reclaimed_flow_attempted_twice": (
        flows[0][2] == 2
        and flows[0][5] == 2
    ),
    "recovered_result_has_current_owner": (
        results[0][2] == "recovery-worker"
        and results[0][3] == 2
    ),
    "other_flows_claimed_once": all(
        row[2] == 1 for row in flows[1:]
    ),
    "all_leases_cleared": all(
        row[3] is None and row[4] is None
        for row in flows
    ),
    "all_results_valid_json": all(
        json.loads(row[1]) is not None
        for row in results
    ),
    "all_40_packets_preserved": (
        packet_count == 40
    )
}

print("Flow 0 claim history:", flow_zero_claims)
print("Faulty-worker renewals:", len(faulty_renewals))
print("Completed flows:", sum(
    row[1] == "completed" for row in flows
))
print("Durable results:", len(results))
print("Packets preserved:", packet_count)

for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 179,
    "status": status,
    "flow_count": len(flows),
    "result_count": len(results),
    "packet_count": packet_count,
    "flow_zero_claim_history": flow_zero_claims,
    "faulty_worker_renewals": len(faulty_renewals),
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
print("STEP 179:", status)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 179 failed.")
