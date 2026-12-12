from pathlib import Path
import json
import sqlite3
import subprocess
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
SOURCE = EXP / "step172_packet_recovery.sqlite3"
DB = EXP / "step180_bounded_retries.sqlite3"
WORKER = EXP / "step180_retry_worker.py"
REPORT = EXP / "step180_bounded_retries.json"

MAX_ATTEMPTS = 3

if not SOURCE.exists():
    raise FileNotFoundError(SOURCE)

if DB.exists():
    raise RuntimeError(
        f"Experimental database already exists: {DB}\n"
        "Archive or rename it before rerunning STEP 180."
    )

source = sqlite3.connect(str(SOURCE))
target = sqlite3.connect(str(DB))

try:
    source.backup(target)

    with target:
        target.execute("""
            CREATE TABLE inference_results (
                flow_id INTEGER PRIMARY KEY,
                result_json TEXT NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE dead_letters (
                flow_id INTEGER PRIMARY KEY,
                attempts INTEGER NOT NULL,
                error_type TEXT NOT NULL,
                error_message TEXT NOT NULL
            )
        """)

        target.execute("""
            CREATE TABLE attempt_history (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id INTEGER NOT NULL,
                attempt INTEGER NOT NULL,
                outcome TEXT NOT NULL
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

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

DB = Path(sys.argv[1])
MAX_ATTEMPTS = int(sys.argv[2])

db = sqlite3.connect(str(DB), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")


def claim_next():
    db.execute("BEGIN IMMEDIATE")

    try:
        row = db.execute("""
            SELECT flow_id, attempts
            FROM durable_flows
            WHERE status = 'pending'
              AND attempts < ?
            ORDER BY flow_id
            LIMIT 1
        """, (MAX_ATTEMPTS,)).fetchone()

        if row is None:
            db.commit()
            return None

        flow_id, previous_attempts = row
        attempt = previous_attempts + 1

        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'processing',
                attempts = ?
            WHERE flow_id = ?
              AND status = 'pending'
              AND attempts = ?
        """, (
            attempt, flow_id, previous_attempts
        ))

        assert updated.rowcount == 1
        db.commit()

        return flow_id, attempt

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


def run_inference(flow_id, attempt):
    # Controlled fault injection:
    # Flow 0 fails twice, then succeeds.
    # Flow 1 fails permanently.
    # All other flows use real inference.
    if flow_id == 0 and attempt <= 2:
        raise RuntimeError(
            "Injected transient inference failure"
        )

    if flow_id == 1:
        raise RuntimeError(
            "Injected permanent inference failure"
        )

    return analyze_packet_flow(
        reconstruct(flow_id)
    )


def finalize_success(flow_id, attempt, result):
    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    with db:
        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'completed'
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
        """, (flow_id, attempt))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json
            )
            VALUES (?, ?)
        """, (flow_id, serialized))

        db.execute("""
            INSERT INTO attempt_history (
                flow_id, attempt, outcome
            )
            VALUES (?, ?, 'completed')
        """, (flow_id, attempt))


def finalize_failure(flow_id, attempt, exc):
    exhausted = attempt >= MAX_ATTEMPTS
    next_status = (
        "dead_letter" if exhausted else "pending"
    )

    with db:
        updated = db.execute("""
            UPDATE durable_flows
            SET status = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
        """, (next_status, flow_id, attempt))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO attempt_history (
                flow_id, attempt, outcome
            )
            VALUES (?, ?, ?)
        """, (
            flow_id,
            attempt,
            "dead_letter" if exhausted else "retry"
        ))

        if exhausted:
            db.execute("""
                INSERT INTO dead_letters (
                    flow_id,
                    attempts,
                    error_type,
                    error_message
                )
                VALUES (?, ?, ?, ?)
            """, (
                flow_id,
                attempt,
                type(exc).__name__,
                str(exc)
            ))


processed_attempts = 0

try:
    while True:
        claim = claim_next()

        if claim is None:
            break

        flow_id, attempt = claim
        processed_attempts += 1

        try:
            result = run_inference(flow_id, attempt)
        except Exception as exc:
            finalize_failure(flow_id, attempt, exc)
            print(
                f"Flow {flow_id}: attempt {attempt} "
                f"failed ({type(exc).__name__})",
                flush=True
            )
        else:
            finalize_success(flow_id, attempt, result)
            print(
                f"Flow {flow_id}: completed "
                f"on attempt {attempt}",
                flush=True
            )

    print(
        "Total attempts processed:",
        processed_attempts,
        flush=True
    )

finally:
    db.close()
''',
    encoding="utf-8"
)


def execute():
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(DB),
            str(MAX_ATTEMPTS)
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=90
    )

    if result.stdout:
        print(result.stdout, end="")

    if result.returncode != 0:
        print(result.stderr)
        raise RuntimeError(
            f"Retry worker exited with {result.returncode}"
        )

    return result.stdout


def snapshot():
    db = sqlite3.connect(str(DB))

    flows = db.execute("""
        SELECT flow_id, status, attempts
        FROM durable_flows
        ORDER BY flow_id
    """).fetchall()

    results = db.execute("""
        SELECT flow_id, result_json
        FROM inference_results
        ORDER BY flow_id
    """).fetchall()

    dead = db.execute("""
        SELECT flow_id, attempts,
               error_type, error_message
        FROM dead_letters
        ORDER BY flow_id
    """).fetchall()

    history = db.execute("""
        SELECT flow_id, attempt, outcome
        FROM attempt_history
        ORDER BY event_id
    """).fetchall()

    packet_count = db.execute(
        "SELECT COUNT(*) FROM durable_packets"
    ).fetchone()[0]

    db.close()

    return flows, results, dead, history, packet_count


print("=" * 76)
print("STEP 180 - BOUNDED RETRIES AND DEAD-LETTER HANDLING")
print("=" * 76)

print("\n[1] RUN REAL INFERENCE WITH INJECTED FAILURES")
execute()

flows, results, dead, history, packet_count = snapshot()

print("\n[2] VALIDATE RETRY BEHAVIOR")

flow_zero_history = [
    row for row in history if row[0] == 0
]

flow_one_history = [
    row for row in history if row[0] == 1
]

print("Transient flow history:", flow_zero_history)
print("Permanent flow history:", flow_one_history)
print("Dead-letter records:", dead)

print("\n[3] VERIFY TERMINAL STATES SURVIVE RESTART")

before_restart = snapshot()
second_output = execute()
after_restart = snapshot()

print("\n[4] FINAL VALIDATION")

expected_completed = [
    flow_id for flow_id in range(20)
    if flow_id != 1
]

checks = {
    "all_20_flows_present": (
        [row[0] for row in flows] == list(range(20))
    ),
    "transient_failure_recovered": (
        flows[0] == (0, "completed", 3)
    ),
    "permanent_failure_dead_lettered": (
        flows[1] == (1, "dead_letter", 3)
    ),
    "transient_retry_history_correct": (
        flow_zero_history == [
            (0, 1, "retry"),
            (0, 2, "retry"),
            (0, 3, "completed")
        ]
    ),
    "permanent_retry_history_correct": (
        flow_one_history == [
            (1, 1, "retry"),
            (1, 2, "retry"),
            (1, 3, "dead_letter")
        ]
    ),
    "all_other_flows_completed_once": all(
        status == "completed" and attempts == 1
        for _, status, attempts in flows[2:]
    ),
    "nineteen_durable_results": (
        [row[0] for row in results]
        == expected_completed
    ),
    "exactly_one_dead_letter": (
        len(dead) == 1
        and dead[0][0] == 1
        and dead[0][1] == 3
    ),
    "dead_letter_has_error_details": (
        len(dead) == 1
        and dead[0][2] == "RuntimeError"
        and "permanent" in dead[0][3]
    ),
    "no_result_for_dead_letter": (
        1 not in [row[0] for row in results]
    ),
    "all_results_valid_json": all(
        json.loads(serialized) is not None
        for _, serialized in results
    ),
    "all_40_packets_preserved": (
        packet_count == 40
    ),
    "no_processing_or_pending_flows": all(
        status in ("completed", "dead_letter")
        for _, status, _ in flows
    ),
    "restart_did_not_reprocess_terminal_flows": (
        before_restart == after_restart
        and "Total attempts processed: 0"
        in second_output
    )
}

for name, passed in checks.items():
    print(
        f"{name}: {'PASS' if passed else 'FAIL'}"
    )

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 180,
    "status": status,
    "max_attempts": MAX_ATTEMPTS,
    "flow_count": len(flows),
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
print("STEP 180:", status)
print("Completed flows:", report["completed_count"])
print("Dead-lettered flows:", report["dead_letter_count"])
print("Durable results:", len(results))
print("Packets preserved:", packet_count)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 180 failed.")
