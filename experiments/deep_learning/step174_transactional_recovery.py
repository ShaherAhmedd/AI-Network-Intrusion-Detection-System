from pathlib import Path
import json
import sqlite3
import subprocess
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"

SOURCE_DB = EXP / "step172_packet_recovery.sqlite3"
TEST_DB = EXP / "step174_transactional_recovery.sqlite3"
WORKER = EXP / "step174_transactional_worker.py"
REPORT = EXP / "step174_transactional_recovery.json"

if not SOURCE_DB.exists():
    raise FileNotFoundError(SOURCE_DB)

# Copy STEP 172 data into an isolated experimental database.
if TEST_DB.exists():
    TEST_DB.unlink()

source = sqlite3.connect(str(SOURCE_DB))
target = sqlite3.connect(str(TEST_DB))

source.backup(target)
source.close()

with target:
    target.execute("""
        CREATE TABLE IF NOT EXISTS inference_results (
            flow_id INTEGER PRIMARY KEY,
            result_json TEXT NOT NULL,
            FOREIGN KEY(flow_id)
                REFERENCES durable_flows(flow_id)
        )
    """)

    target.execute("""
        UPDATE durable_flows
        SET status = 'pending',
            attempts = 0
    """)

target.close()

WORKER.write_text(
    r'''
from pathlib import Path
from scapy.all import IP
import json
import os
import sqlite3
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

db_path = Path(sys.argv[1])
mode = sys.argv[2]

connection = sqlite3.connect(str(db_path), timeout=10)
connection.execute("PRAGMA busy_timeout = 10000")


def reconstruct_flow(flow_id):
    rows = connection.execute(
        """
        SELECT position, timestamp, packet_bytes
        FROM durable_packets
        WHERE flow_id = ?
        ORDER BY position
        """,
        (flow_id,)
    ).fetchall()

    assert rows, f"Empty flow: {flow_id}"

    packets = []

    for position, timestamp, raw in rows:
        assert position == len(packets)

        packet = IP(raw)
        packet.time = float(timestamp)
        packets.append(packet)

    return packets


def process_flow(flow_id, crash_before_commit=False):
    # Inference runs before the transaction.
    # No completion is recorded until its result is durable.
    packets = reconstruct_flow(flow_id)
    result = analyze_packet_flow(packets)

    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    connection.execute("BEGIN IMMEDIATE")

    connection.execute(
        """
        UPDATE durable_flows
        SET status = 'processing',
            attempts = attempts + 1
        WHERE flow_id = ?
          AND status != 'completed'
        """,
        (flow_id,)
    )

    if crash_before_commit:
        print(
            f"Simulating crash before flow {flow_id} commit",
            flush=True
        )

        # Abrupt process termination: SQLite must roll
        # back the uncommitted transaction on restart.
        os._exit(42)

    connection.execute(
        """
        INSERT INTO inference_results (
            flow_id, result_json
        )
        VALUES (?, ?)
        ON CONFLICT(flow_id)
        DO UPDATE SET result_json = excluded.result_json
        """,
        (flow_id, serialized)
    )

    connection.execute(
        """
        UPDATE durable_flows
        SET status = 'completed'
        WHERE flow_id = ?
        """,
        (flow_id,)
    )

    connection.commit()


if mode == "interrupt":
    for flow_id in range(3):
        process_flow(flow_id)
        print(f"Committed flow {flow_id}", flush=True)

    process_flow(3, crash_before_commit=True)

elif mode == "recover":
    pending = connection.execute(
        """
        SELECT flow_id
        FROM durable_flows
        WHERE status != 'completed'
        ORDER BY flow_id
        """
    ).fetchall()

    recovered_ids = []

    for (flow_id,) in pending:
        process_flow(flow_id)
        recovered_ids.append(flow_id)

    print("Recovered flow IDs:", recovered_ids)
    print("Recovered flow count:", len(recovered_ids))

else:
    raise ValueError(f"Unknown mode: {mode}")

connection.close()
''',
    encoding="utf-8"
)


def run(mode, expected_exit=0):
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(TEST_DB),
            mode
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT)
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


def snapshot():
    db = sqlite3.connect(str(TEST_DB))

    flows = db.execute(
        """
        SELECT flow_id, status, attempts
        FROM durable_flows
        ORDER BY flow_id
        """
    ).fetchall()

    results = db.execute(
        """
        SELECT flow_id, result_json
        FROM inference_results
        ORDER BY flow_id
        """
    ).fetchall()

    packet_count = db.execute(
        "SELECT COUNT(*) FROM durable_packets"
    ).fetchone()[0]

    db.close()

    return flows, results, packet_count


print("=" * 76)
print("STEP 174 - TRANSACTIONAL INFERENCE CRASH RECOVERY")
print("=" * 76)

print("\n[1] INITIAL DATABASE")
flows, results, packet_count = snapshot()

assert len(flows) == 20
assert packet_count == 40
assert not results

print("Flows:", len(flows))
print("Packets:", packet_count)
print("Saved results:", len(results))

print("\n[2] SIMULATED PROCESS CRASH")
run("interrupt", expected_exit=42)

flows, results, packet_count = snapshot()

completed_before = [
    flow_id
    for flow_id, status, _ in flows
    if status == "completed"
]

result_ids_before = [
    flow_id
    for flow_id, _ in results
]

print("Committed flows:", completed_before)
print("Durable results:", result_ids_before)
print("Interrupted flow state:", flows[3])

assert completed_before == [0, 1, 2]
assert result_ids_before == [0, 1, 2]
assert flows[3][1] == "pending"
assert flows[3][2] == 0

print("Uncommitted transaction rolled back: YES")

print("\n[3] RECOVERY IN NEW PROCESS")
run("recover")

flows, results, packet_count = snapshot()

flow_ids = [row[0] for row in flows]
result_ids = [row[0] for row in results]

valid_results = []

for flow_id, serialized in results:
    parsed = json.loads(serialized)
    valid_results.append(parsed is not None)

checks = {
    "all_20_flows_present": flow_ids == list(range(20)),
    "all_40_packets_preserved": packet_count == 40,
    "all_flows_completed": all(
        status == "completed"
        for _, status, _ in flows
    ),
    "exactly_one_result_per_flow": (
        result_ids == list(range(20))
    ),
    "all_results_valid_json": all(valid_results),
    "committed_flows_not_reprocessed": all(
        attempts == 1
        for _, _, attempts in flows[:3]
    ),
    "interrupted_flow_recovered": (
        flows[3][1] == "completed"
        and flows[3][2] == 1
    ),
    "remaining_flows_processed_once": all(
        attempts == 1
        for _, _, attempts in flows[4:]
    )
}

status = "PASS" if all(checks.values()) else "FAIL"

print("\n[4] TRANSACTIONAL VALIDATION")
print("Completed flows:", len([
    row for row in flows if row[1] == "completed"
]))
print("Durable inference results:", len(results))
print("Preserved packets:", packet_count)

for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

report = {
    "step": 174,
    "status": status,
    "flow_count": len(flows),
    "packet_count": packet_count,
    "durable_result_count": len(results),
    "checks": checks,
    "database": str(TEST_DB),
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 174:", status)
print("Database:", TEST_DB)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError("STEP 174 failed.")
