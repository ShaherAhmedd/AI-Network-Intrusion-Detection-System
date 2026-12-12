from pathlib import Path
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"

SOURCE_DB = EXP / "step172_packet_recovery.sqlite3"
WORKER = EXP / "step175_crash_boundary_worker.py"
REPORT = EXP / "step175_crash_boundary_report.json"

if not SOURCE_DB.exists():
    raise FileNotFoundError(SOURCE_DB)

SCENARIOS = [
    "before_inference",
    "after_inference",
    "during_transaction",
    "after_commit"
]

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
boundary = sys.argv[3]

db = sqlite3.connect(str(db_path), timeout=10)
db.execute("PRAGMA busy_timeout = 10000")


def reconstruct(flow_id):
    rows = db.execute(
        """
        SELECT position, timestamp, packet_bytes
        FROM durable_packets
        WHERE flow_id = ?
        ORDER BY position
        """,
        (flow_id,)
    ).fetchall()

    packets = []

    for position, timestamp, raw in rows:
        assert position == len(packets)

        packet = IP(raw)
        packet.time = float(timestamp)
        packets.append(packet)

    assert packets
    return packets


def process(flow_id, crash_boundary=None):
    existing = db.execute(
        """
        SELECT status
        FROM durable_flows
        WHERE flow_id = ?
        """,
        (flow_id,)
    ).fetchone()

    assert existing is not None

    if existing[0] == "completed":
        return False

    if crash_boundary == "before_inference":
        print("CRASH: before inference", flush=True)
        os._exit(42)

    packets = reconstruct(flow_id)

    result = analyze_packet_flow(packets)

    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    if crash_boundary == "after_inference":
        print(
            "CRASH: after inference, before transaction",
            flush=True
        )
        os._exit(42)

    db.execute("BEGIN IMMEDIATE")

    db.execute(
        """
        UPDATE durable_flows
        SET status = 'processing',
            attempts = attempts + 1
        WHERE flow_id = ?
          AND status != 'completed'
        """,
        (flow_id,)
    )

    db.execute(
        """
        INSERT INTO inference_results (
            flow_id, result_json
        )
        VALUES (?, ?)
        ON CONFLICT(flow_id)
        DO NOTHING
        """,
        (flow_id, serialized)
    )

    if crash_boundary == "during_transaction":
        print(
            "CRASH: result inserted but transaction uncommitted",
            flush=True
        )
        os._exit(42)

    db.execute(
        """
        UPDATE durable_flows
        SET status = 'completed'
        WHERE flow_id = ?
        """,
        (flow_id,)
    )

    db.commit()

    if crash_boundary == "after_commit":
        print(
            "CRASH: after transaction committed",
            flush=True
        )
        os._exit(42)

    return True


if mode == "interrupt":
    process(0, crash_boundary=boundary)

elif mode == "recover":
    recovered = []

    for (flow_id,) in db.execute(
        """
        SELECT flow_id
        FROM durable_flows
        WHERE status != 'completed'
        ORDER BY flow_id
        """
    ).fetchall():
        if process(flow_id):
            recovered.append(flow_id)

    print("Recovered flows:", len(recovered))
    print("Recovered flow IDs:", recovered)

elif mode == "repeat":
    # Completed flows must be skipped.
    processed = 0

    for (flow_id,) in db.execute(
        """
        SELECT flow_id
        FROM durable_flows
        ORDER BY flow_id
        """
    ).fetchall():
        if process(flow_id):
            processed += 1

    print("Flows reprocessed:", processed)
    assert processed == 0

else:
    raise ValueError(mode)

db.close()
''',
    encoding="utf-8"
)


def execute(db_path, mode, boundary, expected_exit=0):
    result = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            str(db_path),
            mode,
            boundary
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
            f"{boundary}/{mode}: "
            f"expected exit {expected_exit}, "
            f"got {result.returncode}"
        )


def prepare_database(db_path):
    # Preserve the original STEP 172 database.
    source = sqlite3.connect(str(SOURCE_DB))
    target = sqlite3.connect(str(db_path))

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


def snapshot(db_path):
    db = sqlite3.connect(str(db_path))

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

    db.close()

    return flows, results


print("=" * 76)
print("STEP 175 - IDEMPOTENCY AND CRASH BOUNDARIES")
print("=" * 76)

scenario_reports = {}

for scenario in SCENARIOS:
    print("\n" + "-" * 76)
    print("SCENARIO:", scenario)
    print("-" * 76)

    db_path = EXP / (
        f"step175_{scenario}.sqlite3"
    )

    if db_path.exists():
        db_path.unlink()

    prepare_database(db_path)

    print("\n[1] INTERRUPT")
    execute(
        db_path,
        "interrupt",
        scenario,
        expected_exit=42
    )

    before_flows, before_results = snapshot(db_path)

    before_status = before_flows[0][1]
    before_attempts = before_flows[0][2]
    before_result_count = len(before_results)

    print("Flow 0 status:", before_status)
    print("Flow 0 attempts:", before_attempts)
    print("Durable results:", before_result_count)

    if scenario == "after_commit":
        assert before_status == "completed"
        assert before_attempts == 1
        assert before_result_count == 1
    else:
        assert before_status == "pending"
        assert before_attempts == 0
        assert before_result_count == 0

    print("\n[2] RECOVER")
    execute(db_path, "recover", scenario)

    flows, results = snapshot(db_path)

    result_hashes_before_repeat = {
        flow_id: hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()
        for flow_id, serialized in results
    }

    print("\n[3] REPEAT RECOVERY")
    execute(db_path, "repeat", scenario)

    final_flows, final_results = snapshot(db_path)

    result_hashes_after_repeat = {
        flow_id: hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()
        for flow_id, serialized in final_results
    }

    flow_ids = [row[0] for row in final_flows]
    result_ids = [row[0] for row in final_results]

    checks = {
        "all_flows_present": (
            flow_ids == list(range(20))
        ),
        "all_flows_completed": all(
            status == "completed"
            for _, status, _ in final_flows
        ),
        "one_result_per_flow": (
            result_ids == list(range(20))
        ),
        "completed_results_unchanged": (
            result_hashes_before_repeat
            == result_hashes_after_repeat
        ),
        "completed_flows_not_reprocessed": (
            final_flows == flows
        ),
        "attempt_counts_correct": all(
            attempts == 1
            for _, _, attempts in final_flows
        )
    }

    scenario_status = (
        "PASS" if all(checks.values()) else "FAIL"
    )

    print("\n[4] VALIDATION")
    for name, passed in checks.items():
        print(
            f"{name}: {'PASS' if passed else 'FAIL'}"
        )

    print("Scenario result:", scenario_status)

    scenario_reports[scenario] = {
        "status": scenario_status,
        "before_recovery": {
            "flow_0_status": before_status,
            "flow_0_attempts": before_attempts,
            "result_count": before_result_count
        },
        "final_flow_count": len(final_flows),
        "final_result_count": len(final_results),
        "checks": checks,
        "database": str(db_path)
    }

overall = (
    "PASS"
    if all(
        item["status"] == "PASS"
        for item in scenario_reports.values()
    )
    else "FAIL"
)

report = {
    "step": 175,
    "status": overall,
    "scenarios": scenario_reports,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 175:", overall)
print("Scenarios passed:", sum(
    item["status"] == "PASS"
    for item in scenario_reports.values()
), "/", len(SCENARIOS))
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if overall != "PASS":
    raise AssertionError("STEP 175 failed.")
