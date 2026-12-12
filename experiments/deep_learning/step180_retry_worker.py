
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
