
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
