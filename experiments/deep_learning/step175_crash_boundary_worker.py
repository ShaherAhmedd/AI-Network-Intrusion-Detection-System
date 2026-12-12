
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
