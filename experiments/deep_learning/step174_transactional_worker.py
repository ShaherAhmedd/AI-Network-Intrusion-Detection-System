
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
