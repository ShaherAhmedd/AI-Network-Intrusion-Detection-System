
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
