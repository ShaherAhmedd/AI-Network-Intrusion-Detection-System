
from pathlib import Path
from scapy.all import IP
import json
import os
import sqlite3
import sys
import time
import uuid

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

db_path = Path(sys.argv[1])
mode = sys.argv[2]

db = sqlite3.connect(str(db_path), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")

LEASE_SECONDS = 2.0


def claim_next(owner):
    now = time.time()

    db.execute("BEGIN IMMEDIATE")

    try:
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
            owner,
            now + LEASE_SECONDS,
            generation,
            flow_id,
            old_generation,
            now
        ))

        assert cursor.rowcount == 1

        db.execute("""
            INSERT INTO claim_history (
                flow_id, lease_owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, owner, generation))

        db.commit()

        return flow_id, generation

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


def complete(flow_id, owner, generation, result):
    serialized = json.dumps(
        result,
        default=str,
        sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        row = db.execute("""
            SELECT status, lease_owner,
                   generation, lease_expires
            FROM durable_flows
            WHERE flow_id = ?
        """, (flow_id,)).fetchone()

        authorized = (
            row is not None
            and row[0] == "processing"
            and row[1] == owner
            and row[2] == generation
            and row[3] is not None
            and row[3] > now
        )

        if not authorized:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json,
                lease_owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (
            flow_id,
            serialized,
            owner,
            generation
        ))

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
            owner,
            generation,
            now
        ))

        assert cursor.rowcount == 1
        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


if mode == "crash":
    owner = "crashed-worker"
    claim = claim_next(owner)

    assert claim is not None
    flow_id, generation = claim

    print(
        f"Claimed flow {flow_id}, generation {generation}",
        flush=True
    )

    print(
        "Simulating abrupt worker crash",
        flush=True
    )

    os._exit(42)

elif mode == "recover":
    owner = "recovery-worker"
    completed = []

    deadline = time.monotonic() + 30

    while time.monotonic() < deadline:
        claim = claim_next(owner)

        if claim is None:
            remaining = db.execute("""
                SELECT COUNT(*)
                FROM durable_flows
                WHERE status != 'completed'
            """).fetchone()[0]

            if remaining == 0:
                break

            time.sleep(0.05)
            continue

        flow_id, generation = claim
        result = analyze_packet_flow(
            reconstruct(flow_id)
        )

        success = complete(
            flow_id,
            owner,
            generation,
            result
        )

        assert success
        completed.append(flow_id)

    remaining = db.execute("""
        SELECT COUNT(*)
        FROM durable_flows
        WHERE status != 'completed'
    """).fetchone()[0]

    assert remaining == 0

    print("Recovered/completed flows:", len(completed))
    print("Recovered IDs:", completed)

elif mode == "stale_commit":
    # Simulate a delayed message from the original
    # worker using its obsolete ownership token.
    flow_id = 0
    owner = "crashed-worker"
    generation = 1

    accepted = complete(
        flow_id,
        owner,
        generation,
        {"prediction": "STALE_RESULT"}
    )

    print("Stale commit accepted:", accepted)

    assert accepted is False

else:
    raise ValueError(mode)

db.close()
