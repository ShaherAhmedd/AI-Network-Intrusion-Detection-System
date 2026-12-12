
from pathlib import Path
from scapy.all import IP
import json
import os
import sqlite3
import sys
import threading
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

DB = Path(sys.argv[1])
MODE = sys.argv[2]
OWNER = sys.argv[3]
TARGET = int(sys.argv[4])
MAX_ATTEMPTS = int(sys.argv[5])
LEASE = float(sys.argv[6])

db = sqlite3.connect(str(DB), timeout=15)
db.execute("PRAGMA busy_timeout = 15000")


def expire_exhausted():
    # Atomically terminalize expired claims that
    # have already consumed their retry budget.
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        rows = db.execute("""
            SELECT flow_id, attempts, lease_owner
            FROM durable_flows
            WHERE status = 'processing'
              AND lease_expires <= ?
              AND attempts >= ?
            ORDER BY flow_id
        """, (now, MAX_ATTEMPTS)).fetchall()

        for flow_id, attempts, old_owner in rows:
            updated = db.execute("""
                UPDATE durable_flows
                SET status = 'dead_letter',
                    lease_owner = NULL,
                    lease_expires = NULL
                WHERE flow_id = ?
                  AND status = 'processing'
                  AND lease_expires <= ?
                  AND attempts >= ?
            """, (flow_id, now, MAX_ATTEMPTS))

            assert updated.rowcount == 1

            db.execute("""
                INSERT INTO dead_letters (
                    flow_id, attempts, reason
                )
                VALUES (?, ?, ?)
            """, (
                flow_id,
                attempts,
                "Lease expired after maximum attempts"
            ))

            db.execute("""
                UPDATE attempt_history
                SET outcome = 'dead_letter'
                WHERE flow_id = ?
                  AND attempt = ?
                  AND outcome = 'claimed'
            """, (flow_id, attempts))

        db.commit()
        return len(rows)

    except Exception:
        db.rollback()
        raise


def claim(target=None):
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        query = """
            SELECT flow_id, attempts, generation,
                   status, lease_owner
            FROM durable_flows
            WHERE (
                status = 'pending'
                OR (
                    status = 'processing'
                    AND lease_expires <= ?
                )
            )
            AND attempts < ?
        """

        params = [now, MAX_ATTEMPTS]

        if target is not None:
            query += " AND flow_id = ?"
            params.append(target)

        query += " ORDER BY flow_id LIMIT 1"

        row = db.execute(query, params).fetchone()

        if row is None:
            db.commit()
            return None

        flow_id, attempts, generation, status, old_owner = row
        new_attempt = attempts + 1
        new_generation = generation + 1

        if status == "processing":
            db.execute("""
                UPDATE attempt_history
                SET outcome = 'expired'
                WHERE flow_id = ?
                  AND attempt = ?
                  AND outcome = 'claimed'
            """, (flow_id, attempts))

        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'processing',
                attempts = ?,
                generation = ?,
                lease_owner = ?,
                lease_expires = ?
            WHERE flow_id = ?
              AND attempts = ?
              AND generation = ?
              AND (
                  status = 'pending'
                  OR (
                      status = 'processing'
                      AND lease_expires <= ?
                  )
              )
        """, (
            new_attempt,
            new_generation,
            OWNER,
            now + LEASE,
            flow_id,
            attempts,
            generation,
            now
        ))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO attempt_history (
                flow_id, attempt, owner, outcome
            )
            VALUES (?, ?, ?, 'claimed')
        """, (flow_id, new_attempt, OWNER))

        db.commit()
        return flow_id, new_attempt, new_generation

    except Exception:
        db.rollback()
        raise



def renew(flow_id, attempt, generation):
    # Separate SQLite connection: heartbeat can run
    # while the inference thread is busy.
    heartbeat_db = sqlite3.connect(
        str(DB),
        timeout=15
    )
    heartbeat_db.execute(
        "PRAGMA busy_timeout = 15000"
    )

    try:
        heartbeat_db.execute("BEGIN IMMEDIATE")
        now = time.time()

        updated = heartbeat_db.execute("""
            UPDATE durable_flows
            SET lease_expires = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
              AND generation = ?
              AND lease_owner = ?
              AND lease_expires > ?
        """, (
            now + LEASE,
            flow_id,
            attempt,
            generation,
            OWNER,
            now
        ))

        if updated.rowcount != 1:
            heartbeat_db.rollback()
            return False

        heartbeat_db.commit()
        return True

    except Exception:
        heartbeat_db.rollback()
        raise

    finally:
        heartbeat_db.close()


def infer_with_heartbeat(flow_id, attempt, generation):
    stop_event = threading.Event()
    failures = []

    def heartbeat():
        while not stop_event.wait(0.25):
            try:
                if not renew(flow_id, attempt, generation):
                    failures.append("lease_ownership_lost")
                    return
            except Exception as exc:
                failures.append(repr(exc))
                return

    thread = threading.Thread(
        target=heartbeat,
        daemon=True
    )

    thread.start()

    try:
        result = analyze_packet_flow(
            reconstruct(flow_id)
        )
    finally:
        stop_event.set()
        thread.join(timeout=10)

    if thread.is_alive():
        raise RuntimeError(
            "Heartbeat thread did not stop"
        )

    if failures:
        raise RuntimeError(
            f"Heartbeat failure: {failures}"
        )

    return result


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


def complete(flow_id, attempt, generation, result):
    serialized = json.dumps(
        result, default=str, sort_keys=True
    )

    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()

        updated = db.execute("""
            UPDATE durable_flows
            SET status = 'completed',
                lease_owner = NULL,
                lease_expires = NULL
            WHERE flow_id = ?
              AND status = 'processing'
              AND attempts = ?
              AND generation = ?
              AND lease_owner = ?
              AND lease_expires > ?
        """, (
            flow_id, attempt, generation, OWNER, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (flow_id, serialized, OWNER, generation))

        db.execute("""
            UPDATE attempt_history
            SET outcome = 'completed'
            WHERE flow_id = ?
              AND attempt = ?
              AND owner = ?
              AND outcome = 'claimed'
        """, (flow_id, attempt, OWNER))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


try:
    if MODE == "crash":
        claimed = claim(TARGET)
        assert claimed is not None

        flow_id, attempt, generation = claimed

        print(
            f"CRASH flow={flow_id} "
            f"attempt={attempt} generation={generation}",
            flush=True
        )

        os._exit(42)

    elif MODE == "recover":
        terminalized = expire_exhausted()
        completed = []

        while True:
            claimed = claim()

            if claimed is None:
                break

            flow_id, attempt, generation = claimed

            result = infer_with_heartbeat(
                flow_id, attempt, generation
            )

            accepted = complete(
                flow_id, attempt, generation, result
            )

            assert accepted
            completed.append(flow_id)

        print(json.dumps({
            "terminalized": terminalized,
            "completed": completed
        }), flush=True)

    elif MODE == "stale":
        # Obsolete generation-1 token must not
        # complete either terminal flow.
        rejected = []

        for flow_id in (0, 1):
            accepted = complete(
                flow_id, 1, 1,
                {"prediction": "STALE"}
            )

            rejected.append(not accepted)

        assert all(rejected)
        print("Stale commits rejected: 2", flush=True)

    else:
        raise ValueError(MODE)

finally:
    db.close()
