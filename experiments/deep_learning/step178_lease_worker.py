
from pathlib import Path
from scapy.all import IP
import json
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

LEASE = 1.5
HEARTBEAT_INTERVAL = 0.25


def connect():
    db = sqlite3.connect(str(DB), timeout=15)
    db.execute("PRAGMA busy_timeout = 15000")
    return db


def claim(db, owner):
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

        flow_id, old_generation = row
        generation = old_generation + 1

        updated = db.execute("""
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
            owner, now + LEASE, generation,
            flow_id, old_generation, now
        ))

        assert updated.rowcount == 1

        db.execute("""
            INSERT INTO claim_history (
                flow_id, owner, generation
            )
            VALUES (?, ?, ?)
        """, (flow_id, owner, generation))

        db.commit()
        return flow_id, generation

    except Exception:
        db.rollback()
        raise


def renew(db, flow_id, owner, generation):
    db.execute("BEGIN IMMEDIATE")

    try:
        now = time.time()
        expiry = now + LEASE

        updated = db.execute("""
            UPDATE durable_flows
            SET lease_expires = ?
            WHERE flow_id = ?
              AND status = 'processing'
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            expiry, flow_id, owner, generation, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO renewal_history (
                flow_id, owner, generation,
                renewed_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            flow_id, owner, generation, now, expiry
        ))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


def reconstruct(db, flow_id):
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


def complete(db, flow_id, owner, generation, result):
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
              AND lease_owner = ?
              AND generation = ?
              AND lease_expires > ?
        """, (
            flow_id, owner, generation, now
        ))

        if updated.rowcount != 1:
            db.rollback()
            return False

        db.execute("""
            INSERT INTO inference_results (
                flow_id, result_json, owner, generation
            )
            VALUES (?, ?, ?, ?)
        """, (
            flow_id, serialized, owner, generation
        ))

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


def heartbeat(flow_id, generation, stop_event, failures):
    db = connect()

    try:
        while not stop_event.wait(HEARTBEAT_INTERVAL):
            try:
                if not renew(db, flow_id, OWNER, generation):
                    failures.append("ownership_lost")
                    return
            except Exception as exc:
                failures.append(repr(exc))
                return
    finally:
        db.close()


db = connect()

try:
    if MODE == "slow":
        claimed = claim(db, OWNER)
        assert claimed is not None

        flow_id, generation = claimed
        assert flow_id == 0

        print(
            f"SLOW_CLAIMED flow={flow_id} generation={generation}",
            flush=True
        )

        stop_event = threading.Event()
        failures = []

        thread = threading.Thread(
            target=heartbeat,
            args=(flow_id, generation, stop_event, failures),
            daemon=True
        )

        thread.start()

        try:
            result = analyze_packet_flow(
                reconstruct(db, flow_id)
            )

            # Simulate inference exceeding the initial
            # lease duration while heartbeat renews.
            time.sleep(4.0)

        finally:
            stop_event.set()
            thread.join(timeout=5)

        assert not thread.is_alive()
        assert not failures, failures

        accepted = complete(
            db, flow_id, OWNER, generation, result
        )

        assert accepted

        print(
            "Slow inference completed with valid ownership",
            flush=True
        )

    elif MODE == "competitor":
        completed = []
        deadline = time.monotonic() + 35

        while time.monotonic() < deadline:
            claimed = claim(db, OWNER)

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

            # Ordinary inference is expected to fit
            # inside the lease for this small test.
            result = analyze_packet_flow(
                reconstruct(db, flow_id)
            )

            accepted = complete(
                db, flow_id, OWNER, generation, result
            )

            assert accepted, (
                f"Competitor {OWNER} lost flow {flow_id}"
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

    elif MODE == "stale":
        accepted_renewal = renew(
            db, 0, "obsolete-worker", 1
        )

        accepted_completion = complete(
            db, 0, "obsolete-worker", 1,
            {"prediction": "STALE"}
        )

        print(json.dumps({
            "stale_renewal_accepted": accepted_renewal,
            "stale_completion_accepted": accepted_completion
        }), flush=True)

        assert not accepted_renewal
        assert not accepted_completion

    else:
        raise ValueError(MODE)

finally:
    db.close()
