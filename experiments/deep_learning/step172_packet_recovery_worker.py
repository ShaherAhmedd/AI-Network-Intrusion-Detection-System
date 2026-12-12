
from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP
import hashlib
import json
import sqlite3
import sys

db_path = Path(sys.argv[1])
pcap_path = Path(sys.argv[2])
mode = sys.argv[3]

connection = sqlite3.connect(str(db_path))

connection.execute("""
CREATE TABLE IF NOT EXISTS durable_flows (
    flow_id INTEGER PRIMARY KEY,
    packet_count INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0
)
""")

connection.execute("""
CREATE TABLE IF NOT EXISTS durable_packets (
    packet_id INTEGER PRIMARY KEY,
    flow_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    packet_bytes BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    FOREIGN KEY (flow_id)
        REFERENCES durable_flows(flow_id),
    UNIQUE(flow_id, position)
)
""")

connection.commit()


def flow_key(packet):
    endpoints = sorted([
        (str(packet[IP].src), int(packet[TCP].sport)),
        (str(packet[IP].dst), int(packet[TCP].dport))
    ])

    return (
        6,
        tuple(endpoints)
    )


if mode == "seed":
    flows = {}

    with PcapReader(str(pcap_path)) as reader:
        for packet in reader:
            if IP not in packet or TCP not in packet:
                continue

            key = flow_key(packet)
            flows.setdefault(key, []).append(packet.copy())

    assert flows, "No TCP flows found"

    packet_id = 0

    with connection:
        for flow_id, (_, packets) in enumerate(flows.items()):
            connection.execute(
                """
                INSERT INTO durable_flows (
                    flow_id, packet_count, status, attempts
                )
                VALUES (?, ?, 'pending', 0)
                """,
                (flow_id, len(packets))
            )

            for position, packet in enumerate(packets):
                raw = bytes(packet[IP])
                digest = hashlib.sha256(raw).hexdigest()

                connection.execute(
                    """
                    INSERT INTO durable_packets (
                        packet_id,
                        flow_id,
                        position,
                        timestamp,
                        packet_bytes,
                        sha256
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        packet_id,
                        flow_id,
                        position,
                        str(packet.time),
                        sqlite3.Binary(raw),
                        digest
                    )
                )

                packet_id += 1

    print("Persisted flows:", len(flows))
    print("Persisted TCP packets:", packet_id)

elif mode == "interrupt":
    with connection:
        connection.execute(
            """
            UPDATE durable_flows
            SET status = 'processing',
                attempts = attempts + 1
            WHERE flow_id IN (
                SELECT flow_id
                FROM durable_flows
                ORDER BY flow_id
                LIMIT 3
            )
            """
        )

    print("Claimed first three flows")
    print("Simulated process interruption")

elif mode == "recover":
    with connection:
        connection.execute(
            """
            UPDATE durable_flows
            SET status = 'pending'
            WHERE status = 'processing'
            """
        )

    rows = connection.execute(
        """
        SELECT
            flow_id,
            packet_count
        FROM durable_flows
        WHERE status = 'pending'
        ORDER BY flow_id
        """
    ).fetchall()

    recovered_packet_ids = []
    reconstructed_flows = 0
    timestamp_matches = 0
    byte_matches = 0

    for flow_id, expected_count in rows:
        packet_rows = connection.execute(
            """
            SELECT
                packet_id,
                position,
                timestamp,
                packet_bytes,
                sha256
            FROM durable_packets
            WHERE flow_id = ?
            ORDER BY position
            """,
            (flow_id,)
        ).fetchall()

        assert len(packet_rows) == expected_count

        reconstructed = []

        for (
            packet_id,
            position,
            timestamp,
            raw,
            digest
        ) in packet_rows:
            assert position == len(reconstructed)

            packet = IP(raw)
            packet.time = float(timestamp)

            actual_digest = hashlib.sha256(
                bytes(packet)
            ).hexdigest()

            assert actual_digest == digest

            byte_matches += 1

            if float(packet.time) == float(timestamp):
                timestamp_matches += 1

            recovered_packet_ids.append(packet_id)
            reconstructed.append(packet)

        assert len(reconstructed) == expected_count

        # Verify all packets still belong to the
        # same bidirectional TCP flow.
        keys = {
            flow_key(packet)
            for packet in reconstructed
        }

        assert len(keys) == 1

        with connection:
            connection.execute(
                """
                UPDATE durable_flows
                SET status = 'completed',
                    attempts = attempts + 1
                WHERE flow_id = ?
                """,
                (flow_id,)
            )

        reconstructed_flows += 1

    expected_ids = [
        row[0]
        for row in connection.execute(
            """
            SELECT packet_id
            FROM durable_packets
            ORDER BY packet_id
            """
        ).fetchall()
    ]

    counts = Counter(recovered_packet_ids)

    missing = sorted(
        set(expected_ids) - set(recovered_packet_ids)
    )

    duplicates = sorted(
        packet_id
        for packet_id, count in counts.items()
        if count != 1
    )

    assert not missing
    assert not duplicates
    assert len(recovered_packet_ids) == len(expected_ids)

    summary = {
        "reconstructed_flows": reconstructed_flows,
        "recovered_packets": len(recovered_packet_ids),
        "byte_matches": byte_matches,
        "timestamp_matches": timestamp_matches,
        "missing_packet_ids": missing,
        "duplicate_packet_ids": duplicates
    }

    print(json.dumps(summary, indent=2))

else:
    raise ValueError("Unknown mode")

connection.close()
