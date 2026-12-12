
import json
import sqlite3
import sys
from pathlib import Path

db_path = Path(sys.argv[1])
mode = sys.argv[2]

connection = sqlite3.connect(str(db_path))

connection.execute("""
CREATE TABLE IF NOT EXISTS pending_flows (
    flow_id INTEGER PRIMARY KEY,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0
)
""")

connection.commit()

if mode == "seed":
    for flow_id in range(12):
        payload = json.dumps({
            "flow_id": flow_id,
            "packet_ids": [flow_id],
            "source": "synthetic_test"
        })

        connection.execute(
            """
            INSERT INTO pending_flows (
                flow_id, payload, status, attempts
            )
            VALUES (?, ?, 'pending', 0)
            """,
            (flow_id, payload)
        )

    connection.commit()

    count = connection.execute(
        "SELECT COUNT(*) FROM pending_flows"
    ).fetchone()[0]

    print("Seeded durable records:", count)

elif mode == "interrupt":
    # Simulate a worker claiming three records.
    # The process exits without marking them complete.
    connection.execute(
        """
        UPDATE pending_flows
        SET status = 'processing',
            attempts = attempts + 1
        WHERE flow_id IN (0, 1, 2)
        """
    )

    connection.commit()

    print("Claimed records: 3")
    print("Simulated interruption: process exits now")

elif mode == "recover":
    # On restart, previously claimed records
    # are returned to the pending state.
    connection.execute(
        """
        UPDATE pending_flows
        SET status = 'pending'
        WHERE status = 'processing'
        """
    )

    connection.commit()

    rows = connection.execute(
        """
        SELECT flow_id, payload
        FROM pending_flows
        WHERE status = 'pending'
        ORDER BY flow_id
        """
    ).fetchall()

    recovered_ids = []

    for flow_id, payload in rows:
        data = json.loads(payload)

        assert data["flow_id"] == flow_id

        recovered_ids.append(flow_id)

        connection.execute(
            """
            UPDATE pending_flows
            SET status = 'completed',
                attempts = attempts + 1
            WHERE flow_id = ?
            """,
            (flow_id,)
        )

    connection.commit()

    print("Recovered IDs:", recovered_ids)
    print("Recovered count:", len(recovered_ids))

else:
    raise ValueError("Unknown worker mode")

connection.close()
