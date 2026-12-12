from pathlib import Path
from collections import OrderedDict, Counter
from scapy.all import PcapReader, IP, TCP
import hashlib
import json
import sqlite3
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
sys.path.insert(0, str(ROOT / "src"))

from live_detection import analyze_packet_flow

PCAP = ROOT / "captures/ids_lab_capture.pcap"
DB = EXP / "step172_packet_recovery.sqlite3"
REPORT = EXP / "step173_durable_inference.json"

if not PCAP.exists():
    raise FileNotFoundError(PCAP)

if not DB.exists():
    raise FileNotFoundError(DB)


def flow_key(packet):
    endpoints = sorted([
        (str(packet[IP].src), int(packet[TCP].sport)),
        (str(packet[IP].dst), int(packet[TCP].dport))
    ])

    return (6, tuple(endpoints))


print("=" * 76)
print("STEP 173 - DURABLE PACKET RECOVERY + REAL INFERENCE")
print("=" * 76)

# Reconstruct original flows in the same insertion
# order used during STEP 172 persistence.
original_flows = OrderedDict()

with PcapReader(str(PCAP)) as reader:
    for packet in reader:
        if IP not in packet or TCP not in packet:
            continue

        key = flow_key(packet)

        original_flows.setdefault(
            key, []
        ).append(packet.copy())

original_list = list(original_flows.values())

connection = sqlite3.connect(str(DB))

flow_rows = connection.execute(
    """
    SELECT flow_id, packet_count, status
    FROM durable_flows
    ORDER BY flow_id
    """
).fetchall()

recovered_flows = []
recovered_packet_ids = []

for flow_id, expected_count, status in flow_rows:
    assert status == "completed"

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

    flow = []

    for (
        packet_id,
        position,
        timestamp,
        raw,
        digest
    ) in packet_rows:
        assert position == len(flow)
        assert hashlib.sha256(raw).hexdigest() == digest

        packet = IP(raw)
        packet.time = float(timestamp)

        flow.append(packet)
        recovered_packet_ids.append(packet_id)

    recovered_flows.append(flow)

connection.close()

assert len(original_list) == len(recovered_flows)

original_packet_count = sum(
    len(flow) for flow in original_list
)

recovered_packet_count = sum(
    len(flow) for flow in recovered_flows
)

assert original_packet_count == recovered_packet_count

print("\n[1] FLOW RECONSTRUCTION")
print("Original flows:", len(original_list))
print("Recovered flows:", len(recovered_flows))
print("Original TCP packets:", original_packet_count)
print("Recovered TCP packets:", recovered_packet_count)


def normalize_result(result):
    # Preserve all inference fields that can be
    # serialized consistently for comparison.
    return json.loads(
        json.dumps(result, default=str, sort_keys=True)
    )


comparison = []
mismatches = []
inference_errors = []

start = time.perf_counter()

for index, (original, recovered) in enumerate(
    zip(original_list, recovered_flows)
):
    original_bytes = [
        bytes(packet[IP])
        for packet in original
    ]

    recovered_bytes = [
        bytes(packet[IP])
        for packet in recovered
    ]

    if original_bytes != recovered_bytes:
        mismatches.append({
            "flow_id": index,
            "reason": "packet_bytes_differ"
        })
        continue

    try:
        original_result = normalize_result(
            analyze_packet_flow(original)
        )

        recovered_result = normalize_result(
            analyze_packet_flow(recovered)
        )

        matches = original_result == recovered_result

        if not matches:
            mismatches.append({
                "flow_id": index,
                "reason": "inference_result_differs",
                "original": original_result,
                "recovered": recovered_result
            })

        comparison.append({
            "flow_id": index,
            "packet_count": len(original),
            "inference_matches": matches,
            "original_result": original_result,
            "recovered_result": recovered_result
        })

    except Exception as exc:
        inference_errors.append({
            "flow_id": index,
            "error": repr(exc)
        })

elapsed = time.perf_counter() - start

counts = Counter(recovered_packet_ids)

duplicates = sorted(
    packet_id
    for packet_id, count in counts.items()
    if count != 1
)

missing = sorted(
    set(range(original_packet_count))
    - set(recovered_packet_ids)
)

print("\n[2] REAL MODEL INFERENCE")
print("Flows compared:", len(comparison))
print(
    "Matching inference results:",
    sum(item["inference_matches"] for item in comparison)
)
print("Inference errors:", len(inference_errors))
print("Inference mismatches:", len(mismatches))
print("Elapsed seconds:", round(elapsed, 3))

print("\n[3] EXACT PACKET ACCOUNTING")
print("Missing packet IDs:", missing)
print("Duplicate packet IDs:", duplicates)

if inference_errors:
    print("\n[4] INFERENCE ERRORS")
    for error in inference_errors[:5]:
        print(error)

if mismatches:
    print("\n[5] INFERENCE MISMATCHES")
    for mismatch in mismatches[:5]:
        print(mismatch)

checks = {
    "all_flows_recovered": (
        len(recovered_flows) == len(original_list)
    ),
    "all_packets_recovered": (
        recovered_packet_count == original_packet_count
    ),
    "all_flows_inferred": (
        len(comparison) == len(original_list)
    ),
    "inference_results_identical": (
        not mismatches
    ),
    "no_inference_errors": (
        not inference_errors
    ),
    "no_missing_packets": not missing,
    "no_duplicate_packets": not duplicates
}

status = "PASS" if all(checks.values()) else "FAIL"

report = {
    "step": 173,
    "status": status,
    "original_flows": len(original_list),
    "recovered_flows": len(recovered_flows),
    "original_packets": original_packet_count,
    "recovered_packets": recovered_packet_count,
    "matching_inference_results": sum(
        item["inference_matches"]
        for item in comparison
    ),
    "elapsed_seconds": elapsed,
    "missing_packet_ids": missing,
    "duplicate_packet_ids": duplicates,
    "mismatches": mismatches,
    "inference_errors": inference_errors,
    "comparison": comparison,
    "checks": checks,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

REPORT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n[6] VALIDATION")
for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

print("\nSTEP 173:", status)
print("Report:", REPORT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if status != "PASS":
    raise AssertionError(
        "STEP 173 failed. Inspect the report."
    )
