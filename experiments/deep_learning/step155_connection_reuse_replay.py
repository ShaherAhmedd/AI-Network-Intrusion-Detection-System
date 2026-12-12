from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import (
    AutoDetectionFlowManager,
    CandidateFlowManagerV2
)

PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = ROOT / "experiments/deep_learning/step155_connection_reuse_replay.json"


def load_packets():
    packets = []

    with PcapReader(str(PCAP)) as reader:
        for pkt in reader:
            if IP in pkt and TCP in pkt:
                packets.append(pkt.copy())

    return packets


def clone_packet(packet, timestamp_offset=0, seq_offset=0):
    pkt = packet.copy()

    pkt.time = float(packet.time) + timestamp_offset

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if pkt[TCP].ack:
            pkt[TCP].ack = (
                int(pkt[TCP].ack) + seq_offset
            ) % (2 ** 32)

        # Rebuild modified packet with valid checksums.
        if hasattr(pkt[IP], "chksum"):
            del pkt[IP].chksum

        if hasattr(pkt[TCP], "chksum"):
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))
        pkt.time = float(packet.time) + timestamp_offset

    return pkt


def summarize(manager):
    active = list(manager.flows.values())
    detached = list(manager.ready_flows)

    reasons = Counter(
        reason
        for _, _, reason in detached
    )

    return {
        "active_flows": len(active),
        "detached_flows": len(detached),
        "total_flows": len(active) + len(detached),
        "active_packets": sum(len(p) for p in active),
        "detached_packets": sum(
            len(p) for _, p, _ in detached
        ),
        "expiration_reasons": dict(reasons)
    }


def compare(name, packets):
    legacy = AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=False
    )

    v2 = CandidateFlowManagerV2(
        inactivity_timeout=5.0
    )

    for packet in packets:
        legacy.add_packet(packet)
        v2.add_packet(packet)

    legacy_result = summarize(legacy)
    v2_result = summarize(v2)

    assert (
        legacy_result["active_packets"]
        + legacy_result["detached_packets"]
        == len(packets)
    )

    assert (
        v2_result["active_packets"]
        + v2_result["detached_packets"]
        == len(packets)
    )

    return {
        "scenario": name,
        "input_packets": len(packets),
        "legacy": legacy_result,
        "lifecycle_v2": v2_result,
        "flow_difference": (
            v2_result["total_flows"]
            - legacy_result["total_flows"]
        )
    }


print("=" * 76)
print("STEP 155 - REAL PCAP CONNECTION REUSE REPLAY")
print("=" * 76)

original = load_packets()

assert original, "No eligible TCP packets found."

first_time = min(float(p.time) for p in original)
last_time = max(float(p.time) for p in original)
duration = last_time - first_time

# Offset ensures the replay starts more than 5 seconds
# after the last original packet.
replay_offset = duration + 10.0

baseline = compare(
    "original_capture",
    original
)

inactivity = compare(
    "replay_after_inactivity",
    original + [
        clone_packet(
            packet,
            timestamp_offset=replay_offset
        )
        for packet in original
    ]
)

new_sequence = compare(
    "replay_with_new_tcp_sequences",
    original + [
        clone_packet(
            packet,
            timestamp_offset=replay_offset,
            seq_offset=100000
        )
        for packet in original
    ]
)

results = [
    baseline,
    inactivity,
    new_sequence
]

for result in results:
    print("\nSCENARIO:", result["scenario"])
    print("Input packets:", result["input_packets"])

    for mode in ["legacy", "lifecycle_v2"]:
        summary = result[mode]

        print(f"\n{mode.upper()}")
        print("Total flows:", summary["total_flows"])
        print("Active flows:", summary["active_flows"])
        print("Detached flows:", summary["detached_flows"])
        print(
            "Expiration reasons:",
            summary["expiration_reasons"]
        )
        print(
            "Preserved packets:",
            summary["active_packets"]
            + summary["detached_packets"]
        )

    print(
        "\nFlow difference:",
        result["flow_difference"]
    )


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 155,
        "status": "COMPLETE",
        "capture": str(PCAP.relative_to(ROOT)),
        "capture_duration_seconds": duration,
        "replay_offset_seconds": replay_offset,
        "results": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 155 COMPLETE")
print("All replay scenarios processed.")
print("Packet preservation: PASS")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
