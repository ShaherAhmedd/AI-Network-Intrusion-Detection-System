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
OUTPUT = ROOT / "experiments/deep_learning/step155b_corrected_replay.json"


def load_packets():
    packets = []

    with PcapReader(str(PCAP)) as reader:
        for packet in reader:
            if IP in packet and TCP in packet:
                packets.append(packet.copy())

    return packets


def packet_identity(packet):
    return (
        packet[IP].src,
        int(packet[TCP].sport),
        packet[IP].dst,
        int(packet[TCP].dport),
        int(packet[IP].proto)
    )


def clone_packet(packet, timestamp_offset=0, seq_offset=0):
    original_time = float(packet.time)

    # Reconstruct from the IPv4 layer, NOT the Ethernet frame.
    pkt = IP(bytes(packet[IP]))
    pkt.time = original_time + timestamp_offset

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if int(pkt[TCP].ack) != 0:
            pkt[TCP].ack = (
                int(pkt[TCP].ack) + seq_offset
            ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        # Rebuild to recalculate lengths and checksums.
        pkt = IP(bytes(pkt))
        pkt.time = original_time + timestamp_offset

    assert IP in pkt
    assert TCP in pkt
    assert packet_identity(packet) == packet_identity(pkt)

    return pkt


def summarize(manager):
    active = list(manager.flows.values())
    detached = list(manager.ready_flows)

    active_packets = sum(
        len(packets) for packets in active
    )

    detached_packets = sum(
        len(packets)
        for _, packets, _ in detached
    )

    return {
        "active_flows": len(active),
        "detached_flows": len(detached),
        "total_flows": len(active) + len(detached),
        "active_packets": active_packets,
        "detached_packets": detached_packets,
        "preserved_packets": active_packets + detached_packets,
        "expiration_reasons": dict(Counter(
            reason for _, _, reason in detached
        ))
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

    assert legacy_result["preserved_packets"] == len(packets), (
        f"{name}: legacy packet preservation failed"
    )

    assert v2_result["preserved_packets"] == len(packets), (
        f"{name}: V2 packet preservation failed"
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
print("STEP 155B - CORRECTED REAL-PCAP CONNECTION REUSE REPLAY")
print("=" * 76)

original = load_packets()

assert original, "No eligible TCP packets found."

first_time = min(float(p.time) for p in original)
last_time = max(float(p.time) for p in original)
duration = last_time - first_time
replay_offset = duration + 10.0

replayed_inactivity = [
    clone_packet(
        packet,
        timestamp_offset=replay_offset
    )
    for packet in original
]

replayed_new_sequence = [
    clone_packet(
        packet,
        timestamp_offset=replay_offset,
        seq_offset=100000
    )
    for packet in original
]

assert all(
    packet_identity(before) == packet_identity(after)
    for before, after in zip(original, replayed_new_sequence)
)

results = [
    compare("original_capture", original),
    compare(
        "replay_after_inactivity",
        original + replayed_inactivity
    ),
    compare(
        "replay_with_new_tcp_sequences",
        original + replayed_new_sequence
    )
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
            summary["preserved_packets"]
        )

    print(
        "\nFlow difference:",
        result["flow_difference"]
    )

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": "155B",
        "status": "PASS",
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
print("STEP 155B PASSED")
print("All three replay scenarios completed.")
print("Packet identity preservation: PASS")
print("Packet count preservation: PASS")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
