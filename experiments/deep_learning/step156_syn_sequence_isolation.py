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
OUTPUT = ROOT / "experiments/deep_learning/step156_syn_sequence_isolation.json"


def load_packets():
    with PcapReader(str(PCAP)) as reader:
        return [
            packet.copy()
            for packet in reader
            if IP in packet and TCP in packet
        ]


def clone_packet(packet, offset=0.0, seq_offset=0):
    timestamp = float(packet.time) + offset

    # Reconstruct from IP, excluding the Ethernet header.
    pkt = IP(bytes(packet[IP]))

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if int(pkt[TCP].ack):
            pkt[TCP].ack = (
                int(pkt[TCP].ack) + seq_offset
            ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))

    pkt.time = timestamp

    assert IP in pkt and TCP in pkt

    return pkt


def summarize(manager):
    detached = list(manager.ready_flows)

    active_count = sum(
        len(packets)
        for packets in manager.flows.values()
    )

    detached_count = sum(
        len(packets)
        for _, packets, _ in detached
    )

    return {
        "active_flows": len(manager.flows),
        "detached_flows": len(detached),
        "total_flows": len(manager.flows) + len(detached),
        "preserved_packets": active_count + detached_count,
        "reasons": dict(Counter(
            reason
            for _, _, reason in detached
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

    assert legacy_result["preserved_packets"] == len(packets)
    assert v2_result["preserved_packets"] == len(packets)

    return {
        "scenario": name,
        "input_packets": len(packets),
        "legacy": legacy_result,
        "lifecycle_v2": v2_result,
        "difference": (
            v2_result["total_flows"]
            - legacy_result["total_flows"]
        )
    }


original = load_packets()

assert original, "No eligible TCP packets found."

first_time = min(float(p.time) for p in original)
last_time = max(float(p.time) for p in original)

duration = last_time - first_time

# Keep replay within the five-second inactivity timeout.
# A tiny positive gap avoids timestamp overlap.
replay_offset = duration + 0.01

if replay_offset >= 5.0:
    raise RuntimeError(
        "Capture duration is too long for this isolation test. "
        "A different replay construction is required."
    )

syn_packets = [
    p for p in original
    if int(p[TCP].flags) & 0x02
    and not (int(p[TCP].flags) & 0x10)
]

print("=" * 76)
print("STEP 156 - SYN SEQUENCE ISOLATION")
print("=" * 76)
print("Original packets:", len(original))
print("Initial SYN packets:", len(syn_packets))
print("Capture duration:", duration)
print("Replay offset:", replay_offset)

unchanged = [
    clone_packet(p, offset=replay_offset)
    for p in original
]

changed = [
    clone_packet(
        p,
        offset=replay_offset,
        seq_offset=100000
    )
    for p in original
]

results = [
    compare(
        "unchanged_replay_without_inactivity",
        original + unchanged
    ),
    compare(
        "new_sequences_without_inactivity",
        original + changed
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
        print("Reasons:", summary["reasons"])
        print(
            "Preserved packets:",
            summary["preserved_packets"]
        )

    print("Flow difference:", result["difference"])

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 156,
        "status": "COMPLETE",
        "capture_duration": duration,
        "replay_offset": replay_offset,
        "initial_syn_packets": len(syn_packets),
        "results": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 156 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
