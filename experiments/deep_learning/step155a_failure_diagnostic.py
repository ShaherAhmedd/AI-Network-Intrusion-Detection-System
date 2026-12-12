from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP
import sys
import json

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import (
    AutoDetectionFlowManager,
    CandidateFlowManagerV2
)

PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = ROOT / "experiments/deep_learning/step155a_failure_diagnostic.json"


def load_packets():
    with PcapReader(str(PCAP)) as reader:
        return [
            pkt.copy()
            for pkt in reader
            if IP in pkt and TCP in pkt
        ]


def clone_packet(packet, timestamp_offset, seq_offset):
    pkt = packet.copy()

    original_time = float(packet.time)

    pkt[TCP].seq = (
        int(pkt[TCP].seq) + seq_offset
    ) % (2 ** 32)

    if pkt[TCP].ack:
        pkt[TCP].ack = (
            int(pkt[TCP].ack) + seq_offset
        ) % (2 ** 32)

    if hasattr(pkt[IP], "chksum"):
        del pkt[IP].chksum

    if hasattr(pkt[TCP], "chksum"):
        del pkt[TCP].chksum

    pkt = IP(bytes(pkt))
    pkt.time = original_time + timestamp_offset

    return pkt


def identity(pkt):
    return (
        pkt[IP].src,
        int(pkt[TCP].sport),
        pkt[IP].dst,
        int(pkt[TCP].dport),
        int(pkt[IP].proto),
    )


def inspect_manager(manager, packets):
    accepted = 0
    errors = []

    for index, pkt in enumerate(packets):
        try:
            manager.add_packet(pkt)
            accepted += 1
        except Exception as exc:
            errors.append({
                "packet_index": index,
                "error": repr(exc),
            })

    active_count = sum(
        len(flow)
        for flow in manager.flows.values()
    )

    detached_count = sum(
        len(flow)
        for _, flow, _ in manager.ready_flows
    )

    return {
        "input_packets": len(packets),
        "accepted_calls": accepted,
        "active_flows": len(manager.flows),
        "detached_flows": len(manager.ready_flows),
        "active_packets": active_count,
        "detached_packets": detached_count,
        "preserved_packets": active_count + detached_count,
        "difference": (
            active_count + detached_count - len(packets)
        ),
        "errors": errors[:10],
        "expiration_reasons": dict(Counter(
            reason
            for _, _, reason in manager.ready_flows
        )),
    }


original = load_packets()

assert original, "No TCP packets found."

first_time = min(float(p.time) for p in original)
last_time = max(float(p.time) for p in original)
offset = last_time - first_time + 10.0

modified = [
    clone_packet(pkt, offset, 100000)
    for pkt in original
]

identity_changes = []

for index, (before, after) in enumerate(
    zip(original, modified)
):
    if identity(before) != identity(after):
        identity_changes.append({
            "index": index,
            "before": identity(before),
            "after": identity(after),
        })

combined = original + modified

legacy = AutoDetectionFlowManager(
    inactivity_timeout=5.0,
    termination_aware=False
)

v2 = CandidateFlowManagerV2(
    inactivity_timeout=5.0
)

legacy_result = inspect_manager(legacy, combined)
v2_result = inspect_manager(v2, combined)

report = {
    "step": "155A",
    "original_packets": len(original),
    "modified_packets": len(modified),
    "combined_packets": len(combined),
    "replay_offset_seconds": offset,
    "identity_changes": identity_changes[:20],
    "identity_change_count": len(identity_changes),
    "legacy": legacy_result,
    "lifecycle_v2": v2_result,
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(report, indent=2, default=str),
    encoding="utf-8"
)

print("=" * 76)
print("STEP 155A - PACKET PRESERVATION DIAGNOSTIC")
print("=" * 76)

print("Original packets:", len(original))
print("Modified packets:", len(modified))
print("Combined packets:", len(combined))
print("Identity changes:", len(identity_changes))

print("\nLEGACY")
for key, value in legacy_result.items():
    print(f"{key}: {value}")

print("\nLIFECYCLE V2")
for key, value in v2_result.items():
    print(f"{key}: {value}")

print("\nReport:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
print("\nSTEP 155A DIAGNOSTIC COMPLETE")
