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
OUTPUT = ROOT / "experiments/deep_learning/step157_reordering_robustness.json"

TIMEOUT = 5.0


def load_packets():
    with PcapReader(str(PCAP)) as reader:
        return [
            packet.copy()
            for packet in reader
            if IP in packet and TCP in packet
        ]


def clone(packet, timestamp, seq_offset=0):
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

    pkt.time = float(timestamp)

    assert IP in pkt and TCP in pkt
    return pkt


def flow_key(packet):
    src = (packet[IP].src, int(packet[TCP].sport))
    dst = (packet[IP].dst, int(packet[TCP].dport))
    return tuple(sorted((src, dst)))


def find_syn_pair(packets):
    by_key = {}

    for packet in packets:
        key = flow_key(packet)
        by_key.setdefault(key, []).append(packet)

    for group in by_key.values():
        syn = [
            p for p in group
            if int(p[TCP].flags) & 0x02
            and not (int(p[TCP].flags) & 0x10)
        ]

        responses = [
            p for p in group
            if not (
                int(p[TCP].flags) & 0x02
                and not (int(p[TCP].flags) & 0x10)
            )
        ]

        if syn and responses:
            return syn[0], responses[0]

    raise RuntimeError(
        "No suitable SYN/response pair found."
    )


def summarize(manager):
    active = list(manager.flows.values())
    detached = list(manager.ready_flows)

    reasons = Counter(
        reason for _, _, reason in detached
    )

    active_packets = sum(len(p) for p in active)
    detached_packets = sum(
        len(p) for _, p, _ in detached
    )

    return {
        "active_flows": len(active),
        "detached_flows": len(detached),
        "total_flows": len(active) + len(detached),
        "preserved_packets": active_packets + detached_packets,
        "reasons": dict(reasons),
        "flow_sizes": sorted(
            [len(p) for p in active]
            + [len(p) for _, p, _ in detached],
            reverse=True
        )
    }


def compare(name, packets, expected_v2=None):
    legacy = AutoDetectionFlowManager(
        inactivity_timeout=TIMEOUT,
        termination_aware=False
    )

    v2 = CandidateFlowManagerV2(
        inactivity_timeout=TIMEOUT
    )

    for packet in packets:
        legacy.add_packet(packet)
        v2.add_packet(packet)

    legacy_result = summarize(legacy)
    v2_result = summarize(v2)

    assert legacy_result["preserved_packets"] == len(packets)
    assert v2_result["preserved_packets"] == len(packets)

    if expected_v2 is not None:
        assert v2_result["total_flows"] == expected_v2, (
            f"{name}: expected {expected_v2} V2 flows, "
            f"got {v2_result['total_flows']}"
        )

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
syn, response = find_syn_pair(original)

print("=" * 76)
print("STEP 157 - TCP REORDERING AND LIFECYCLE ROBUSTNESS")
print("=" * 76)

print("Original PCAP packets:", len(original))
print("Selected SYN sequence:", int(syn[TCP].seq))
print("Selected response flags:", str(response[TCP].flags))

# Use a common synthetic timeline to isolate lifecycle rules.
# Packet timestamps are intentionally controlled.

scenarios = [
    (
        "normal_syn_then_response",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
        ],
        1
    ),
    (
        "identical_syn_retransmission",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2),
        ],
        1
    ),
    (
        "response_before_initial_syn",
        [
            clone(response, 0.0),
            clone(syn, 0.1),
        ],
        2
    ),
    (
        "late_original_syn_after_new_sequence",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, seq_offset=100000),
            clone(syn, 0.3),
        ],
        3
    ),
    (
        "out_of_order_packet_timestamps",
        [
            clone(syn, 10.0),
            clone(response, 9.0),
            clone(response, 14.5),
        ],
        1
    ),
    (
        "new_syn_sequence_same_endpoints",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, seq_offset=100000),
            clone(response, 0.3, seq_offset=100000),
        ],
        2
    ),
]

results = []

for name, packets, expected in scenarios:
    result = compare(
        name,
        packets,
        expected_v2=expected
    )

    results.append(result)

    print("\nSCENARIO:", name)
    print("Input packets:", len(packets))

    for mode in ["legacy", "lifecycle_v2"]:
        summary = result[mode]

        print(f"\n{mode.upper()}")
        print("Total flows:", summary["total_flows"])
        print("Flow sizes:", summary["flow_sizes"])
        print("Reasons:", summary["reasons"])
        print("Preserved packets:", summary["preserved_packets"])

    print("Flow difference:", result["difference"])


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 157,
        "status": "PASS",
        "capture": str(PCAP.relative_to(ROOT)),
        "scenarios": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 157 PASSED")
print("All six scenarios completed.")
print("Packet preservation: PASS")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
