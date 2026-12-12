from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP, UDP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import (
    AutoDetectionFlowManager,
    CandidateFlowManagerV2
)

OUTPUT = ROOT / "experiments/deep_learning/step154_real_pcap_segmentation.json"

PCAPS = [
    ROOT / "captures/ids_lab_capture.pcap",
    ROOT / "captures/portscan_attack.pcap"
]


def summarize_manager(manager):
    active = list(manager.flows.values())
    detached = list(manager.ready_flows)

    active_packets = sum(len(packets) for packets in active)

    detached_packets = sum(
        len(packets)
        for _, packets, _ in detached
    )

    reasons = Counter(
        reason
        for _, _, reason in detached
    )

    return {
        "active_flows": len(active),
        "detached_flows": len(detached),
        "active_packets": active_packets,
        "detached_packets": detached_packets,
        "total_preserved_packets": (
            active_packets + detached_packets
        ),
        "expiration_reasons": dict(reasons),
        "active_flow_sizes": sorted(
            [len(packets) for packets in active],
            reverse=True
        )[:15],
        "detached_flow_sizes": sorted(
            [len(packets) for _, packets, _ in detached],
            reverse=True
        )[:15],
    }


def analyze_pcap(path):
    if not path.exists():
        raise FileNotFoundError(path)

    legacy = AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=False
    )

    v2 = CandidateFlowManagerV2(
        inactivity_timeout=5.0
    )

    total_packets = 0
    eligible_packets = 0
    tcp_packets = 0
    udp_packets = 0

    first_timestamp = None
    last_timestamp = None

    with PcapReader(str(path)) as reader:
        for packet in reader:
            total_packets += 1

            if IP not in packet:
                continue

            if TCP not in packet and UDP not in packet:
                continue

            eligible_packets += 1

            if TCP in packet:
                tcp_packets += 1
            else:
                udp_packets += 1

            timestamp = float(packet.time)

            if first_timestamp is None:
                first_timestamp = timestamp

            last_timestamp = timestamp

            legacy.add_packet(packet)
            v2.add_packet(packet)

    legacy_summary = summarize_manager(legacy)
    v2_summary = summarize_manager(v2)

    assert (
        legacy_summary["total_preserved_packets"]
        == eligible_packets
    )

    assert (
        v2_summary["total_preserved_packets"]
        == eligible_packets
    )

    return {
        "pcap": str(path.relative_to(ROOT)),
        "total_packets": total_packets,
        "eligible_packets": eligible_packets,
        "tcp_packets": tcp_packets,
        "udp_packets": udp_packets,
        "first_timestamp": first_timestamp,
        "last_timestamp": last_timestamp,
        "legacy": legacy_summary,
        "lifecycle_v2": v2_summary,
        "flow_count_difference": (
            v2_summary["active_flows"]
            + v2_summary["detached_flows"]
            - legacy_summary["active_flows"]
            - legacy_summary["detached_flows"]
        ),
        "packet_preservation": "PASS"
    }


print("=" * 76)
print("STEP 154 - REAL PCAP LIFECYCLE COMPARISON")
print("=" * 76)

results = []

for path in PCAPS:
    result = analyze_pcap(path)
    results.append(result)

    print("\nPCAP:", result["pcap"])
    print("Total packets:", result["total_packets"])
    print("Eligible TCP/UDP packets:", result["eligible_packets"])
    print("TCP packets:", result["tcp_packets"])
    print("UDP packets:", result["udp_packets"])

    for mode in ["legacy", "lifecycle_v2"]:
        summary = result[mode]

        print(f"\n{mode.upper()}")
        print("Active flows:", summary["active_flows"])
        print("Detached flows:", summary["detached_flows"])
        print(
            "Total preserved packets:",
            summary["total_preserved_packets"]
        )
        print(
            "Expiration reasons:",
            summary["expiration_reasons"]
        )
        print(
            "Largest active flow sizes:",
            summary["active_flow_sizes"]
        )
        print(
            "Largest detached flow sizes:",
            summary["detached_flow_sizes"]
        )

    print(
        "\nFlow count difference:",
        result["flow_count_difference"]
    )
    print("Packet preservation: PASS")


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 154,
        "status": "PASS",
        "results": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 154 PASSED")
print("Both real PCAP captures analyzed.")
print("Packet preservation validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
