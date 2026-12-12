from pathlib import Path
import json
from scapy.all import PcapReader, IP, IPv6, TCP, UDP
from collections import Counter

ROOT = Path.cwd()
REPORTS = ROOT / "experiments" / "deep_learning"
CAPTURES = ROOT / "captures"

print("=" * 72)
print("STEP 133 - REAL CAPTURE AND FEATURE DISTRIBUTION AUDIT")
print("=" * 72)

report_names = [
    "step113_training_feature_distributions.json",
    "step114_pcap_feature_comparison.json",
    "step117_https_alert_feature_diagnostic.json",
]

report_summary = {}

for name in report_names:
    path = REPORTS / name

    print(f"\n{'=' * 72}")
    print("REPORT:", name)
    print("=" * 72)

    if not path.exists():
        print("NOT FOUND")
        report_summary[name] = {"exists": False}
        continue

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        print(json.dumps(data, indent=2, ensure_ascii=False)[:18000])
        report_summary[name] = {
            "exists": True,
            "top_level_keys": list(data) if isinstance(data, dict) else []
        }
    except Exception as exc:
        print("READ ERROR:", repr(exc))
        report_summary[name] = {"error": str(exc)}

capture_summary = {}

for name in ["ids_lab_capture.pcap", "portscan_attack.pcap"]:
    path = CAPTURES / name

    print(f"\n{'=' * 72}")
    print("CAPTURE:", name)
    print("=" * 72)

    if not path.exists():
        print("NOT FOUND")
        continue

    counts = Counter()
    tcp_payload_lengths = []
    flow_keys = set()
    tcp_flags = Counter()

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            counts["total"] += 1

            if IP in pkt:
                counts["ipv4"] += 1
                ip = pkt[IP]
            elif IPv6 in pkt:
                counts["ipv6"] += 1
                ip = pkt[IPv6]
            else:
                counts["non_ip"] += 1
                continue

            if TCP in pkt:
                counts["tcp"] += 1
                tcp = pkt[TCP]

                if IP in pkt:
                    declared = (
                        int(ip.len)
                        - int(ip.ihl) * 4
                        - int(tcp.dataofs) * 4
                    )
                    payload_len = max(
                        0,
                        min(len(bytes(tcp.payload)), declared)
                    )
                else:
                    payload_len = len(bytes(tcp.payload))

                tcp_payload_lengths.append(payload_len)

                if payload_len > 1460:
                    counts["oversized_tcp_payload"] += 1

                tcp_flags[str(tcp.flags)] += 1

                flow_keys.add((
                    str(ip.src),
                    str(ip.dst),
                    int(tcp.sport),
                    int(tcp.dport),
                    "TCP"
                ))

            elif UDP in pkt:
                counts["udp"] += 1
                udp = pkt[UDP]

                flow_keys.add((
                    str(ip.src),
                    str(ip.dst),
                    int(udp.sport),
                    int(udp.dport),
                    "UDP"
                ))

            else:
                counts["other_ip"] += 1

    summary = {
        "packet_counts": dict(counts),
        "unique_directional_flow_keys": len(flow_keys),
        "tcp_payload_max": max(tcp_payload_lengths, default=0),
        "tcp_payload_mean": (
            sum(tcp_payload_lengths) / len(tcp_payload_lengths)
            if tcp_payload_lengths else 0
        ),
        "tcp_flags": dict(tcp_flags),
    }

    capture_summary[name] = summary

    print(json.dumps(summary, indent=2))

output = REPORTS / "step133_real_capture_audit.json"

output.write_text(
    json.dumps({
        "step": 133,
        "reports": report_summary,
        "captures": capture_summary,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 133 COMPLETE")
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
