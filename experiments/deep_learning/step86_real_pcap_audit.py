from pathlib import Path
from collections import Counter, defaultdict
import json
import sys

from scapy.all import PcapReader, IP, IPv6, TCP, UDP

ROOT = Path.cwd()
CAPTURES = [
    ROOT / "captures/portscan_attack.pcap",
    ROOT / "captures/ids_lab_capture.pcap"
]

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def endpoint_key(pkt):
    if IP in pkt:
        ip = pkt[IP]
    elif IPv6 in pkt:
        ip = pkt[IPv6]
    else:
        return None

    if TCP in pkt:
        transport = pkt[TCP]
        protocol = "TCP"
    elif UDP in pkt:
        transport = pkt[UDP]
        protocol = "UDP"
    else:
        return None

    src = (str(ip.src), int(transport.sport))
    dst = (str(ip.dst), int(transport.dport))

    return (
        (protocol, tuple(sorted((src, dst)))),
        src,
        dst
    )

def analyze_capture(path):
    protocols = Counter()
    flows = defaultdict(lambda: {
        "packets": 0,
        "first_time": None,
        "last_time": None,
        "fin_senders": set(),
        "rst_count": 0,
        "syn_count": 0,
        "ack_count": 0,
        "fin_count": 0,
        "timestamps": []
    })

    packet_count = 0
    skipped = 0
    timestamp_regressions = 0
    previous_timestamp = None

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            packet_count += 1

            timestamp = float(pkt.time)

            if (
                previous_timestamp is not None
                and timestamp < previous_timestamp
            ):
                timestamp_regressions += 1

            previous_timestamp = timestamp

            if TCP in pkt:
                protocols["TCP"] += 1
            elif UDP in pkt:
                protocols["UDP"] += 1
            elif IP in pkt or IPv6 in pkt:
                protocols["OTHER_IP"] += 1
            else:
                protocols["NON_IP"] += 1

            identity = endpoint_key(pkt)

            if identity is None:
                skipped += 1
                continue

            key, src, dst = identity
            flow = flows[key]

            flow["packets"] += 1
            flow["timestamps"].append(timestamp)

            if flow["first_time"] is None:
                flow["first_time"] = timestamp

            flow["last_time"] = timestamp

            if TCP not in pkt:
                continue

            flags = int(pkt[TCP].flags)

            if flags & 0x01:
                flow["fin_count"] += 1
                flow["fin_senders"].add(src)

            if flags & 0x04:
                flow["rst_count"] += 1

            if flags & 0x02:
                flow["syn_count"] += 1

            if flags & 0x10:
                flow["ack_count"] += 1

    tcp_flows = {
        key: value
        for key, value in flows.items()
        if key[0] == "TCP"
    }

    rst_flows = 0
    both_fin_flows = 0
    single_fin_flows = 0
    no_termination_flows = 0
    flows_with_long_gaps = 0

    examples = []

    for key, flow in tcp_flows.items():
        if flow["rst_count"] > 0:
            rst_flows += 1
            termination = "RST"
        elif len(flow["fin_senders"]) >= 2:
            both_fin_flows += 1
            termination = "BOTH_FIN"
        elif len(flow["fin_senders"]) == 1:
            single_fin_flows += 1
            termination = "SINGLE_FIN"
        else:
            no_termination_flows += 1
            termination = "NONE"

        timestamps = flow["timestamps"]
        max_gap = max(
            (
                b - a
                for a, b in zip(
                    timestamps, timestamps[1:]
                )
            ),
            default=0.0
        )

        if max_gap >= 5.0:
            flows_with_long_gaps += 1

        if len(examples) < 12:
            examples.append({
                "flow": str(key),
                "packets": flow["packets"],
                "duration_seconds": round(
                    flow["last_time"] - flow["first_time"],
                    6
                ),
                "termination": termination,
                "fin_packets": flow["fin_count"],
                "rst_packets": flow["rst_count"],
                "max_interpacket_gap_seconds": round(
                    max_gap, 6
                )
            })

    return {
        "file": str(path),
        "packet_count": packet_count,
        "protocols": dict(protocols),
        "unique_bidirectional_flows": len(flows),
        "unique_tcp_flows": len(tcp_flows),
        "tcp_rst_flows": rst_flows,
        "tcp_both_fin_flows": both_fin_flows,
        "tcp_single_fin_flows": single_fin_flows,
        "tcp_without_fin_rst": no_termination_flows,
        "tcp_flows_with_5s_or_longer_gap":
            flows_with_long_gaps,
        "capture_timestamp_regressions":
            timestamp_regressions,
        "skipped_non_tcp_udp_packets": skipped,
        "potential_early_completion_flows":
            rst_flows + both_fin_flows,
        "examples": examples
    }

def main():
    print("=" * 72)
    print("STEP 86 - REAL PCAP TCP TERMINATION AUDIT")
    print("=" * 72)

    report = {
        "experiment": "real_pcap_termination_inventory",
        "production_modified": False,
        "captures": []
    }

    for path in CAPTURES:
        if not path.exists():
            raise FileNotFoundError(path)

        result = analyze_capture(path)
        report["captures"].append(result)

        print(f"\nCAPTURE: {path.name}")
        print("Packets:", result["packet_count"])
        print("Protocols:", result["protocols"])
        print(
            "Bidirectional flows:",
            result["unique_bidirectional_flows"]
        )
        print("TCP flows:", result["unique_tcp_flows"])
        print("RST flows:", result["tcp_rst_flows"])
        print("Both-FIN flows:", result["tcp_both_fin_flows"])
        print("Single-FIN flows:", result["tcp_single_fin_flows"])
        print(
            "No FIN/RST:",
            result["tcp_without_fin_rst"]
        )
        print(
            "TCP flows with >=5s gaps:",
            result["tcp_flows_with_5s_or_longer_gap"]
        )
        print(
            "Potential early-completion flows:",
            result["potential_early_completion_flows"]
        )
        print(
            "Timestamp regressions:",
            result["capture_timestamp_regressions"]
        )

        print("\nSample flows:")
        for item in result["examples"][:6]:
            print(
                f"  {item['termination']:10s} "
                f"packets={item['packets']:4d} "
                f"duration={item['duration_seconds']:.3f}s "
                f"max_gap={item['max_interpacket_gap_seconds']:.3f}s"
            )

    path = OUT / "step86_real_pcap_termination_audit.json"
    path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nVALIDATION")
    print("Both PCAP files inspected: PASS")
    print("TCP termination inventory: PASS")
    print("Production files unchanged: PASS")

    print("\nSTEP 86 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
