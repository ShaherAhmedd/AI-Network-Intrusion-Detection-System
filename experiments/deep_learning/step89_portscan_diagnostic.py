from pathlib import Path
from collections import Counter, defaultdict
from scapy.all import PcapReader, IP, TCP
import json
import statistics

ROOT = Path.cwd()
PCAP = ROOT / "captures/portscan_attack.pcap"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

if not PCAP.exists():
    raise FileNotFoundError(PCAP)

sources = Counter()
destinations = Counter()
flags = Counter()
source_ports = defaultdict(set)
source_destinations = defaultdict(set)
source_attempts = defaultdict(list)
flow_packets = defaultdict(list)

packet_count = 0

with PcapReader(str(PCAP)) as reader:
    for pkt in reader:
        if IP not in pkt or TCP not in pkt:
            continue

        packet_count += 1

        ip = pkt[IP]
        tcp = pkt[TCP]
        timestamp = float(pkt.time)

        src = str(ip.src)
        dst = str(ip.dst)
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flag_bits = int(tcp.flags)

        sources[src] += 1
        destinations[dst] += 1
        flags[str(tcp.flags)] += 1

        endpoints = tuple(sorted([
            (src, sport),
            (dst, dport)
        ]))
        flow_packets[endpoints].append(timestamp)

        # Count connection attempts, not responses.
        # SYN without ACK identifies a new SYN attempt.
        if (flag_bits & 0x02) and not (flag_bits & 0x10):
            source_ports[src].add(dport)
            source_destinations[src].add(dst)
            source_attempts[src].append(
                (timestamp, dst, dport)
            )

def max_distinct_ports_in_window(attempts, seconds=5.0):
    attempts = sorted(attempts)
    left = 0
    counts = Counter()
    maximum = 0

    for right, (timestamp, dst, port) in enumerate(attempts):
        counts[(dst, port)] += 1

        while timestamp - attempts[left][0] > seconds:
            old = attempts[left]
            counts[(old[1], old[2])] -= 1

            if counts[(old[1], old[2])] == 0:
                del counts[(old[1], old[2])]

            left += 1

        maximum = max(maximum, len(counts))

    return maximum

flow_sizes = [len(x) for x in flow_packets.values()]
flow_durations = [
    max(times) - min(times)
    for times in flow_packets.values()
]

scan_sources = []

for src, attempts in sorted(
    source_attempts.items(),
    key=lambda item: len(item[1]),
    reverse=True
):
    scan_sources.append({
        "source_ip": src,
        "syn_attempts": len(attempts),
        "distinct_destination_ports":
            len(source_ports[src]),
        "distinct_destination_ips":
            len(source_destinations[src]),
        "max_distinct_ip_port_targets_in_5s":
            max_distinct_ports_in_window(attempts),
        "first_attempt_time": min(
            t for t, _, _ in attempts
        ),
        "last_attempt_time": max(
            t for t, _, _ in attempts
        )
    })

report = {
    "capture": str(PCAP),
    "tcp_packets": packet_count,
    "unique_bidirectional_flows": len(flow_packets),
    "tcp_flag_counts": dict(flags),
    "top_source_ips": sources.most_common(10),
    "top_destination_ips": destinations.most_common(10),
    "flow_packet_count_distribution":
        dict(Counter(flow_sizes)),
    "median_flow_duration_ms": round(
        statistics.median(flow_durations) * 1000, 4
    ) if flow_durations else None,
    "syn_scan_sources": scan_sources,
    "sources_reaching_50_distinct_targets_in_5s": sum(
        x["max_distinct_ip_port_targets_in_5s"] >= 50
        for x in scan_sources
    ),
    "production_modified": False
}

path = OUT / "step89_portscan_diagnostic.json"
path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("=" * 72)
print("STEP 89 - REAL PORT SCAN DIAGNOSTIC")
print("=" * 72)

print("\nTCP packets:", packet_count)
print("Bidirectional flows:", len(flow_packets))
print("TCP flags:", dict(flags))
print("Packets per flow:", dict(Counter(flow_sizes)))
print(
    "Median flow duration:",
    report["median_flow_duration_ms"], "ms"
)

print("\nTOP SOURCES")
for ip, count in sources.most_common(5):
    print(f"  {ip}: {count} packets")

print("\nTOP DESTINATIONS")
for ip, count in destinations.most_common(5):
    print(f"  {ip}: {count} packets")

print("\nSYN SCAN ANALYSIS")
for item in scan_sources[:10]:
    print(
        f"  Source: {item['source_ip']}\n"
        f"    SYN attempts: {item['syn_attempts']}\n"
        f"    Distinct destination ports: "
        f"{item['distinct_destination_ports']}\n"
        f"    Distinct destination IPs: "
        f"{item['distinct_destination_ips']}\n"
        f"    Max distinct IP:port targets in 5s: "
        f"{item['max_distinct_ip_port_targets_in_5s']}"
    )

print(
    "\nSources reaching 50 targets in 5s:",
    report["sources_reaching_50_distinct_targets_in_5s"]
)

print("\nSTEP 89 COMPLETE")
print("Report:", path)
print("Production files unchanged.")
