from pathlib import Path
from collections import Counter
import sys
import time
import json

from scapy.all import sniff, TCP, IP, IPv6, get_if_list

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
DURATION = 20

print("=" * 72)
print("STEP 119 - LIVE TCP PAYLOAD SIZE AUDIT")
print("=" * 72)

interfaces = get_if_list()

if INTERFACE not in interfaces:
    print("Configured interface not found.")
    print("Available interfaces:")
    for item in interfaces:
        print(item)
    raise SystemExit(1)

payload_sizes = []
large_packets = []
tcp_count = 0
total_packets = 0
start = time.perf_counter()

def handle(packet):
    global tcp_count, total_packets

    total_packets += 1

    if TCP not in packet:
        return

    tcp_count += 1

    tcp = packet[TCP]
    payload_size = len(bytes(tcp.payload))
    payload_sizes.append(payload_size)

    if payload_size > 1460:
        ip = packet[IP] if IP in packet else (
            packet[IPv6] if IPv6 in packet else None
        )

        large_packets.append({
            "timestamp": float(packet.time),
            "source_ip": ip.src if ip else None,
            "destination_ip": ip.dst if ip else None,
            "source_port": int(tcp.sport),
            "destination_port": int(tcp.dport),
            "payload_bytes": payload_size
        })

print(f"Interface: {INTERFACE}")
print(f"Capture duration: {DURATION} seconds")
print("Capturing now...")

sniff(
    iface=INTERFACE,
    prn=handle,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

print("\nCAPTURE RESULTS")
print("-" * 72)
print("Elapsed seconds:", round(elapsed, 3))
print("Total packets:", total_packets)
print("TCP packets:", tcp_count)

if payload_sizes:
    import numpy as np

    values = np.asarray(payload_sizes)

    print("Median TCP payload:", float(np.median(values)))
    print("P95 TCP payload:", float(np.percentile(values, 95)))
    print("P99 TCP payload:", float(np.percentile(values, 99)))
    print("Maximum TCP payload:", int(np.max(values)))

    for threshold in [1460, 2000, 9000, 16000, 30000]:
        count = int((values > threshold).sum())

        print(
            f"Payloads > {threshold} bytes: "
            f"{count} ({count / len(values):.2%})"
        )

print("\nTOP 10 LARGEST TCP PAYLOADS")
print("-" * 72)

for item in sorted(
    large_packets,
    key=lambda x: x["payload_bytes"],
    reverse=True
)[:10]:
    print(
        f"{item['source_ip']}:{item['source_port']} -> "
        f"{item['destination_ip']}:{item['destination_port']} "
        f"| {item['payload_bytes']} bytes"
    )

report = {
    "step": 119,
    "interface": INTERFACE,
    "capture_duration_seconds": elapsed,
    "total_packets": total_packets,
    "tcp_packets": tcp_count,
    "max_tcp_payload": max(payload_sizes, default=0),
    "payloads_over_1460": sum(
        value > 1460 for value in payload_sizes
    ),
    "payloads_over_9000": sum(
        value > 9000 for value in payload_sizes
    ),
    "largest_packets": sorted(
        large_packets,
        key=lambda x: x["payload_bytes"],
        reverse=True
    )[:20],
    "network_settings_modified": False,
    "production_modified": False
}

report_path = OUT / "step119_live_payload_audit.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 119 COMPLETE")
print("Report:", report_path)
print("Network settings modified: NO")
print("Production files modified: NO")
