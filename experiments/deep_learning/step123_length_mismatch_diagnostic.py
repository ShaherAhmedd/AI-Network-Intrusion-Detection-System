from pathlib import Path
from collections import Counter
import json
import time

from scapy.all import sniff, IP, IPv6, TCP, get_if_list

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
LOCAL_IP = "192.168.1.12"
DURATION = 20

if INTERFACE not in get_if_list():
    raise RuntimeError("Npcap interface not found.")

stats = Counter()
mismatches = []
examples = []
max_examples = 20

def handle(packet):
    stats["total"] += 1

    if TCP not in packet:
        return

    stats["tcp"] += 1

    tcp = packet[TCP]
    payload_size = len(bytes(tcp.payload))

    if IP in packet:
        ip = packet[IP]
        version = 4
        ip_header = int(ip.ihl) * 4
        declared_ip_payload = int(ip.len) - ip_header
        source = ip.src
        destination = ip.dst

    elif IPv6 in packet:
        ip = packet[IPv6]
        version = 6
        declared_ip_payload = int(ip.plen)
        source = ip.src
        destination = ip.dst

    else:
        return

    tcp_header = int(tcp.dataofs) * 4

    expected_payload = (
        declared_ip_payload - tcp_header
    )

    difference = expected_payload - payload_size

    direction = (
        "INBOUND" if destination == LOCAL_IP
        else "OUTBOUND" if source == LOCAL_IP
        else "OTHER"
    )

    stats[f"ipv{version}"] += 1
    stats[f"direction_{direction}"] += 1

    if difference == 0:
        stats["consistent"] += 1
        return

    stats["mismatched"] += 1
    stats[f"mismatch_ipv{version}"] += 1
    stats[f"mismatch_{direction}"] += 1

    if payload_size > 1460:
        stats["mismatch_oversized"] += 1
    else:
        stats["mismatch_normal_size"] += 1

    item = {
        "ip_version": version,
        "direction": direction,
        "source_port": int(tcp.sport),
        "destination_port": int(tcp.dport),
        "payload_bytes": payload_size,
        "declared_payload_bytes": expected_payload,
        "difference_bytes": difference,
        "tcp_flags": str(tcp.flags),
        "tcp_header_bytes": tcp_header
    }

    mismatches.append(item)

    if len(examples) < max_examples:
        examples.append(item)

print("=" * 72)
print("STEP 123 - TCP LENGTH MISMATCH DIAGNOSTIC")
print("=" * 72)
print("Capturing for 20 seconds...")
print("Generate normal HTTPS traffic.")

start = time.perf_counter()

sniff(
    iface=INTERFACE,
    prn=handle,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

differences = Counter(
    item["difference_bytes"]
    for item in mismatches
)

print("\nCAPTURE SUMMARY")
print("-" * 72)

for key in (
    "total",
    "tcp",
    "ipv4",
    "ipv6",
    "consistent",
    "mismatched",
    "mismatch_ipv4",
    "mismatch_ipv6",
    "mismatch_INBOUND",
    "mismatch_OUTBOUND",
    "mismatch_oversized",
    "mismatch_normal_size"
):
    print(f"{key}: {stats[key]}")

print("\nMOST COMMON LENGTH DIFFERENCES")
print("-" * 72)

for difference, count in differences.most_common(10):
    print(
        f"Difference: {difference:+} bytes | "
        f"Packets: {count}"
    )

print("\nFIRST 10 MISMATCH EXAMPLES")
print("-" * 72)

for item in examples[:10]:
    print(
        f"IPv{item['ip_version']} "
        f"{item['direction']} "
        f"payload={item['payload_bytes']} "
        f"declared={item['declared_payload_bytes']} "
        f"difference={item['difference_bytes']:+} "
        f"flags={item['tcp_flags']}"
    )

report = {
    "step": 123,
    "elapsed_seconds": elapsed,
    "statistics": dict(stats),
    "difference_counts": dict(differences),
    "examples": examples,
    "production_modified": False,
    "network_settings_modified": False
}

path = OUT / "step123_length_mismatch_diagnostic.json"

path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 123 COMPLETE")
print("Report:", path)
print("Production files modified: NO")
print("Network settings modified: NO")
