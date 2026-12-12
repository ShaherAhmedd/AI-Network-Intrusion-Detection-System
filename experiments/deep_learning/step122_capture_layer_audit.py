from pathlib import Path
from collections import Counter
import json
import time

from scapy.all import sniff, IP, IPv6, TCP, get_if_list

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
DURATION = 20
LOCAL_IP = "192.168.1.12"

if INTERFACE not in get_if_list():
    raise RuntimeError("Configured Npcap interface not found.")

stats = Counter()
oversized = []
mss_values = Counter()
all_payload_sizes = []

def handle(packet):
    stats["total_packets"] += 1

    if TCP not in packet:
        return

    stats["tcp_packets"] += 1

    tcp = packet[TCP]
    payload_size = len(bytes(tcp.payload))
    all_payload_sizes.append(payload_size)

    if IP in packet:
        ip = packet[IP]
        ip_version = 4
        ip_header_bytes = int(ip.ihl) * 4
        declared_ip_length = int(ip.len)
        declared_tcp_length = (
            declared_ip_length - ip_header_bytes
        )

    elif IPv6 in packet:
        ip = packet[IPv6]
        ip_version = 6
        ip_header_bytes = 40
        declared_ip_length = int(ip.plen) + 40
        declared_tcp_length = int(ip.plen)

    else:
        return

    tcp_header_bytes = (
        int(tcp.dataofs) * 4
        if tcp.dataofs is not None
        else None
    )

    if tcp_header_bytes is None:
        stats["missing_tcp_header_length"] += 1
        return

    declared_payload_length = (
        declared_tcp_length - tcp_header_bytes
    )

    if declared_payload_length != payload_size:
        stats["ip_tcp_length_mismatches"] += 1

    if payload_size > 1460:
        stats["oversized_packets"] += 1

        if ip.src == LOCAL_IP:
            direction = "OUTBOUND"
        elif ip.dst == LOCAL_IP:
            direction = "INBOUND"
        else:
            direction = "OTHER"

        stats[f"oversized_{direction.lower()}"] += 1

        options = dict(
            (name, value)
            for name, value in tcp.options
            if isinstance(name, str)
        )

        mss = options.get("MSS")

        if mss is not None:
            mss_values[str(mss)] += 1

        oversized.append({
            "source_ip": ip.src,
            "destination_ip": ip.dst,
            "source_port": int(tcp.sport),
            "destination_port": int(tcp.dport),
            "direction": direction,
            "ip_version": ip_version,
            "ip_total_length": declared_ip_length,
            "tcp_header_bytes": tcp_header_bytes,
            "tcp_payload_bytes": payload_size,
            "declared_payload_bytes": declared_payload_length,
            "length_consistent": (
                declared_payload_length == payload_size
            ),
            "tcp_sequence": int(tcp.seq),
            "tcp_acknowledgment": int(tcp.ack),
            "tcp_flags": str(tcp.flags),
            "payload_multiple_of_1432": (
                payload_size % 1432 == 0
            ),
            "mss_option": mss
        })

print("=" * 72)
print("STEP 122 - LIVE TCP CAPTURE-LAYER AUDIT")
print("=" * 72)

print("Interface:", INTERFACE)
print("Capture duration:", DURATION, "seconds")
print("Generate HTTPS traffic while capturing.")
print("\nCapturing...")

start = time.perf_counter()

sniff(
    iface=INTERFACE,
    prn=handle,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

large = sorted(
    oversized,
    key=lambda item: item["tcp_payload_bytes"],
    reverse=True
)

exact_multiples = sum(
    item["payload_multiple_of_1432"]
    for item in oversized
)

print("\nCAPTURE SUMMARY")
print("-" * 72)

print("Elapsed:", round(elapsed, 3), "seconds")
print("Total packets:", stats["total_packets"])
print("TCP packets:", stats["tcp_packets"])
print("Oversized TCP packets:", stats["oversized_packets"])
print("Oversized inbound:", stats["oversized_inbound"])
print("Oversized outbound:", stats["oversized_outbound"])
print("IP/TCP length mismatches:", stats["ip_tcp_length_mismatches"])
print("Multiples of 1432:", exact_multiples)

print("\nTOP 15 OVERSIZED PACKETS")
print("-" * 72)

for item in large[:15]:
    print(
        f"{item['direction']:8} "
        f"{item['source_ip']}:{item['source_port']} -> "
        f"{item['destination_ip']}:{item['destination_port']} | "
        f"payload={item['tcp_payload_bytes']} | "
        f"IP length={item['ip_total_length']} | "
        f"consistent={item['length_consistent']} | "
        f"1432-multiple={item['payload_multiple_of_1432']}"
    )

report = {
    "step": 122,
    "elapsed_seconds": elapsed,
    "statistics": dict(stats),
    "oversized_count": len(oversized),
    "oversized_multiples_of_1432": exact_multiples,
    "mss_options": dict(mss_values),
    "largest_packets": large[:50],
    "production_modified": False,
    "network_settings_modified": False,
    "packet_payloads_saved": False
}

report_path = OUT / "step122_capture_layer_audit.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 122 COMPLETE")
print("Report:", report_path)
print("Production files modified: NO")
print("Network settings modified: NO")
