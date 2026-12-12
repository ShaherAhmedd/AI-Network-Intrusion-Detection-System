from pathlib import Path
from collections import Counter
import json
import time

from scapy.all import sniff, Ether, IP, TCP, Padding, Raw

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
DURATION = 20

stats = Counter()
examples = []

def inspect_packet(packet):
    if IP not in packet or TCP not in packet:
        return

    ip = packet[IP]
    tcp = packet[TCP]

    if ip.ihl is None or ip.len is None or tcp.dataofs is None:
        return

    ip_header = int(ip.ihl) * 4
    tcp_header = int(tcp.dataofs) * 4

    declared_payload = int(ip.len) - ip_header - tcp_header
    decoded_payload = len(bytes(tcp.payload))

    if declared_payload == decoded_payload:
        return

    stats["mismatches"] += 1

    raw_ip = bytes(ip)
    raw_tcp = bytes(tcp)
    raw_packet = bytes(packet)

    padding_layer = packet.getlayer(Padding)
    padding_bytes = (
        bytes(padding_layer.load)
        if padding_layer is not None
        else b""
    )

    raw_layer = tcp.getlayer(Raw)
    raw_bytes = (
        bytes(raw_layer.load)
        if raw_layer is not None
        else b""
    )

    difference = declared_payload - decoded_payload

    stats[f"difference_{difference}"] += 1

    if len(examples) < 12:
        examples.append({
            "ip_declared_total_length": int(ip.len),
            "actual_serialized_ip_length": len(raw_ip),
            "actual_serialized_tcp_length": len(raw_tcp),
            "actual_serialized_packet_length": len(raw_packet),
            "declared_tcp_payload": declared_payload,
            "decoded_tcp_payload": decoded_payload,
            "difference": difference,
            "tcp_flags": str(tcp.flags),
            "has_padding_layer": padding_layer is not None,
            "padding_length": len(padding_bytes),
            "raw_layer_length": len(raw_bytes),
            "tcp_payload_layer_type": (
                tcp.payload.__class__.__name__
            ),
            "extra_bytes_hex": (
                bytes(tcp.payload)[-16:].hex()
            )
        })

print("=" * 72)
print("STEP 124 - TCP TRAILING-BYTES INVESTIGATION")
print("=" * 72)
print("Capturing for 20 seconds...")

start = time.perf_counter()

sniff(
    iface=INTERFACE,
    prn=inspect_packet,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

print("\nRESULTS")
print("-" * 72)
print("Elapsed seconds:", round(elapsed, 3))
print("Mismatches:", stats["mismatches"])

for key, value in sorted(stats.items()):
    if key.startswith("difference_"):
        print(f"{key}: {value}")

print("\nFIRST 10 EXAMPLES")
print("-" * 72)

for item in examples[:10]:
    print(
        f"IP declared={item['ip_declared_total_length']} | "
        f"IP serialized={item['actual_serialized_ip_length']} | "
        f"TCP payload={item['decoded_tcp_payload']} | "
        f"declared payload={item['declared_tcp_payload']} | "
        f"padding={item['padding_length']} | "
        f"layer={item['tcp_payload_layer_type']} | "
        f"extra={item['extra_bytes_hex']}"
    )

report = {
    "step": 124,
    "elapsed_seconds": elapsed,
    "statistics": dict(stats),
    "examples": examples,
    "production_modified": False,
    "network_settings_modified": False
}

path = OUT / "step124_trailing_bytes_audit.json"

path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 124 COMPLETE")
print("Report:", path)
print("Production files modified: NO")
print("Network settings modified: NO")
