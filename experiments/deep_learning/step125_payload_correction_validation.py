from pathlib import Path
from collections import Counter
import json
import time

from scapy.all import sniff, IP, TCP, Padding

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
DURATION = 20

stats = Counter()
examples = []

def corrected_tcp_payload_length(packet):
    ip = packet[IP]
    tcp = packet[TCP]

    declared = (
        int(ip.len)
        - int(ip.ihl) * 4
        - int(tcp.dataofs) * 4
    )

    # Never count bytes beyond the declared IPv4 payload.
    return max(0, min(declared, len(bytes(tcp.payload))))

def inspect(packet):
    if IP not in packet or TCP not in packet:
        return

    ip = packet[IP]
    tcp = packet[TCP]

    if ip.len is None or ip.ihl is None or tcp.dataofs is None:
        return

    stats["tcp_packets"] += 1

    original = len(bytes(tcp.payload))
    corrected = corrected_tcp_payload_length(packet)

    declared = max(
        0,
        int(ip.len)
        - int(ip.ihl) * 4
        - int(tcp.dataofs) * 4
    )

    if original == corrected:
        stats["unchanged"] += 1
    else:
        stats["corrected"] += 1

        if original == 6 and corrected == 0:
            stats["six_byte_padding_fixed"] += 1

        if len(examples) < 10:
            examples.append({
                "original": original,
                "corrected": corrected,
                "declared": declared,
                "padding_layer": (
                    packet.getlayer(Padding) is not None
                )
            })

    if original > 1460:
        stats["oversized_original"] += 1

    if corrected > 1460:
        stats["oversized_corrected"] += 1

    if original > 1460 and corrected != original:
        stats["oversized_modified"] += 1

print("=" * 72)
print("STEP 125 - TCP PAYLOAD CORRECTION VALIDATION")
print("=" * 72)
print("Capturing for 20 seconds...")

start = time.perf_counter()

sniff(
    iface=INTERFACE,
    prn=inspect,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

print("\nRESULTS")
print("-" * 72)

for key in (
    "tcp_packets",
    "unchanged",
    "corrected",
    "six_byte_padding_fixed",
    "oversized_original",
    "oversized_corrected",
    "oversized_modified"
):
    print(f"{key}: {stats[key]}")

print("\nFIRST CORRECTION EXAMPLES")
print("-" * 72)

for item in examples:
    print(item)

report = {
    "step": 125,
    "elapsed_seconds": elapsed,
    "statistics": dict(stats),
    "examples": examples,
    "production_modified": False,
    "network_settings_modified": False
}

path = OUT / "step125_payload_correction_validation.json"

path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 125 COMPLETE")
print("Report:", path)
print("Production files modified: NO")
print("Network settings modified: NO")
