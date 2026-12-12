from scapy.all import sniff, IP, TCP, UDP
from collections import Counter
import time

INTERFACE = r"\Device\NPF_{F41BB274-792D-40CB-A2CB-55F3BD122120}"
DURATION = 10

counts = Counter()

def handle_packet(packet):
    counts["total"] += 1

    if TCP in packet:
        counts["tcp"] += 1
    elif UDP in packet:
        counts["udp"] += 1
    elif IP in packet:
        counts["other_ip"] += 1
    else:
        counts["non_ip"] += 1

print("=" * 72)
print("STEP 105 - CONTROLLED LIVE PACKET CAPTURE")
print("=" * 72)

print("Interface:", INTERFACE)
print("Duration:", DURATION, "seconds")
print("\nCapturing packets...")

start = time.perf_counter()

sniff(
    iface=INTERFACE,
    prn=handle_packet,
    store=False,
    timeout=DURATION
)

elapsed = time.perf_counter() - start

print("\n" + "=" * 72)
print("CAPTURE RESULTS")
print("=" * 72)

print("Total packets:", counts["total"])
print("TCP packets:", counts["tcp"])
print("UDP packets:", counts["udp"])
print("Other IP packets:", counts["other_ip"])
print("Non-IP packets:", counts["non_ip"])
print("Capture duration:", round(elapsed, 3), "seconds")

if counts["total"] > 0:
    print("\nPASS - Live packet capture is working.")
else:
    print("\nWARNING - No packets captured.")
    print("Check interface selection and Npcap installation.")

print("\nSTEP 105 COMPLETE")
