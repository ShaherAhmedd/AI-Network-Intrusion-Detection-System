from pathlib import Path
import ast
import shutil
import subprocess
import sys

root = Path.cwd()
source = root / "src" / "feature_extraction.py"
backup = root / "experiments" / "deep_learning" / "step127_feature_extraction_backup.py"

backup.parent.mkdir(parents=True, exist_ok=True)

original = source.read_text(encoding="utf-8-sig")

old = """        packet_length = len(bytes(transport.payload))
        tcp_payload_length = packet_length"""

new = """        packet_length = len(bytes(transport.payload))

        # Exclude bytes outside the declared IPv4 packet length.
        # Scapy may expose trailing capture bytes as Padding.
        if ip_version == 4:
            declared_payload_length = (
                int(ip.len)
                - int(ip.ihl) * 4
                - int(transport.dataofs) * 4
            )
            packet_length = max(
                0,
                min(packet_length, declared_payload_length)
            )

        tcp_payload_length = packet_length"""

if original.count(old) != 1:
    raise RuntimeError(
        "Expected TCP adapter code not found exactly once. "
        "No production changes made."
    )

if backup.exists():
    raise RuntimeError(
        f"Backup already exists: {backup}. "
        "Refusing to overwrite it."
    )

shutil.copy2(source, backup)

print("Backup created:", backup)

try:
    updated = original.replace(old, new, 1)
    ast.parse(updated)

    source.write_text(updated, encoding="utf-8")

    print("TCP payload correction applied.")

    test_code = r"""
import sys
sys.path.insert(0, "src")

from scapy.all import IP, TCP, UDP, Raw, Padding
from feature_extraction import packet_to_tracker_input_v2

def check(name, packet, expected_length):
    result = packet_to_tracker_input_v2(packet)
    assert result is not None, name
    assert result["packet_length"] == expected_length, (
        name, result["packet_length"], expected_length
    )
    print("PASS:", name)

# Normal TCP payload
normal = IP(
    src="10.0.0.1", dst="10.0.0.2"
) / TCP(sport=12345, dport=443) / Raw(load=b"A" * 100)

normal = IP(bytes(normal))
check("Normal TCP payload", normal, 100)

# IPv4 ACK with six bytes of trailing padding.
ack = IP(
    src="10.0.0.1", dst="10.0.0.2"
) / TCP(sport=443, dport=12345, flags="A")

ack = IP(bytes(ack) + b"\x0e\x4a\x00\x00\x00\x00")

assert ack.haslayer(Padding)
check("Six-byte padding excluded", ack, 0)

# Oversized TCP payload remains unchanged.
large = IP(
    src="10.0.0.1", dst="10.0.0.2"
) / TCP(sport=443, dport=12345) / Raw(load=b"B" * 28640)

large = IP(bytes(large))
check("Oversized TCP payload preserved", large, 28640)

# UDP behavior must remain unchanged.
udp = IP(
    src="10.0.0.1", dst="10.0.0.2"
) / UDP(sport=12345, dport=53) / Raw(load=b"C" * 40)

udp = IP(bytes(udp))
check("UDP unchanged", udp, 40)

print("ALL STEP 127 REGRESSION TESTS PASSED")
"""

    result = subprocess.run(
        [sys.executable, "-c", test_code],
        cwd=root,
        capture_output=True,
        text=True
    )

    print(result.stdout)

    if result.returncode != 0:
        print(result.stderr)
        raise RuntimeError("Regression tests failed.")

    print("STEP 127 COMPLETE")
    print("Production correction: APPLIED")
    print("Model modified: NO")
    print("Network settings modified: NO")

except Exception:
    shutil.copy2(backup, source)
    print("Validation failed. Original source restored.")
    raise
