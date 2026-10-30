import subprocess
import struct
import threading
from datetime import datetime
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP

from live_detection import LoggedDetectionEngine

# Remote Ubuntu Target configuration
SSH_HOST = "localhost"
SSH_PORT = 2222
SSH_USER = "idsuser"

# Isolated VirtualBox network interface
CAPTURE_INTERFACE = "enp0s3"

# Detection event log
PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_PATH = PROJECT_ROOT / "outputs" / "live_detection_events.json"


def start_remote_capture():
    """Start tcpdump on the Ubuntu Target VM through SSH."""

    remote_command = (
        f"sudo -n /usr/bin/tcpdump "
        f"-i {CAPTURE_INTERFACE} -U -w - -n"
    )

    ssh_command = [
        "ssh",
        "-p",
        str(SSH_PORT),
        f"{SSH_USER}@{SSH_HOST}",
        remote_command,
    ]

    print("[INFO] Connecting to Ubuntu Target...")
    print(f"[INFO] Capturing from {CAPTURE_INTERFACE}")

    process = subprocess.Popen(
        ssh_command,
        stdout=subprocess.PIPE,
    )

    return process
def read_exact(stream, size):
    """Read exactly the requested number of bytes."""
    data = bytearray()

    while len(data) < size:
        chunk = stream.read(size - len(data))

        if not chunk:
            return None

        data.extend(chunk)

    return bytes(data)


def stream_packets(process):
    """Read PCAP records and convert them into Scapy packets."""

    stream = process.stdout

    # Read the 24-byte PCAP global header
    header = read_exact(stream, 24)

    if header is None:
        raise RuntimeError("Failed to receive PCAP header.")

    # Determine PCAP byte order
    magic = header[:4]

    if magic == b"\xd4\xc3\xb2\xa1":
        byte_order = "<"
        timestamp_divisor = 1_000_000
    elif magic == b"\xa1\xb2\xc3\xd4":
        byte_order = ">"
        timestamp_divisor = 1_000_000
    elif magic == b"\x4d\x3c\xb2\xa1":
        byte_order = "<"
        timestamp_divisor = 1_000_000_000
    elif magic == b"\xa1\xb2\x3c\x4d":
        byte_order = ">"
        timestamp_divisor = 1_000_000_000
    else:
        raise ValueError("Unsupported PCAP format.")

    # Confirm Ethernet link-layer format
    link_type = struct.unpack(byte_order + "I", header[20:24])[0] & 0xFFFF

    if link_type != 1:
        raise ValueError(f"Unsupported link-layer type: {link_type}")

    print("[INFO] PCAP stream connected successfully.")

    while True:
        record_header = read_exact(stream, 16)

        if record_header is None:
            break

        ts_sec, ts_fraction, captured_length, original_length = (
            struct.unpack(byte_order + "IIII", record_header)
        )

        if captured_length > 262144:
            raise ValueError("Invalid packet length in PCAP stream.")

        packet_data = read_exact(stream, captured_length)

        if packet_data is None:
            break

        packet = Ether(packet_data)
        packet.time = ts_sec + ts_fraction / timestamp_divisor

        yield packet


def run_live_detection():
    """Process remotely captured packets using the hybrid IDS."""

    engine = LoggedDetectionEngine(
        log_path=LOG_PATH,
        inactivity_timeout=5.0,
        check_interval=1.0,
    )

    process = None
    packet_count = 0

    try:
        process = start_remote_capture()
        engine.start()

        print("[INFO] Live intrusion detection started.")
        print("[INFO] Waiting for network traffic...")
        print("[INFO] Press Ctrl+C to stop.")

        for packet in stream_packets(process):

            # Our ML flow extractor supports TCP and UDP.
            # The behavioral detector also examines TCP packets.
            if IP not in packet or not (
                TCP in packet or UDP in packet
            ):
                continue

            engine.process_packet(packet)
            packet_count += 1

            # Save any pending behavioral alerts immediately.
            saved = engine.flush_detections()

            if saved:
                print(
                    f"[ALERT] {saved} detection event(s) saved."
                )

            if packet_count % 100 == 0:
                print(
                    f"[INFO] Processed {packet_count} packets."
                )

    except KeyboardInterrupt:
        print("\n[INFO] Stopping live detection...")

    finally:
        if process is not None:
            print("[INFO] Closing SSH capture connection...")
            try:
                process.terminate()
                process.wait(timeout=3)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                process.kill()
                process.wait(timeout=3)

        print("[INFO] Stopping detection engine...")
        engine.stop()
        print(f"[INFO] Total TCP/UDP packets: {packet_count}")
        print(f"[INFO] Detection log: {LOG_PATH}")

if __name__ == "__main__":
    run_live_detection()
