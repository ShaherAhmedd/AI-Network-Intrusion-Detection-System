import argparse
import sys
from datetime import datetime
from pathlib import Path

from scapy.all import IP, TCP, UDP, sniff

from live_detection import LoggedDetectionEngine


def main():
    parser = argparse.ArgumentParser(
        description="AI Network Intrusion Detection System"
    )

    parser.add_argument(
        "--interface",
        required=True,
        help="Npcap network interface name"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Flow inactivity timeout in seconds"
    )

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    project_root = Path(__file__).resolve().parent.parent

    output_directory = project_root / "outputs"
    output_directory.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    log_path = output_directory / f"detection_{timestamp}.json"

    engine = LoggedDetectionEngine(
        log_path=log_path,
        inactivity_timeout=args.timeout,
        check_interval=1.0
    )

    packet_count = 0

    def handle_packet(packet):
        nonlocal packet_count

        if IP in packet and (TCP in packet or UDP in packet):
            engine.process_packet(packet)
            packet_count += 1

    print("=" * 60)
    print("AI NETWORK INTRUSION DETECTION SYSTEM")
    print("=" * 60)
    print("Interface:", args.interface)
    print("Flow timeout:", args.timeout, "seconds")
    print("Event log:", log_path)
    print("Press Ctrl+C to stop.")
    print("=" * 60)

    engine.start()

    try:
        sniff(
            iface=args.interface,
            prn=handle_packet,
            store=False
        )

    except KeyboardInterrupt:
        print("\nStopping capture...")

    finally:
        engine.stop()

        events = engine.logger.load_events()

        benign_count = sum(
            event.get("prediction") == 0
            for event in events
        )

        attack_count = sum(
            event.get("prediction") == 1
            for event in events
        )

        print("\n" + "=" * 60)
        print("DETECTION SUMMARY")
        print("=" * 60)
        print("Packets captured:", packet_count)
        print("Flows analyzed:", benign_count + attack_count)
        print("Predicted BENIGN:", benign_count)
        print("Predicted ATTACK:", attack_count)
        print(
            "Behavioral alerts:",
            sum(
                event.get("event_type") == "BEHAVIORAL"
                for event in events
            )
        )
        print("Event log:", log_path)
        print("=" * 60)


if __name__ == "__main__":
    main()
