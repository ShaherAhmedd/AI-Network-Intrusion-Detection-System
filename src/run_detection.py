import argparse
import ctypes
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

    parser.add_argument(
        "--prevention-mode",
        choices=["DRY_RUN", "REAL"],
        default="DRY_RUN",
        help="Prevention mode. Default: DRY_RUN."
    )

    parser.add_argument(
        "--confirm-lab-block",
        action="store_true",
        help="Explicitly authorize temporary blocking in the isolated lab."
    )

    parser.add_argument(
        "--stop-file",
        default=None,
        help="Optional file whose creation requests graceful shutdown."
    )

    args = parser.parse_args()

    if args.prevention_mode == "REAL":
        if not args.confirm_lab_block:
            parser.error(
                "REAL mode requires --confirm-lab-block"
            )

        if args.interface != "Ethernet 2":
            parser.error(
                "REAL mode is restricted to Ethernet 2."
            )

        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            is_admin = False

        if not is_admin:
            parser.error(
                "REAL mode requires Administrator privileges."
            )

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
        check_interval=1.0,
        prevention_mode=args.prevention_mode,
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
    print("Prevention mode:", args.prevention_mode)
    print("Flow timeout:", args.timeout, "seconds")
    print("Event log:", log_path)
    print("Press Ctrl+C to stop.")
    print("=" * 60)

    engine.start()

    try:
        stop_file = Path(args.stop_file) if args.stop_file else None

        while stop_file is None or not stop_file.exists():
            sniff(
                iface=args.interface,
                prn=handle_packet,
                store=False,
                timeout=1,
            )

        print("\nDashboard requested graceful shutdown.")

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
