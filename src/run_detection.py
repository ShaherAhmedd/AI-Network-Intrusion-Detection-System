import argparse
import ctypes
import json
import time
import sys
from datetime import datetime, timezone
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

    parser.add_argument(
        "--telemetry-file",
        default=None,
        help="Optional JSON file for live packet telemetry."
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
    last_packet_at = None
    session_started = time.time()
    telemetry_path = (
        Path(args.telemetry_file).resolve()
        if args.telemetry_file else None
    )

    def utc_now():
        return datetime.now(timezone.utc).isoformat()

    def write_telemetry(status):
        if telemetry_path is None:
            return

        events = []

        try:
            events = engine.logger.load_events()
        except (OSError, ValueError, TypeError):
            pass

        if not isinstance(events, list):
            events = []

        ml_events = [
            event for event in events
            if isinstance(event, dict)
            and event.get("event_type", "ML") == "ML"
        ]

        payload = {
            "status": status,
            "interface": args.interface,
            "prevention_mode": args.prevention_mode,
            "packets_captured": packet_count,
            "flows_analyzed": len(ml_events),
            "total_events": len(events),
            "last_packet_at": last_packet_at,
            "started_at": session_started,
            "uptime_seconds": round(
                time.time() - session_started, 1
            ),
            "updated_at": utc_now(),
        }

        try:
            telemetry_path.parent.mkdir(
                parents=True, exist_ok=True
            )

            temporary = telemetry_path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(payload, indent=2),
                encoding="utf-8",
            )
            temporary.replace(telemetry_path)

        except OSError as exc:
            print("Telemetry write warning:", exc)

    def handle_packet(packet):
        nonlocal packet_count, last_packet_at

        if IP in packet and (TCP in packet or UDP in packet):
            engine.process_packet(packet)
            packet_count += 1
            last_packet_at = utc_now()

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
    write_telemetry("RUNNING")

    try:
        stop_file = Path(args.stop_file) if args.stop_file else None

        while stop_file is None or not stop_file.exists():
            sniff(
                iface=args.interface,
                prn=handle_packet,
                store=False,
                timeout=1,
            )
            write_telemetry("RUNNING")

        print("\nDashboard requested graceful shutdown.")

    except KeyboardInterrupt:
        print("\nStopping capture...")

    finally:
        try:
            engine.stop()
        finally:
            write_telemetry("STOPPED")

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
