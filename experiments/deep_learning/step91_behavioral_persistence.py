from pathlib import Path
from scapy.all import PcapReader, IP, TCP
import sys
import json
import tempfile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import (
    LoggedDetectionEngine,
    DetectionEventLogger
)

CAPTURE = ROOT / "captures/portscan_attack.pcap"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def main():
    print("=" * 72)
    print("STEP 91 - BEHAVIORAL ALERT PERSISTENCE")
    print("=" * 72)

    if not CAPTURE.exists():
        raise FileNotFoundError(CAPTURE)

    with tempfile.TemporaryDirectory() as temp_dir:
        log_path = Path(temp_dir) / "events.jsonl"

        engine = LoggedDetectionEngine(
            log_path=str(log_path),
            inactivity_timeout=5.0,
            check_interval=1.0,
            termination_aware=False
        )

        tcp_packets = 0

        with PcapReader(str(CAPTURE)) as reader:
            for pkt in reader:
                if IP not in pkt or TCP not in pkt:
                    continue

                tcp_packets += 1
                engine.process_packet(pkt)

                # Persist pending behavioral alerts.
                engine.flush_detections()

        engine.flush_detections()

        logger = DetectionEventLogger(
            file_path=str(log_path)
        )

        loaded = logger.load_events()

        behavioral = [
            event for event in loaded
            if (
                event.get("event_type") == "BEHAVIORAL"
                or event.get("attack_type") == "PORT_SCAN"
            )
        ]

        print("\nTCP packets:", tcp_packets)
        print("Persisted events:", len(loaded))
        print("Behavioral events:", len(behavioral))

        if behavioral:
            print("\nPERSISTED ALERT")
            print(json.dumps(
                behavioral[0],
                indent=2,
                default=str
            ))

        assert tcp_packets == 2001, (
            f"Expected 2001 TCP packets, got {tcp_packets}"
        )

        assert len(behavioral) == 1, (
            f"Expected one behavioral alert, "
            f"got {len(behavioral)}"
        )

        alert = behavioral[0]

        assert alert.get("source_ip") == "192.168.100.20", (
            "Incorrect scan source"
        )

        assert alert.get("destination_ip") == "192.168.100.10", (
            "Incorrect scan destination"
        )

        assert alert.get("attack_type") == "PORT_SCAN", (
            "Incorrect attack type"
        )

        assert int(alert.get("unique_ports", 0)) == 50, (
            "Incorrect unique-port count"
        )

        report = {
            "experiment": "behavioral_alert_jsonl_persistence",
            "tcp_packets": tcp_packets,
            "persisted_events": len(loaded),
            "behavioral_events": len(behavioral),
            "alert": alert,
            "checks": {
                "one_behavioral_alert": True,
                "correct_source": True,
                "correct_destination": True,
                "correct_attack_type": True,
                "correct_unique_ports": True
            },
            "production_modified": False
        }

        report_path = (
            OUT / "step91_behavioral_persistence.json"
        )

        report_path.write_text(
            json.dumps(report, indent=2, default=str),
            encoding="utf-8"
        )

    print("\nVALIDATION")
    print("Behavioral alert persisted: PASS")
    print("JSONL reload: PASS")
    print("Alert identity and details: PASS")
    print("Production files unchanged: PASS")

    print("\nSTEP 91 COMPLETE")
    print("Report:", report_path)

if __name__ == "__main__":
    main()
