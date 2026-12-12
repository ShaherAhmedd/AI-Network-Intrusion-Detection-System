from pathlib import Path
import sys
import json
import tempfile
import time

ROOT = Path.cwd()
SRC = ROOT / "src"
OUT = ROOT / "experiments/deep_learning"
PCAP = ROOT / "captures/portscan_attack.pcap"

sys.path.insert(0, str(SRC))

from scapy.all import PcapReader
from live_detection import (
    LoggedDetectionEngine,
    DetectionEventLogger
)

if not PCAP.exists():
    raise FileNotFoundError(PCAP)

OUT.mkdir(parents=True, exist_ok=True)

results = []

print("=" * 72)
print("STEP 103 - CONTROLLED ENGINE INTEGRATION TEST")
print("=" * 72)

for mode in ("baseline", "optimized"):
    with tempfile.TemporaryDirectory(
        prefix=f"ids_step103_{mode}_"
    ) as temp_dir:

        log_path = Path(temp_dir) / "events.jsonl"

        engine = LoggedDetectionEngine(
            log_path=str(log_path),
            inactivity_timeout=5.0,
            check_interval=1.0,
            termination_aware=(mode == "optimized"),
            fin_grace=0.1
        )

        packet_count = 0

        start = time.perf_counter()

        with PcapReader(str(PCAP)) as reader:
            for pkt in reader:
                engine.process_packet(pkt)
                packet_count += 1

        # Persist behavioral alerts without starting the
        # background expiration worker.
        engine.flush_detections()

        events = DetectionEventLogger(
            str(log_path)
        ).load_events()

        behavioral = [
            event for event in events
            if event.get("event_type") == "BEHAVIORAL"
            and event.get("attack_type") == "PORT_SCAN"
        ]

        elapsed = time.perf_counter() - start

        passed = (
            packet_count == 2005
            and len(behavioral) == 1
            and behavioral[0].get("source_ip")
                == "192.168.100.20"
            and behavioral[0].get("destination_ip")
                == "192.168.100.10"
        )

        result = {
            "mode": mode,
            "passed": passed,
            "packet_count": packet_count,
            "behavioral_portscan_events": len(behavioral),
            "elapsed_seconds": round(elapsed, 4),
            "termination_aware": mode == "optimized",
            "network_capture_started": False
        }

        results.append(result)

        print(
            f"{'PASS' if passed else 'FAIL'} "
            f"| {mode}"
        )
        print("  Packets:", packet_count)
        print(
            "  Persisted port-scan alerts:",
            len(behavioral)
        )
        print(
            "  Processing time:",
            round(elapsed, 4), "seconds"
        )

report = {
    "step": 103,
    "passed": sum(r["passed"] for r in results),
    "total": len(results),
    "results": results,
    "production_modified": False,
    "network_capture_started": False
}

report_path = (
    OUT / "step103_engine_integration.json"
)

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 103 SUMMARY")
print("=" * 72)

print(
    f"Passed: {report['passed']}/{report['total']}"
)
print("Network capture started: NO")
print("Production files modified: NO")
print("Report:", report_path)

if report["passed"] != report["total"]:
    raise SystemExit(
        "STEP 103 FAILED"
    )

print("\nSTEP 103 COMPLETE")
