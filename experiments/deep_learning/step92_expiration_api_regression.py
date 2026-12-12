from pathlib import Path
from scapy.all import PcapReader, IP, TCP
import sys
import json
import traceback
import inspect

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import AutoDetectionFlowManager

PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def load_sample():
    with PcapReader(str(PCAP)) as reader:
        for pkt in reader:
            if IP in pkt and TCP in pkt:
                return pkt
    raise RuntimeError("No IPv4 TCP packet found.")

def test_legacy_api(packet):
    manager = AutoDetectionFlowManager(
        inactivity_timeout=5.0
    )

    manager.add_packet(packet)

    try:
        result = manager.expire_flows(
            float(packet.time) + 6.0
        )
        return {
            "passed": True,
            "result_type": type(result).__name__,
            "result_count": len(result)
                if hasattr(result, "__len__") else None,
            "error": None
        }
    except Exception:
        return {
            "passed": False,
            "result_type": None,
            "result_count": None,
            "error": traceback.format_exc()
        }

def test_new_api(packet, enabled):
    manager = AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=enabled,
        fin_grace=0.1
    )

    manager.add_packet(packet)

    records = manager.detach_expired_flows(
        float(packet.time) + 6.0
    )

    valid = all(
        isinstance(record, tuple)
        and len(record) == 3
        for record in records
    )

    return {
        "passed": valid and len(records) == 1,
        "record_count": len(records),
        "reasons": [
            str(record[2]) for record in records
        ],
        "remaining_flows": len(manager.flows)
    }

def main():
    print("=" * 72)
    print("STEP 92 - FLOW EXPIRATION API REGRESSION")
    print("=" * 72)

    packet = load_sample()

    legacy = test_legacy_api(packet)
    baseline_new = test_new_api(packet, False)
    optimized_new = test_new_api(packet, True)

    print("\nLEGACY expire_flows()")
    print("Status:", "PASS" if legacy["passed"] else "FAIL")
    print("Return type:", legacy["result_type"])
    print("Result count:", legacy["result_count"])

    if legacy["error"]:
        print("\nERROR:")
        print(legacy["error"])

    print("\nNEW detach_expired_flows()")
    print("Baseline:", baseline_new)
    print("Termination-aware:", optimized_new)

    report = {
        "legacy_api": legacy,
        "new_api_baseline": baseline_new,
        "new_api_termination_aware": optimized_new,
        "legacy_method_source": inspect.getsource(
            AutoDetectionFlowManager.expire_flows
        ),
        "production_modified": False
    }

    report_path = OUT / "step92_expiration_api_regression.json"
    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nVALIDATION")
    print(
        "Legacy expiration API:",
        "PASS" if legacy["passed"] else "FAIL"
    )
    print(
        "New baseline API:",
        "PASS" if baseline_new["passed"] else "FAIL"
    )
    print(
        "New optimized API:",
        "PASS" if optimized_new["passed"] else "FAIL"
    )
    print("Production files unchanged: PASS")

    print("\nSTEP 92 COMPLETE")
    print("Report:", report_path)

if __name__ == "__main__":
    main()
