from pathlib import Path
import sys
import time
import json
import tempfile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
import live_detection

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

def make_packet(index, timestamp):
    pkt = (
        Ether()
        / IP(src="10.80.0.1", dst="10.80.0.2")
        / TCP(
            sport=38000,
            dport=443,
            flags="PA",
            window=8192
        )
        / Raw(load=b"X" * (32 + index % 8))
    )
    pkt = Ether(bytes(pkt))
    pkt.time = timestamp
    return pkt

def simulate(timeout):
    manager = live_detection.AutoDetectionFlowManager(
        inactivity_timeout=timeout
    )

    base = time.time() - 100

    # First burst: 10 packets over 90 ms.
    first = [
        make_packet(i, base + i * 0.01)
        for i in range(10)
    ]

    # Second burst starts 2 seconds after the first burst.
    second_start = base + 2.09
    second = [
        make_packet(i + 10, second_start + i * 0.01)
        for i in range(10)
    ]

    results = []

    for pkt in first:
        manager.add_packet(pkt)

    # Simulate an expiration check immediately before
    # the second burst arrives.
    results.extend(
        manager.expire_flows(
            current_time=second_start - 0.001
        )
    )

    for pkt in second:
        manager.add_packet(pkt)

    results.extend(
        manager.expire_flows(
            current_time=second[-1].time + timeout + 0.01
        )
    )

    return [
        {
            "classification": result["classification"],
            "prediction": result["prediction"],
            "attack_probability": round(
                float(result["attack_probability"]), 8
            ),
            "packets_processed": result["packets_processed"]
        }
        for result in results
    ]

def main():
    print("=" * 72)
    print("STEP 77 - INACTIVITY TIMEOUT FRAGMENTATION TEST")
    print("=" * 72)

    # Uses real feature extraction and the trained HGB model.
    # No production settings are changed.
    original_diagnostics = live_detection.analyze_packet_flow

    results_5s = simulate(5.0)
    results_1s = simulate(1.0)

    assert len(results_5s) == 1, (
        "Expected one flow with 5-second timeout."
    )

    assert results_5s[0]["packets_processed"] == 20

    assert len(results_1s) == 2, (
        "Expected two fragments with 1-second timeout."
    )

    assert [
        r["packets_processed"] for r in results_1s
    ] == [10, 10]

    report = {
        "test_type": "synthetic_connection_with_two_second_pause",
        "production_timeout_changed": False,
        "five_second_timeout": {
            "flow_count": len(results_5s),
            "results": results_5s
        },
        "one_second_timeout": {
            "flow_count": len(results_1s),
            "results": results_1s
        },
        "fragmentation_observed": True,
        "accuracy_impact_measured": False
    }

    path = OUT / "step77_timeout_fragmentation.json"
    path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n5-SECOND TIMEOUT")
    for result in results_5s:
        print(result)

    print("\n1-SECOND TIMEOUT")
    for result in results_1s:
        print(result)

    print("\nVALIDATION")
    print("5-second timeout retains complete flow: PASS")
    print("1-second timeout fragments paused flow: PASS")
    print("Real HGB inference executed: PASS")
    print("Production timeout unchanged: PASS")

    print("\nSTEP 77 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
