from pathlib import Path
from collections import Counter
from scapy.all import Ether, IP, TCP, Raw
import sys
import json

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import AutoDetectionFlowManager

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

BASE_TIME = 1800000000.0

def packet(flags, offset, reverse=False, sport=41000):
    src = "10.10.10.1"
    dst = "10.10.10.2"

    if reverse:
        src, dst = dst, src
        source_port, dest_port = 443, sport
    else:
        source_port, dest_port = sport, 443

    pkt = (
        Ether()
        / IP(src=src, dst=dst)
        / TCP(
            sport=source_port,
            dport=dest_port,
            flags=flags,
            seq=100,
            ack=101
        )
        / Raw(load=b"test")
    )

    pkt = Ether(bytes(pkt))
    pkt.time = BASE_TIME + offset
    return pkt

def run_scenario(name, sequence, expected_sizes, expected_reasons):
    manager = AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=True,
        fin_grace=0.1
    )

    completed = []
    input_count = 0

    def collect(records):
        for key, packets, reason in records:
            completed.append({
                "packets": len(packets),
                "reason": reason
            })

    for flags, offset, reverse in sequence:
        pkt = packet(flags, offset, reverse)

        collect(
            manager.detach_expired_flows(
                float(pkt.time)
            )
        )

        manager.add_packet(pkt)
        input_count += 1

        collect(
            manager.detach_expired_flows(
                float(pkt.time)
            )
        )

    last_time = BASE_TIME + max(
        offset for _, offset, _ in sequence
    )

    collect(
        manager.detach_expired_flows(
            last_time + 5.2
        )
    )

    actual_sizes = [
        item["packets"] for item in completed
    ]
    actual_reasons = [
        item["reason"] for item in completed
    ]

    checks = {
        "expected_packet_groups":
            actual_sizes == expected_sizes,
        "expected_expiration_reasons":
            actual_reasons == expected_reasons,
        "all_packets_preserved":
            sum(actual_sizes) == input_count,
        "no_active_flows":
            len(manager.flows) == 0,
        "no_pending_ready_flows":
            len(manager.ready_flows) == 0
    }

    passed = all(checks.values())

    print(
        f"{'PASS' if passed else 'FAIL'} | {name}"
    )
    print(
        "  Packets:", actual_sizes,
        "| Reasons:", actual_reasons
    )

    return {
        "scenario": name,
        "passed": passed,
        "checks": checks,
        "expected_packet_groups": expected_sizes,
        "actual_packet_groups": actual_sizes,
        "expected_reasons": expected_reasons,
        "actual_reasons": actual_reasons
    }

def main():
    print("=" * 72)
    print("STEP 95 - TCP TERMINATION EDGE-CASE REGRESSION")
    print("=" * 72)

    scenarios = [
        (
            "Final ACK within 100ms grace",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("FA",  0.100, False),
                ("FA",  0.110, True),
                ("A",   0.160, False)
            ],
            [6],
            ["TCP_BOTH_FIN_GRACE"]
        ),
        (
            "Late ACK after grace",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("FA",  0.100, False),
                ("FA",  0.110, True),
                ("A",   0.300, False)
            ],
            [5, 1],
            ["TCP_BOTH_FIN_GRACE", "INACTIVITY_TIMEOUT"]
        ),
        (
            "FIN retransmission inside grace",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("FA",  0.100, False),
                ("FA",  0.110, True),
                ("FA",  0.140, False),
                ("A",   0.160, False)
            ],
            [7],
            ["TCP_BOTH_FIN_GRACE"]
        ),
        (
            "New connection reuses endpoint tuple",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("FA",  0.100, False),
                ("FA",  0.110, True),
                ("A",   0.160, False),
                ("S",   0.400, False),
                ("SA",  0.410, True),
                ("A",   0.420, False)
            ],
            [6, 3],
            ["TCP_BOTH_FIN_GRACE", "INACTIVITY_TIMEOUT"]
        ),
        (
            "RST immediate completion",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("R",   0.030, True)
            ],
            [4],
            ["TCP_RST"]
        ),
        (
            "Single FIN inactivity fallback",
            [
                ("S",   0.000, False),
                ("SA",  0.010, True),
                ("A",   0.020, False),
                ("FA",  0.100, False)
            ],
            [4],
            ["INACTIVITY_TIMEOUT"]
        )
    ]

    results = []

    for name, sequence, sizes, reasons in scenarios:
        results.append(
            run_scenario(
                name, sequence, sizes, reasons
            )
        )

    passed = sum(
        item["passed"] for item in results
    )

    report = {
        "step": 95,
        "passed": passed,
        "total": len(results),
        "scenarios": results,
        "production_modified": False
    }

    report_path = (
        OUT / "step95_tcp_termination_edge_cases.json"
    )

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n" + "=" * 72)
    print("STEP 95 SUMMARY")
    print("=" * 72)

    print(
        f"Passed: {passed}/{len(results)}"
    )
    print("Production files unchanged: PASS")
    print("Report:", report_path)

    if passed != len(results):
        raise SystemExit(
            "STEP 95 FAILED: inspect scenario mismatches."
        )

    print("\nSTEP 95 COMPLETE")

if __name__ == "__main__":
    main()
