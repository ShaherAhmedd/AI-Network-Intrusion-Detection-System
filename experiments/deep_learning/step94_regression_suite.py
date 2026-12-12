from pathlib import Path
import subprocess
import sys
import json
import time
from datetime import datetime, timezone

ROOT = Path.cwd()
EXPERIMENTS = ROOT / "experiments/deep_learning"

TESTS = [
    ("Expiration API compatibility",
     "step92_expiration_api_regression.py"),

    ("Real PCAP flow grouping",
     "step87_real_pcap_replay.py"),

    ("Real PCAP HGB equivalence",
     "step88_real_pcap_hgb.py"),

    ("Behavioral port-scan detection",
     "step90_behavioral_portscan.py"),

    ("Behavioral JSONL persistence",
     "step91_behavioral_persistence.py")
]

def main():
    print("=" * 72)
    print("STEP 94 - POST-FIX REGRESSION SUITE")
    print("=" * 72)

    results = []

    for name, filename in TESTS:
        path = EXPERIMENTS / filename

        if not path.exists():
            raise FileNotFoundError(path)

        print(f"\nRUNNING: {name}", flush=True)

        start = time.perf_counter()

        result = subprocess.run(
            [sys.executable, str(path)],
            cwd=str(ROOT),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT
        )

        elapsed = time.perf_counter() - start

        passed = result.returncode == 0

        # Some older diagnostic scripts return 0 even if a
        # validation field reports failure. Check both.
        if filename == "step92_expiration_api_regression.py":
            report_path = (
                EXPERIMENTS /
                "step92_expiration_api_regression.json"
            )

            if report_path.exists():
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )

                passed = passed and all([
                    report["legacy_api"]["passed"],
                    report["new_api_baseline"]["passed"],
                    report["new_api_termination_aware"]["passed"]
                ])
            else:
                passed = False

        if filename == "step87_real_pcap_replay.py":
            report_path = (
                EXPERIMENTS /
                "step87_real_pcap_replay.json"
            )

            if report_path.exists():
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )

                passed = passed and all(
                    item["lossless_replay"]
                    and item["identical_packet_groups"]
                    and item["same_accepted_packet_count"]
                    for item in report["captures"]
                )
            else:
                passed = False

        if filename == "step88_real_pcap_hgb.py":
            report_path = (
                EXPERIMENTS /
                "step88_real_pcap_hgb_equivalence.json"
            )

            if report_path.exists():
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )

                passed = passed and all([
                    report["all_predictions_identical"],
                    report["all_probabilities_identical"],
                    report["all_packet_counts_identical"]
                ])
            else:
                passed = False

        if filename == "step90_behavioral_portscan.py":
            report_path = (
                EXPERIMENTS /
                "step90_behavioral_portscan.json"
            )

            if report_path.exists():
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )

                passed = (
                    passed
                    and report["behavioral_alert_count"] >= 1
                    and report["alert_sources"].get(
                        "192.168.100.20", 0
                    ) >= 1
                )
            else:
                passed = False

        if filename == "step91_behavioral_persistence.py":
            report_path = (
                EXPERIMENTS /
                "step91_behavioral_persistence.json"
            )

            if report_path.exists():
                report = json.loads(
                    report_path.read_text(encoding="utf-8")
                )

                passed = (
                    passed
                    and report["behavioral_events"] == 1
                    and all(report["checks"].values())
                )
            else:
                passed = False

        entry = {
            "test": name,
            "script": filename,
            "passed": passed,
            "duration_seconds": round(elapsed, 3),
            "return_code": result.returncode,
            "output_tail": result.stdout[-4000:]
        }

        results.append(entry)

        print(
            f"{'PASS' if passed else 'FAIL'} "
            f"| {elapsed:.2f}s",
            flush=True
        )

        if not passed:
            print(result.stdout[-4000:], flush=True)

    report = {
        "step": 94,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "tests": results,
        "passed": sum(x["passed"] for x in results),
        "failed": sum(not x["passed"] for x in results),
        "production_modified": False
    }

    report_path = (
        EXPERIMENTS /
        "step94_postfix_regression.json"
    )

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n" + "=" * 72)
    print("STEP 94 SUMMARY")
    print("=" * 72)

    for item in results:
        status = "PASS" if item["passed"] else "FAIL"
        print(f"{status:4s} | {item['test']}")

    print(
        f"\nPassed: {report['passed']}/{len(TESTS)}"
    )

    print("Report:", report_path)

    if report["failed"]:
        raise SystemExit(
            "STEP 94 FAILED: investigate failing tests."
        )

    print("\nSTEP 94 COMPLETE")

if __name__ == "__main__":
    main()
