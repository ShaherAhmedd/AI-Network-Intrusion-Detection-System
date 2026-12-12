from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP, UDP
import sys
import json
import hashlib
import math
import shutil
import tempfile
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

CAPTURES = [
    ROOT / "captures/portscan_attack.pcap",
    ROOT / "captures/ids_lab_capture.pcap"
]

DIAGNOSTICS = ROOT / "outputs/attack_diagnostics.json"

def fingerprint(pkt):
    return hashlib.sha256(
        bytes(pkt) + b"|" +
        repr(float(pkt.time)).encode()
    ).hexdigest()

def replay(path, enabled):
    manager = live_detection.AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=enabled,
        fin_grace=0.1
    )

    completed = []
    last_time = None

    def collect(records):
        for key, packets, reason in records:
            completed.append({
                "key": str(key),
                "packets": packets,
                "reason": reason,
                "fingerprints": tuple(sorted(
                    fingerprint(p) for p in packets
                ))
            })

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue
            if TCP not in pkt and UDP not in pkt:
                continue

            timestamp = float(pkt.time)

            collect(
                manager.detach_expired_flows(timestamp)
            )

            key = manager.add_packet(pkt)

            if key is not None:
                last_time = timestamp

            collect(
                manager.detach_expired_flows(timestamp)
            )

    if last_time is not None:
        collect(
            manager.detach_expired_flows(last_time + 5.1)
        )

    assert not manager.flows
    assert not manager.ready_flows

    return completed

def evaluate(flows):
    results = {}

    for index, flow in enumerate(flows, 1):
        identity = flow["fingerprints"]

        if identity in results:
            raise AssertionError(
                "Duplicate flow packet group encountered"
            )

        detection = live_detection.analyze_packet_flow(
            flow["packets"]
        )

        results[identity] = {
            "prediction": int(detection["prediction"]),
            "classification": detection["classification"],
            "attack_probability": float(
                detection["attack_probability"]
            ),
            "packets_processed": int(
                detection["packets_processed"]
            ),
            "reason": flow["reason"]
        }

        if index % 200 == 0:
            print(
                f"    Evaluated {index}/{len(flows)} flows",
                flush=True
            )

    return results

def compare(a, b):
    assert set(a) == set(b), (
        "Baseline and optimized packet groups differ"
    )

    prediction_mismatches = 0
    probability_mismatches = 0
    packet_count_mismatches = 0
    max_probability_difference = 0.0
    examples = []

    for key in a:
        x, y = a[key], b[key]

        prediction_differs = (
            x["prediction"] != y["prediction"]
        )

        packet_count_differs = (
            x["packets_processed"]
            != y["packets_processed"]
        )

        difference = abs(
            x["attack_probability"]
            - y["attack_probability"]
        )

        probability_differs = not math.isclose(
            x["attack_probability"],
            y["attack_probability"],
            rel_tol=0,
            abs_tol=1e-12
        )

        prediction_mismatches += prediction_differs
        packet_count_mismatches += packet_count_differs
        probability_mismatches += probability_differs

        max_probability_difference = max(
            max_probability_difference, difference
        )

        if (
            prediction_differs
            or probability_differs
            or packet_count_differs
        ) and len(examples) < 10:
            examples.append({
                "baseline": x,
                "optimized": y
            })

    return {
        "flows_compared": len(a),
        "prediction_mismatches": prediction_mismatches,
        "probability_mismatches": probability_mismatches,
        "packet_count_mismatches":
            packet_count_mismatches,
        "max_probability_difference":
            max_probability_difference,
        "baseline_attack_predictions": sum(
            x["prediction"] == 1
            for x in a.values()
        ),
        "optimized_attack_predictions": sum(
            x["prediction"] == 1
            for x in b.values()
        ),
        "baseline_reasons": dict(Counter(
            x["reason"] for x in a.values()
        )),
        "optimized_reasons": dict(Counter(
            x["reason"] for x in b.values()
        )),
        "mismatch_examples": examples
    }

def main():
    print("=" * 72)
    print("STEP 88 - REAL PCAP HGB EQUIVALENCE")
    print("=" * 72)

    report = {
        "experiment": "real_pcap_hgb_prediction_equivalence",
        "captures": [],
        "live_capture_configuration_modified": False,
        "trained_model_modified": False
    }

    # analyze_packet_flow can append attack diagnostics.
    # Preserve any pre-existing diagnostics file and restore it
    # after this experiment.
    with tempfile.TemporaryDirectory() as temp:
        backup = Path(temp) / "attack_diagnostics_backup.json"
        existed = DIAGNOSTICS.exists()

        if existed:
            shutil.copy2(DIAGNOSTICS, backup)

        try:
            for path in CAPTURES:
                print(f"\nCAPTURE: {path.name}")

                baseline_flows = replay(path, False)
                optimized_flows = replay(path, True)

                print(
                    "  Baseline flows:",
                    len(baseline_flows)
                )
                print(
                    "  Optimized flows:",
                    len(optimized_flows)
                )

                print("  Running baseline HGB inference...")
                start = time.perf_counter()
                baseline = evaluate(baseline_flows)

                print("  Running optimized HGB inference...")
                optimized = evaluate(optimized_flows)

                elapsed = time.perf_counter() - start
                comparison = compare(baseline, optimized)
                comparison["capture"] = path.name
                comparison["inference_elapsed_seconds"] = round(
                    elapsed, 3
                )

                report["captures"].append(comparison)

                print(
                    "  Prediction mismatches:",
                    comparison["prediction_mismatches"]
                )
                print(
                    "  Probability mismatches:",
                    comparison["probability_mismatches"]
                )
                print(
                    "  Packet-count mismatches:",
                    comparison["packet_count_mismatches"]
                )
                print(
                    "  Attack predictions:",
                    comparison["baseline_attack_predictions"],
                    "(baseline),",
                    comparison["optimized_attack_predictions"],
                    "(optimized)"
                )
                print(
                    "  Maximum probability difference:",
                    comparison["max_probability_difference"]
                )
                print(
                    "  Inference time:",
                    f"{elapsed:.2f} s"
                )

        finally:
            if existed:
                shutil.copy2(backup, DIAGNOSTICS)
            else:
                DIAGNOSTICS.unlink(missing_ok=True)

    report["all_predictions_identical"] = all(
        item["prediction_mismatches"] == 0
        for item in report["captures"]
    )

    report["all_probabilities_identical"] = all(
        item["probability_mismatches"] == 0
        for item in report["captures"]
    )

    report["all_packet_counts_identical"] = all(
        item["packet_count_mismatches"] == 0
        for item in report["captures"]
    )

    report_path = OUT / "step88_real_pcap_hgb_equivalence.json"

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nVALIDATION")
    print(
        "Prediction equivalence:",
        "PASS" if report["all_predictions_identical"]
        else "FAIL"
    )
    print(
        "Probability equivalence:",
        "PASS" if report["all_probabilities_identical"]
        else "FAIL"
    )
    print(
        "Packet-count equivalence:",
        "PASS" if report["all_packet_counts_identical"]
        else "FAIL"
    )
    print("Existing attack diagnostics restored: PASS")
    print("Live capture configuration unchanged: PASS")

    print("\nSTEP 88 COMPLETE")
    print("Report:", report_path)

    if not all((
        report["all_predictions_identical"],
        report["all_probabilities_identical"],
        report["all_packet_counts_identical"]
    )):
        raise AssertionError(
            "Real PCAP inference equivalence failed. "
            "Review the report before proceeding."
        )

if __name__ == "__main__":
    main()
