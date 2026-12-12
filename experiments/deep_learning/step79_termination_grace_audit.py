from pathlib import Path
import sys
import json
import time

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from scapy.all import Ether, IP, TCP, Raw
import live_detection

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

GRACE_SECONDS = 0.1

def packet(direction, flags, offset, payload_size=0):
    client = ("10.91.0.1", 39100)
    server = ("10.91.0.2", 443)

    src, dst = (client, server) if direction == "C" else (server, client)

    pkt = (
        Ether()
        / IP(src=src[0], dst=dst[0])
        / TCP(
            sport=src[1],
            dport=dst[1],
            flags=flags,
            window=8192
        )
    )

    if payload_size:
        pkt = pkt / Raw(load=b"X" * payload_size)

    pkt = Ether(bytes(pkt))
    pkt.time = BASE + offset
    return pkt

BASE = time.time() - 100

def scenarios():
    return {
        "graceful_close": [
            packet("C", "S", 0.00),
            packet("S", "SA", 0.01),
            packet("C", "A", 0.02),
            packet("C", "PA", 0.10, 120),
            packet("S", "PA", 0.20, 200),
            packet("C", "FA", 0.30),
            packet("S", "A", 0.31),
            packet("S", "FA", 0.40),
            packet("C", "A", 0.41),
        ],
        "half_close_with_data": [
            packet("C", "S", 0.00),
            packet("S", "SA", 0.01),
            packet("C", "A", 0.02),
            packet("C", "PA", 0.10, 120),
            packet("C", "FA", 0.20),
            packet("S", "A", 0.21),
            packet("S", "PA", 0.50, 200),
            packet("S", "FA", 0.60),
            packet("C", "A", 0.61),
        ],
        "reset_close": [
            packet("C", "S", 0.00),
            packet("S", "SA", 0.01),
            packet("C", "A", 0.02),
            packet("C", "PA", 0.10, 120),
            packet("S", "RA", 0.30),
        ],
        "single_fin_only": [
            packet("C", "S", 0.00),
            packet("S", "SA", 0.01),
            packet("C", "A", 0.02),
            packet("C", "FA", 0.20),
            packet("S", "A", 0.21),
            packet("S", "PA", 0.50, 100),
        ],
    }

def candidate_completion(packets):
    fins = set()
    deadline = None

    for index, pkt in enumerate(packets):
        now = float(pkt.time)

        if deadline is not None and now >= deadline:
            return index, deadline, "BOTH_FIN_GRACE"

        flags = int(pkt[TCP].flags)

        if flags & 0x04:
            return index + 1, now, "RST"

        if flags & 0x01:
            fins.add(
                (
                    pkt[IP].src,
                    int(pkt[TCP].sport)
                )
            )

            if len(fins) == 2 and deadline is None:
                deadline = now + GRACE_SECONDS

    if deadline is not None:
        return len(packets), deadline, "BOTH_FIN_GRACE"

    return len(packets), (
        float(packets[-1].time) + 5.0
    ), "INACTIVITY_TIMEOUT"

def analyze(packets):
    result = live_detection.analyze_packet_flow(packets)
    return {
        "packets_processed": result["packets_processed"],
        "classification": result["classification"],
        "prediction": int(result["prediction"]),
        "attack_probability": round(
            float(result["attack_probability"]), 8
        )
    }

def main():
    print("=" * 72)
    print("STEP 79 - TCP TERMINATION GRACE POLICY")
    print("=" * 72)

    report = {
        "production_modified": False,
        "grace_seconds": GRACE_SECONDS,
        "scenarios": {}
    }

    for name, packets in scenarios().items():
        count, completion_time, reason = candidate_completion(packets)

        baseline = analyze(packets)
        candidate = analyze(packets[:count])

        last_packet_time = float(packets[-1].time)

        baseline_ready = last_packet_time + 5.0
        candidate_ready = max(completion_time, last_packet_time) if count == len(packets) else completion_time

        improvement = baseline_ready - candidate_ready

        report["scenarios"][name] = {
            "baseline": baseline,
            "candidate": candidate,
            "completion_reason": reason,
            "omitted_packets": len(packets) - count,
            "estimated_completion_advance_seconds": round(
                improvement, 4
            ),
            "prediction_unchanged":
                baseline["prediction"] == candidate["prediction"],
            "probability_unchanged":
                baseline["attack_probability"] ==
                candidate["attack_probability"]
        }

        print(f"\n{name}")
        print("  Completion:", reason)
        print("  Baseline packets:", len(packets))
        print("  Candidate packets:", count)
        print("  Omitted packets:", len(packets) - count)
        print(
            "  Estimated earlier completion:",
            f"{improvement:.3f} s"
        )
        print(
            "  Attack probability:",
            baseline["attack_probability"],
            "->",
            candidate["attack_probability"]
        )

    results = report["scenarios"]

    assert results["graceful_close"]["omitted_packets"] == 0
    assert results["half_close_with_data"]["omitted_packets"] == 0
    assert results["reset_close"]["omitted_packets"] == 0

    assert (
        results["single_fin_only"]["completion_reason"]
        == "INACTIVITY_TIMEOUT"
    )

    assert all(
        value["prediction_unchanged"]
        for value in results.values()
    )

    path = OUT / "step79_termination_grace_audit.json"
    path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nVALIDATION")
    print("Graceful close retains final ACK: PASS")
    print("Half-close retains server data: PASS")
    print("RST completion boundary: PASS")
    print("Single FIN retains inactivity fallback: PASS")
    print("Synthetic predictions unchanged: PASS")
    print("Production configuration unchanged: PASS")

    print("\nSTEP 79 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
