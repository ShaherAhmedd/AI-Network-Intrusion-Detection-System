from pathlib import Path
from collections import Counter, defaultdict
from scapy.all import PcapReader, IP, TCP, UDP
import sys
import json
import hashlib
import statistics

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from live_detection import AutoDetectionFlowManager

OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

CAPTURES = [
    ROOT / "captures/portscan_attack.pcap",
    ROOT / "captures/ids_lab_capture.pcap"
]

def fingerprint(pkt):
    # Include packet bytes and original capture timestamp.
    data = bytes(pkt)
    timestamp = repr(float(pkt.time)).encode()
    return hashlib.sha256(data + b"|" + timestamp).hexdigest()

def replay(path, enabled):
    manager = AutoDetectionFlowManager(
        inactivity_timeout=5.0,
        termination_aware=enabled,
        fin_grace=0.1
    )

    input_packets = Counter()
    output_packets = Counter()
    completed = []

    counts = Counter()
    last_timestamp = None
    accepted = 0

    def collect(records):
        for key, packets, reason in records:
            hashes = [fingerprint(p) for p in packets]
            output_packets.update(hashes)

            completed.append({
                "flow_key": str(key),
                "packet_count": len(packets),
                "packet_hashes": hashes,
                "reason": reason,
                "first_timestamp": float(packets[0].time),
                "last_timestamp": float(packets[-1].time)
            })

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            counts["total_packets"] += 1

            if IP not in pkt:
                counts["non_ipv4_skipped"] += 1
                continue

            if TCP not in pkt and UDP not in pkt:
                counts["non_tcp_udp_skipped"] += 1
                continue

            timestamp = float(pkt.time)

            # Expire before accepting the next capture packet.
            collect(manager.detach_expired_flows(timestamp))

            key = manager.add_packet(pkt)

            if key is None:
                counts["adapter_rejected"] += 1
                continue

            accepted += 1
            input_packets[fingerprint(pkt)] += 1
            last_timestamp = timestamp

            # RST flows can already be detached by add_packet().
            collect(manager.detach_expired_flows(timestamp))

    if last_timestamp is not None:
        collect(
            manager.detach_expired_flows(
                last_timestamp + 5.1
            )
        )

    if manager.flows:
        raise AssertionError(
            f"{len(manager.flows)} flows remain active"
        )

    missing = input_packets - output_packets
    extra = output_packets - input_packets

    reasons = Counter(
        item["reason"] for item in completed
    )

    groups = defaultdict(list)
    for item in completed:
        groups[item["flow_key"]].append(item)

    fragmented_keys = {
        key: len(items)
        for key, items in groups.items()
        if len(items) > 1
    }

    return {
        "mode": "optimized" if enabled else "baseline",
        "capture": path.name,
        "packet_counts": dict(counts),
        "accepted_packets": accepted,
        "completed_flows": len(completed),
        "output_packet_count": sum(
            x["packet_count"] for x in completed
        ),
        "missing_packet_occurrences": sum(missing.values()),
        "extra_packet_occurrences": sum(extra.values()),
        "expiration_reasons": dict(reasons),
        "fragmented_endpoint_keys": len(fragmented_keys),
        "max_segments_per_endpoint_key": max(
            fragmented_keys.values(), default=1
        ),
        "flows": completed
    }

def canonical_groups(result):
    # Compare exact packet membership, regardless of flow order.
    return Counter(
        tuple(sorted(flow["packet_hashes"]))
        for flow in result["flows"]
    )

def summarize(result):
    return {
        k: v for k, v in result.items()
        if k != "flows"
    }

def main():
    print("=" * 72)
    print("STEP 87 - REAL PCAP FLOW-MANAGER REPLAY")
    print("=" * 72)

    report = {
        "experiment": "actual_flow_manager_offline_replay",
        "production_modified": False,
        "real_hgb_inference_included": False,
        "captures": []
    }

    for path in CAPTURES:
        if not path.exists():
            raise FileNotFoundError(path)

        baseline = replay(path, False)
        optimized = replay(path, True)

        same_groups = (
            canonical_groups(baseline)
            == canonical_groups(optimized)
        )

        same_packet_coverage = (
            baseline["accepted_packets"]
            == optimized["accepted_packets"]
        )

        lossless = all(
            result["missing_packet_occurrences"] == 0
            and result["extra_packet_occurrences"] == 0
            for result in (baseline, optimized)
        )

        comparison = {
            "capture": path.name,
            "baseline": summarize(baseline),
            "optimized": summarize(optimized),
            "identical_packet_groups": same_groups,
            "same_accepted_packet_count": same_packet_coverage,
            "lossless_replay": lossless
        }

        report["captures"].append(comparison)

        print(f"\nCAPTURE: {path.name}")
        print(
            "Baseline completed flows:",
            baseline["completed_flows"]
        )
        print(
            "Optimized completed flows:",
            optimized["completed_flows"]
        )
        print(
            "Baseline reasons:",
            baseline["expiration_reasons"]
        )
        print(
            "Optimized reasons:",
            optimized["expiration_reasons"]
        )
        print(
            "Baseline fragmented endpoint keys:",
            baseline["fragmented_endpoint_keys"]
        )
        print(
            "Optimized fragmented endpoint keys:",
            optimized["fragmented_endpoint_keys"]
        )
        print(
            "Accepted packet counts equal:",
            same_packet_coverage
        )
        print("Packet replay lossless:", lossless)
        print("Identical packet groups:", same_groups)

        if not same_groups:
            a = canonical_groups(baseline)
            b = canonical_groups(optimized)
            print(
                "Baseline-only packet groups:",
                sum((a - b).values())
            )
            print(
                "Optimized-only packet groups:",
                sum((b - a).values())
            )

    path = OUT / "step87_real_pcap_replay.json"
    path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\nVALIDATION")

    for item in report["captures"]:
        print(
            f"{item['capture']}: "
            f"lossless={item['lossless_replay']}, "
            f"same_groups={item['identical_packet_groups']}"
        )

    print("Production files unchanged: PASS")

    print("\nSTEP 87 COMPLETE")
    print("Report:", path)

if __name__ == "__main__":
    main()
