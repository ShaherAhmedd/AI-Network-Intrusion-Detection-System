from pathlib import Path
from collections import Counter
import argparse

from scapy.all import rdpcap

from live_detection import NetworkFlowManager, analyze_packet_flow
from behavioral_detection import PortScanDetector


def analyze_pcap(pcap_path):
    """Analyze PCAP traffic using ML and behavioral detection."""

    pcap_path = Path(pcap_path)

    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    print("\n===== AI NETWORK INTRUSION DETECTION =====")
    print("PCAP file:", pcap_path)

    packets = rdpcap(str(pcap_path))
    print("Total captured packets:", len(packets))

    # -----------------------------------
    # 1. Behavioral Detection
    # -----------------------------------

    behavioral_detector = PortScanDetector(
        port_threshold=50,
        time_window=5.0
    )

    behavioral_alerts = []

    # -----------------------------------
    # 2. ML Flow Reconstruction
    # -----------------------------------

    manager = NetworkFlowManager()

    for packet in packets:

        manager.add_packet(packet)

        alert = behavioral_detector.process_packet(packet)

        if alert:
            behavioral_alerts.append(alert)

    print("Reconstructed TCP/UDP flows:", manager.get_flow_count())

    # -----------------------------------
    # 3. Machine Learning Detection
    # -----------------------------------

    results = []

    print("\n===== ML DETECTION RESULTS =====")

    for index, flow_packets in enumerate(
        manager.flows.values(), start=1
    ):

        result = analyze_packet_flow(flow_packets)
        results.append(result)

        print(
            f"Flow {index:02d} | "
            f"{result['classification']:6s} | "
            f"Attack probability: {result['attack_probability']:.4f} | "
            f"Packets: {result['packets_processed']}"
        )

    counts = Counter(
        result["classification"] for result in results
    )

    # -----------------------------------
    # 4. Behavioral Detection Results
    # -----------------------------------

    print("\n===== BEHAVIORAL DETECTION RESULTS =====")

    if behavioral_alerts:

        for alert in behavioral_alerts:

            print("\n[ATTACK DETECTED]")
            print("Attack type:", alert["attack_type"])
            print("Source IP:", alert["source_ip"])
            print("Target IP:", alert["destination_ip"])
            print("Unique ports:", alert["unique_ports"])
            print("Detection window:", alert["time_window"], "seconds")

    else:
        print("No suspicious behavioral activity detected.")

    # -----------------------------------
    # 5. Combined Detection Summary
    # -----------------------------------

    print("\n===== COMBINED DETECTION SUMMARY =====")

    print("Total analyzed flows:", len(results))

    print("ML BENIGN predictions:", counts.get("BENIGN", 0))
    print("ML ATTACK predictions:", counts.get("ATTACK", 0))

    print("Behavioral alerts:", len(behavioral_alerts))

    if results:

        average_probability = sum(
            result["attack_probability"] for result in results
        ) / len(results)

        print(
            "Average ML attack probability:",
            round(average_probability, 4)
        )

    ml_attack_detected = counts.get("ATTACK", 0) > 0
    behavioral_attack_detected = len(behavioral_alerts) > 0

    detection_sources = []

    if ml_attack_detected:
        detection_sources.append("AI_MODEL")

    if behavioral_attack_detected:
        detection_sources.append("BEHAVIORAL")

    detection_source = (
        " + ".join(detection_sources)
        if detection_sources else "NONE"
    )

    final_attack_detected = (
        ml_attack_detected or behavioral_attack_detected
    )

    if final_attack_detected:

        print("\nFINAL SYSTEM DECISION: ATTACK DETECTED")

    else:

        print("\nFINAL SYSTEM DECISION: BENIGN")

    print("Detection source:", detection_source)

    model_names = sorted({
        str(result["model"]) for result in results
    })
    print("AI model(s):", ", ".join(model_names) if model_names else "NONE")

    print("\nAnalysis completed successfully.")

    return {
        "ml_results": results,
        "behavioral_alerts": behavioral_alerts,
        "detection_source": detection_source,
        "detection_sources": detection_sources,
        "ai_attack_count": counts.get("ATTACK", 0),
        "behavioral_alert_count": len(behavioral_alerts),
        "ai_models": sorted({
            str(result["model"]) for result in results
        }),
        "final_decision": (
            "ATTACK" if final_attack_detected else "BENIGN"
        ),
    }


if __name__ == "__main__":

    project_root = Path(__file__).resolve().parent.parent

    parser = argparse.ArgumentParser(
        description="Offline Hybrid Network Intrusion Detection"
    )

    parser.add_argument(
        "--pcap",
        type=Path,
        default=project_root / "captures" / "ids_lab_capture.pcap",
        help="Path to the PCAP file",
    )

    args = parser.parse_args()

    analyze_pcap(args.pcap)