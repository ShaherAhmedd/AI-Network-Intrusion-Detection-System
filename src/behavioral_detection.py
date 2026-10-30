from collections import defaultdict, deque
from scapy.all import IP, TCP, rdpcap


class PortScanDetector:
    def __init__(self, port_threshold=50, time_window=5.0):
        self.port_threshold = port_threshold
        self.time_window = time_window

        self.connections = defaultdict(deque)
        self.alerted_sources = set()

    def process_packet(self, packet):
        if IP not in packet or TCP not in packet:
            return None

        ip = packet[IP]
        tcp = packet[TCP]

        # Detect initial TCP SYN packets only
        if int(tcp.flags) & 0x12 != 0x02:
            return None

        source_ip = ip.src
        destination_ip = ip.dst
        destination_port = tcp.dport
        timestamp = float(packet.time)

        key = (source_ip, destination_ip)

        history = self.connections[key]

        history.append((timestamp, destination_port))

        # Remove packets outside the detection window
        while history and timestamp - history[0][0] > self.time_window:
            history.popleft()

        unique_ports = {port for _, port in history}

        if len(unique_ports) >= self.port_threshold:
            if key not in self.alerted_sources:
                self.alerted_sources.add(key)

                return {
                    "attack_type": "PORT_SCAN",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "unique_ports": len(unique_ports),
                    "time_window": self.time_window,
                    "timestamp": timestamp,
                }

        return None


def analyze_pcap(pcap_path):
    detector = PortScanDetector()
    packets = rdpcap(pcap_path)

    alerts = []

    for packet in packets:
        alert = detector.process_packet(packet)

        if alert:
            alerts.append(alert)

    return alerts


if __name__ == "__main__":
    pcap_path = "captures/portscan_attack.pcap"

    alerts = analyze_pcap(pcap_path)

    print("\n===== BEHAVIORAL INTRUSION DETECTION =====")

    if alerts:
        for alert in alerts:
            print("\n[ATTACK DETECTED]")
            print("Attack type:", alert["attack_type"])
            print("Source IP:", alert["source_ip"])
            print("Target IP:", alert["destination_ip"])
            print("Unique ports:", alert["unique_ports"])
            print("Detection window:", alert["time_window"], "seconds")
    else:
        print("No suspicious port-scanning behavior detected.")

    print("\nTotal alerts:", len(alerts))