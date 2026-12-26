"""Conservative, bounded lab behavioral rules. Independent from experimental ML.

A flood alert needs enough same-target-port unique initial SYNs or enough
ICMP echo requests within five seconds; no firewall changes are made here.
"""
from collections import defaultdict, deque
from scapy.layers.inet import IP, TCP, ICMP, UDP  # NIDPS_UDP_SSH_LAB_V1

class FloodDetector:
    def __init__(self, syn_threshold=35, icmp_threshold=20, udp_threshold=35, time_window=5.0, cooldown=30.0):
        self.syn_threshold = syn_threshold
        self.icmp_threshold = icmp_threshold
        self.udp_threshold = udp_threshold
        self.time_window = time_window
        self.cooldown = cooldown
        self.history = defaultdict(deque)
        self.last_alert = {}

    def process_packet(self, packet):
        if IP not in packet:
            return None
        ip = packet[IP]
        now = float(packet.time)
        if TCP in packet and (int(packet[TCP].flags) & 0x12) == 0x02:
            tcp = packet[TCP]
            # A scan touches many target ports; a SYN burst repeatedly
            # touches ONE target port from distinct source ports.
            kind = 'SYN_FLOOD'
            key = (kind, str(ip.src), str(ip.dst), int(tcp.dport))
            value = int(tcp.sport)
            threshold = self.syn_threshold
        elif UDP in packet:
            udp = packet[UDP]
            # This is a high-rate UDP burst indicator, NOT an attribution
            # that the traffic is definitively malicious.
            kind = 'UDP_FLOOD'
            key = (kind, str(ip.src), str(ip.dst), int(udp.dport))
            value = int(udp.sport)
            threshold = self.udp_threshold
        elif ICMP in packet and int(packet[ICMP].type) == 8 and int(packet[ICMP].code) == 0:
            kind = 'ICMP_FLOOD'
            key = (kind, str(ip.src), str(ip.dst))
            # Sequence is informational; count requests, including repeated seq.
            value = int(packet[ICMP].seq)
            threshold = self.icmp_threshold
        else:
            return None
        history = self.history[key]
        history.append((now, value))
        while history and now - history[0][0] > self.time_window:
            history.popleft()
        observed = len({v for _, v in history}) if kind == 'SYN_FLOOD' else len(history)
        if observed < threshold or now < self.last_alert.get(key, float('-inf')) + self.cooldown:
            return None
        self.last_alert[key] = now
        result = {
            'attack_type': kind, 'source_ip': str(ip.src),
            'destination_ip': str(ip.dst), 'packet_count': observed,
            'time_window': self.time_window, 'timestamp': now,
            'confidence_note': 'Behavioral threshold met; not a verified attack attribution',
        }
        if kind == 'UDP_FLOOD':
            result['destination_port'] = int(packet[UDP].dport)
        if kind == 'SYN_FLOOD':
            result['destination_port'] = int(packet[TCP].dport)
            result['unique_source_ports'] = observed
        return result
