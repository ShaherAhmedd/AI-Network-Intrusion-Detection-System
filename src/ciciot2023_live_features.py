"""CICIoT2023 10-packet window feature adapter (source-aligned, research-only).

Derived from supplied CICIoT2023 pcap2csv source files. It preserves the
source producer's *observable* feature semantics, including its LLC coding bug.
Not yet capture-level equivalent: the NIDPS window grouping differs from the
source's consecutive 10-row aggregation and global interarrival state.
DRY_RUN ONLY; not appropriate for live blocking or production accuracy claims.
"""
from __future__ import annotations

import math
import statistics
from collections import Counter

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

FEATURE_NAMES = (
    "Header_Length", "Protocol Type", "Time_To_Live", "Rate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number",
    "psh_flag_number", "ack_flag_number", "ece_flag_number",
    "cwr_flag_number", "ack_count", "syn_count", "fin_count",
    "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
    "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP",
    "IGMP", "IPv", "LLC", "Tot sum", "Min", "Max", "AVG",
    "Std", "Tot size", "IAT", "Number", "Variance",
)
WINDOW_SIZE = 10


def extract_ciciot2023_live_features(packets, previous_packet_timestamp=None):
    """Approximate original producer over exactly ten captured IP packets.

    No synthetic packets and no invented feature medians. The first IAT is
    zero because the original producer's previous global packet timestamp
    is not available from this isolated group.
    """
    if len(packets) != WINDOW_SIZE:
        raise ValueError(f"Expected {WINDOW_SIZE} packets; got {len(packets)}")

    rows = []
    for pkt in packets:
        if IP not in pkt:
            # Source pcap2csv processes IPv4; its IPv6 filtering is malformed,
            # so reject IPv6 rather than manufacture an unverified equivalent.
            raise ValueError("CICIoT2023 source-aligned adapter requires IPv4")
        ip = pkt[IP]
        proto = int(ip.proto)
        size = float(len(bytes(pkt)) if Ether in pkt else len(bytes(ip)) + 14)
        # Original pcap2csv uses len(raw Ethernet frame). For L3-only Scapy
        # packets, Ethernet length is inferred (14 B) and is not verified.
        tcp, udp = (pkt[TCP] if TCP in pkt else None), (pkt[UDP] if UDP in pkt else None)
        transport = tcp if tcp is not None else udp
        ports = {int(transport.sport), int(transport.dport)} if transport is not None else set()
        flags = int(tcp.flags) if tcp is not None else 0
        flag = lambda mask: float(bool(flags & mask))
        # Source get_header_len() uses TCP header len (20 + opts); UDP fixed 8.
        if tcp is not None:
            try:
                header = float(int(tcp.dataofs or 5) * 4)
            except (ValueError, TypeError):
                header = 20.0
        elif udp is not None:
            header = 8.0
        else:
            header = 0.0
        row = {
            'ts': float(pkt.time),
            'Header_Length': header,
            'Protocol Type': float(proto),
            'Time_To_Live': float(ip.ttl),
            'fin_flag_number': flag(0x01),
            'syn_flag_number': flag(0x02),
            'rst_flag_number': flag(0x04),
            'psh_flag_number': flag(0x08),
            'ack_flag_number': flag(0x10),
            'ece_flag_number': flag(0x40),
            'cwr_flag_number': flag(0x80),
            'ack_count': flag(0x10),
            'syn_count': flag(0x02),
            'fin_count': flag(0x01),
            'rst_count': flag(0x04),
            'HTTP': float(tcp is not None and 80 in ports),
            'HTTPS': float(tcp is not None and 443 in ports),
            'DNS': float(udp is not None and 53 in ports),
            'Telnet': float(tcp is not None and 23 in ports),
            'SMTP': float(tcp is not None and 25 in ports),
            'SSH': float(tcp is not None and 22 in ports),
            'IRC': float(tcp is not None and 21 in ports),
            'TCP': float(tcp is not None),
            'UDP': float(udp is not None),
            'DHCP': float(udp is not None and ports == {67, 68}),
            'ARP': 0.0,
            'ICMP': float(proto == 1),
            'IGMP': float(proto == 2),
            'IPv': 1.0,
            # Original Layered_features.L1.LLC():
            #     if type(self.packet == dpkt.llc): return 1
            # That tests the *type of a boolean*, always truthy for IPv4.
            # This reproduces the dataset generator's coding, not LLC presence.
            'LLC': 1.0,
            'Tot size': size,
        }
        rows.append(row)

    sizes = [r['Tot size'] for r in rows]
    times = [r['ts'] for r in rows]
    span = max(times) - min(times)
    if span <= 0:
        # Original divides by zero. Do not emit invalid ML vectors.
        raise ValueError('Window duration is zero; cannot reproduce original Rate')
    out = {}
    aggregate = {'ack_count','syn_count','fin_count','rst_count'}
    for name in FEATURE_NAMES:
        if name in aggregate:
            out[name] = float(sum(r[name] for r in rows))
        elif name == 'Protocol Type':
            counts = Counter(int(r[name]) for r in rows)
            maximum = max(counts.values())
            out[name] = float(min(x for x, c in counts.items() if c == maximum))
        elif name == 'Tot sum':
            out[name] = float(sum(sizes))
        elif name == 'Min':
            out[name] = float(min(sizes))
        elif name == 'Max':
            out[name] = float(max(sizes))
        elif name == 'AVG':
            out[name] = float(statistics.fmean(sizes))
        elif name == 'Std':
            out[name] = float(statistics.stdev(sizes)) # pandas ddof=1
        elif name == 'Variance':
            out[name] = float(statistics.variance(sizes)) # pandas ddof=1
        elif name == 'Number':
            out[name] = float(WINDOW_SIZE)
        elif name == 'Rate':
            out[name] = float(WINDOW_SIZE / span)
        elif name == 'IAT':
            # Source uses per-packet ts - last_pac_time and mean over 10.
            # This is window-local approximate, not source-global.
            # CICIOT_GLOBAL_IAT_CONTEXT_V1: official per-PCAP previous packet time.
            initial_gap = (0.0 if previous_packet_timestamp is None
                           else times[0] - float(previous_packet_timestamp))
            gaps = [initial_gap] + [times[i] - times[i-1] for i in range(1, len(times))]
            out[name] = float(statistics.fmean(gaps))
        else:
            out[name] = float(statistics.fmean(r.get(name, 0.0) for r in rows))
    if set(out) != set(FEATURE_NAMES) or any(not math.isfinite(v) for v in out.values()):
        raise ValueError('Invalid CICIoT2023 feature output')
    return {name: out[name] for name in FEATURE_NAMES}
