from pathlib import Path
from collections import Counter
from scapy.all import PcapReader, IP, TCP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2

PCAP = ROOT / "captures/ids_lab_capture.pcap"
OUTPUT = ROOT / "experiments/deep_learning/step158_v3_prototype.json"


class CandidateFlowManagerV3(
    live_detection.AutoDetectionFlowManager
):
    def __init__(self, inactivity_timeout=5.0):
        super().__init__(
            inactivity_timeout=inactivity_timeout,
            termination_aware=False
        )

        self.syn_history = {}
        self.current_syn = {}

    def _detach_one(self, key, reason):
        super()._detach_one(key, reason)

        # Preserve SYN history across SYN-based splits,
        # but clear it after an inactivity boundary.
        if reason == "INACTIVITY_TIMEOUT_BEFORE_APPEND":
            self.syn_history.pop(key, None)

        self.current_syn.pop(key, None)

    def add_packet(self, packet):
        packet_data = packet_to_tracker_input_v2(packet)

        key = self.get_flow_key(packet_data)
        timestamp = float(packet.time)

        if key in self.flows:
            last = self.last_seen.get(key, timestamp)

            if timestamp - last >= self.inactivity_timeout:
                self._detach_one(
                    key,
                    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
                )

        is_initial_syn = (
            TCP in packet
            and bool(int(packet[TCP].flags) & 0x02)
            and not bool(int(packet[TCP].flags) & 0x10)
        )

        if is_initial_syn:
            signature = (
                packet[IP].src,
                int(packet[TCP].sport),
                int(packet[TCP].seq)
            )

            history = self.syn_history.setdefault(
                key, set()
            )

            if signature not in history:
                previous_syn = self.current_syn.get(key)

                if (
                    key in self.flows
                    and previous_syn is not None
                    and previous_syn != signature
                ):
                    self._detach_one(
                        key,
                        "NEW_TCP_SYN_SEQUENCE"
                    )

                # A first SYN after midstream traffic
                # does not trigger a split.
                self.current_syn[key] = signature
                history.add(signature)

        live_detection.NetworkFlowManager.add_packet(
            self,
            packet
        )

        self.last_seen[key] = max(
            self.last_seen.get(key, timestamp),
            timestamp
        )


def load_packets():
    with PcapReader(str(PCAP)) as reader:
        return [
            packet.copy()
            for packet in reader
            if IP in packet and TCP in packet
        ]


def flow_key(packet):
    src = (packet[IP].src, int(packet[TCP].sport))
    dst = (packet[IP].dst, int(packet[TCP].dport))
    return tuple(sorted((src, dst)))


def select_pair(packets):
    groups = {}

    for packet in packets:
        groups.setdefault(
            flow_key(packet), []
        ).append(packet)

    for group in groups.values():
        syn = [
            p for p in group
            if int(p[TCP].flags) & 0x02
            and not (int(p[TCP].flags) & 0x10)
        ]

        response = [
            p for p in group
            if not (
                int(p[TCP].flags) & 0x02
                and not (int(p[TCP].flags) & 0x10)
            )
        ]

        if syn and response:
            return syn[0], response[0]

    raise RuntimeError("No suitable TCP pair found")


def clone(packet, timestamp, seq_offset=0):
    pkt = IP(bytes(packet[IP]))

    if seq_offset:
        pkt[TCP].seq = (
            int(pkt[TCP].seq) + seq_offset
        ) % (2 ** 32)

        if int(pkt[TCP].ack):
            pkt[TCP].ack = (
                int(pkt[TCP].ack) + seq_offset
            ) % (2 ** 32)

        if "chksum" in pkt[IP].fields:
            del pkt[IP].chksum

        if "chksum" in pkt[TCP].fields:
            del pkt[TCP].chksum

        pkt = IP(bytes(pkt))

    pkt.time = float(timestamp)

    return pkt


def summarize(manager):
    detached = list(manager.ready_flows)

    active_packets = sum(
        len(p) for p in manager.flows.values()
    )

    detached_packets = sum(
        len(p) for _, p, _ in detached
    )

    return {
        "total_flows": (
            len(manager.flows) + len(detached)
        ),
        "active_flows": len(manager.flows),
        "detached_flows": len(detached),
        "preserved_packets": (
            active_packets + detached_packets
        ),
        "reasons": dict(Counter(
            reason for _, _, reason in detached
        )),
        "flow_sizes": sorted(
            [len(p) for p in manager.flows.values()]
            + [len(p) for _, p, _ in detached],
            reverse=True
        )
    }


def compare(name, packets, expected_v3):
    managers = {
        "legacy": live_detection.AutoDetectionFlowManager(
            inactivity_timeout=5.0,
            termination_aware=False
        ),
        "v2": live_detection.CandidateFlowManagerV2(
            inactivity_timeout=5.0
        ),
        "v3": CandidateFlowManagerV3(
            inactivity_timeout=5.0
        )
    }

    results = {}

    for label, manager in managers.items():
        for packet in packets:
            manager.add_packet(packet)

        results[label] = summarize(manager)

        assert (
            results[label]["preserved_packets"]
            == len(packets)
        ), f"{name}: {label} lost packets"

    assert results["v3"]["total_flows"] == expected_v3, (
        f"{name}: expected {expected_v3} V3 flows, "
        f"got {results['v3']['total_flows']}"
    )

    return {
        "scenario": name,
        "input_packets": len(packets),
        "results": results
    }


original = load_packets()
assert original

syn, response = select_pair(original)

print("=" * 76)
print("STEP 158 - LIFECYCLE V3 PROTOTYPE")
print("=" * 76)

scenarios = [
    (
        "normal_syn_response",
        [
            clone(syn, 0.0),
            clone(response, 0.1)
        ],
        1
    ),
    (
        "identical_syn_retransmission",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2)
        ],
        1
    ),
    (
        "response_before_initial_syn",
        [
            clone(response, 0.0),
            clone(syn, 0.1)
        ],
        1
    ),
    (
        "late_old_syn_after_new_syn",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, seq_offset=100000),
            clone(syn, 0.3)
        ],
        2
    ),
    (
        "out_of_order_timestamps",
        [
            clone(syn, 10.0),
            clone(response, 9.0),
            clone(response, 14.5)
        ],
        1
    ),
    (
        "new_syn_same_endpoints",
        [
            clone(syn, 0.0),
            clone(response, 0.1),
            clone(syn, 0.2, seq_offset=100000),
            clone(response, 0.3, seq_offset=100000)
        ],
        2
    ),
    (
        "midstream_then_new_syn",
        [
            clone(response, 0.0),
            clone(syn, 0.1, seq_offset=100000)
        ],
        1
    )
]

all_results = []

for name, packets, expected in scenarios:
    result = compare(name, packets, expected)
    all_results.append(result)

    print("\nSCENARIO:", name)
    print("Input packets:", len(packets))

    for label, summary in result["results"].items():
        print(
            f"{label.upper():8} "
            f"flows={summary['total_flows']} "
            f"sizes={summary['flow_sizes']} "
            f"reasons={summary['reasons']}"
        )

    print("V3 expected flows:", expected)
    print("Packet preservation: PASS")


# Full original PCAP regression
full_capture = compare(
    "full_original_pcap",
    original,
    expected_v3=20
)

all_results.append(full_capture)

print("\nFULL ORIGINAL PCAP")
for label, summary in full_capture["results"].items():
    print(
        f"{label.upper():8} "
        f"flows={summary['total_flows']} "
        f"preserved={summary['preserved_packets']}"
    )


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 158,
        "status": "PASS",
        "policy": "CandidateFlowManagerV3 prototype",
        "scenarios": all_results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 158 PASSED")
print("Lifecycle V3 prototype validated against test scenarios.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
