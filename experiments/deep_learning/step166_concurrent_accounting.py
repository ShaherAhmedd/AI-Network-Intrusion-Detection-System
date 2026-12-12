from pathlib import Path
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from unittest.mock import patch
from scapy.all import PcapReader, IP, TCP
import ast
import json
import sys
import time

ROOT = Path.cwd()
EXP = ROOT / "experiments/deep_learning"
sys.path.insert(0, str(ROOT / "src"))

import live_detection
from feature_extraction import packet_to_tracker_input_v2


def load_class(filename, name, namespace):
    path = EXP / filename
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))

    node = next(
        n for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == name
    )

    exec(
        compile(
            ast.Module(body=[node], type_ignores=[]),
            str(path),
            "exec"
        ),
        namespace
    )
    return namespace[name]


ns = {
    "live_detection": live_detection,
    "packet_to_tracker_input_v2": packet_to_tracker_input_v2,
    "IP": IP,
    "TCP": TCP,
    "deque": deque,
}

V3 = load_class(
    "step158_v3_prototype.py",
    "CandidateFlowManagerV3",
    ns
)
ns["V3"] = V3

V4 = load_class(
    "step160_late_syn_prototype.py",
    "CandidateFlowManagerV4",
    ns
)


with PcapReader(
    str(ROOT / "captures/ids_lab_capture.pcap")
) as reader:
    packets = [
        p.copy() for p in reader
        if IP in p and TCP in p
    ]

syn = next(
    p for p in packets
    if int(p[TCP].flags) & 0x02
    and not (int(p[TCP].flags) & 0x10)
)


def clone(packet_id, offset):
    pkt = IP(bytes(syn[IP]))
    pkt[TCP].seq = (
        int(pkt[TCP].seq) + offset
    ) % (2 ** 32)

    for layer in (pkt[IP], pkt[TCP]):
        if "chksum" in layer.fields:
            del layer.chksum

    pkt = IP(bytes(pkt))
    pkt.time = float(packet_id) * 0.01

    # Experimental identity, not part of network bytes.
    pkt._audit_id = packet_id
    return pkt


def packet_id(packet):
    return packet._audit_id


class ConcurrentAdapter:
    def __init__(self):
        self.engine = live_detection.LiveDetectionEngine(
            inactivity_timeout=5.0,
            lifecycle_v2=False
        )
        self.engine.flow_manager = V4(
            inactivity_timeout=5.0,
            max_syn_history=64,
            max_quarantine=8
        )

        self.lock = Lock()
        self.rejected = deque()
        self.audit = []
        self.received = []

    def accept(self, packet):
        with self.lock:
            self.received.append(packet_id(packet))

            try:
                self.engine.process_packet(packet)
            except OverflowError:
                self.rejected.append(packet)

    def recover(self):
        with self.lock:
            manager = self.engine.flow_manager

            def drain():
                count = 0

                while manager.quarantine:
                    item = manager.quarantine.popleft()
                    self.audit.append(
                        packet_id(item["packet"])
                    )
                    count += 1

                return count

            drain()

            retries = 0
            max_retries = len(self.rejected) * 2 + 10

            while self.rejected:
                packet = self.rejected[0]

                try:
                    self.engine.process_packet(packet)

                except OverflowError:
                    drained = drain()

                    if drained == 0:
                        raise RuntimeError(
                            "Recovery stalled: quarantine full "
                            "but no packets could be drained."
                        )

                    retries += 1

                    if retries > max_retries:
                        raise RuntimeError(
                            "Recovery exceeded retry limit."
                        )

                    continue

                self.rejected.popleft()

            drain()

            return True


adapter = ConcurrentAdapter()

# Multiple producers submit packets to the same
# endpoint tuple with different SYN signatures.
sequence = []

for index in range(80):
    if index % 4 == 0:
        offset = 0
    elif index % 4 == 1:
        offset = 100000
    elif index % 4 == 2:
        offset = 200000
    else:
        offset = 0

    sequence.append(clone(index, offset))


print("=" * 76)
print("STEP 166 - CONCURRENT PACKET ACCOUNTING")
print("=" * 76)

with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(adapter.accept, sequence))

assert len(adapter.received) == 80
assert len(set(adapter.received)) == 80

print("\n[1] CONCURRENT INGESTION")
print("Packets received:", len(adapter.received))
print("Unique packet IDs:", len(set(adapter.received)))

assert adapter.recover()

print("\n[2] QUARANTINE RECOVERY")
print("Audit packets:", len(adapter.audit))
print("Rejected packets remaining:", len(adapter.rejected))

# Capture exact packet IDs delivered to inference.
analyzed_ids = []
inference_lock = Lock()


def mock_inference(flow_packets):
    ids = [packet_id(p) for p in flow_packets]

    with inference_lock:
        analyzed_ids.extend(ids)

    return {
        "prediction": 0,
        "label": "BENIGN",
        "confidence": 0.99
    }


with adapter.engine.lock:
    manager = adapter.engine.flow_manager

    for key in list(manager.last_seen):
        manager.last_seen[key] = time.time() - 100.0


with patch.object(
    live_detection,
    "analyze_packet_flow",
    side_effect=mock_inference
):
    results = adapter.engine.check_expired_flows()


print("\n[3] INFERENCE ACCOUNTING")
print("Analyzed packet IDs:", len(analyzed_ids))
print("Audit packet IDs:", len(adapter.audit))
print("Inference results:", len(results))

combined = analyzed_ids + adapter.audit

counts = Counter(combined)

missing = sorted(
    set(range(80)) - set(combined)
)

duplicates = sorted(
    packet_id
    for packet_id, count in counts.items()
    if count != 1
)

unexpected = sorted(
    set(combined) - set(range(80))
)

print("\n[4] EXACT PACKET CONSERVATION")
print("Missing IDs:", missing)
print("Duplicate IDs:", duplicates)
print("Unexpected IDs:", unexpected)
print("Total unique accounted:", len(set(combined)))

assert not missing
assert not duplicates
assert not unexpected
assert len(combined) == 80

assert len(adapter.rejected) == 0
assert len(manager.quarantine) == 0
assert len(adapter.engine._pending_expired_flows) == 0

report = {
    "step": 166,
    "status": "PASS",
    "received": len(adapter.received),
    "unique_received": len(set(adapter.received)),
    "analyzed_packets": len(analyzed_ids),
    "audit_packets": len(adapter.audit),
    "inference_results": len(results),
    "missing_ids": missing,
    "duplicate_ids": duplicates,
    "unexpected_ids": unexpected,
    "total_accounted": len(combined),
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

output = EXP / "step166_concurrent_accounting.json"

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 166 PASSED")
print("Concurrent ingestion: PASS")
print("Exact packet accounting: PASS")
print("Quarantine recovery: PASS")
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
