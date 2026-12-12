from pathlib import Path
from scapy.all import IP, TCP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

OUTPUT = ROOT / "experiments/deep_learning/step149_production_import_validation.json"


def make_packet(timestamp, flags, seq):
    pkt = IP(
        src="192.168.1.10",
        dst="192.168.1.20"
    ) / TCP(
        sport=50000,
        dport=443,
        flags=flags,
        seq=seq,
        window=1024
    )

    pkt = IP(bytes(pkt))
    pkt.time = timestamp

    return pkt


def populate(manager):
    for timestamp, flags, seq in [
        (0.0, "S", 100),
        (0.1, "A", 101),
        (0.2, "S", 500),
    ]:
        manager.add_packet(
            make_packet(timestamp, flags, seq)
        )


print("=" * 76)
print("STEP 149 - PRODUCTION IMPORT AND COMPATIBILITY")
print("=" * 76)

assert hasattr(
    live_detection,
    "CandidateFlowManagerV2"
)

print("\nProduction import: PASS")
print("CandidateFlowManagerV2 available: YES")


# Test default engine configuration.
engine = live_detection.LiveDetectionEngine()

default_class = type(
    engine.flow_manager
).__name__

assert default_class == "AutoDetectionFlowManager"

print("\nDefault engine manager:", default_class)
print("New lifecycle policy enabled by default: NO")


# Test legacy manager.
legacy = live_detection.AutoDetectionFlowManager(
    inactivity_timeout=5.0,
    termination_aware=False
)

populate(legacy)

legacy_active = [
    [float(pkt.time) for pkt in packets]
    for packets in legacy.flows.values()
]

assert legacy_active == [[0.0, 0.1, 0.2]]
assert len(legacy.ready_flows) == 0

print("\nLegacy active packets:", legacy_active)
print("Legacy detached flows:", len(legacy.ready_flows))


# Test newly integrated candidate.
candidate = live_detection.CandidateFlowManagerV2(
    inactivity_timeout=5.0
)

populate(candidate)

candidate_active = [
    [float(pkt.time) for pkt in packets]
    for packets in candidate.flows.values()
]

candidate_detached = [
    {
        "reason": reason,
        "timestamps": [
            float(pkt.time)
            for pkt in packets
        ]
    }
    for _, packets, reason in candidate.ready_flows
]

assert candidate_active == [[0.2]]
assert len(candidate_detached) == 1

assert candidate_detached[0]["reason"] == (
    "NEW_TCP_SYN_SEQUENCE"
)

assert candidate_detached[0]["timestamps"] == [
    0.0, 0.1
]

print("\nCandidate active packets:", candidate_active)
print("Candidate detached flows:", candidate_detached)


report = {
    "step": 149,
    "status": "PASS",
    "production_import": "PASS",
    "default_manager": default_class,
    "new_policy_enabled_by_default": False,
    "legacy_active": legacy_active,
    "candidate_active": candidate_active,
    "candidate_detached": candidate_detached,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nSTEP 149 PASSED")
print("Production import and backward compatibility validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
