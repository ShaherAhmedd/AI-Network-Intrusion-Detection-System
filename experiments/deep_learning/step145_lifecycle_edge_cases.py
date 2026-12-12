from pathlib import Path
from scapy.all import IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PROTOTYPE = ROOT / "experiments/deep_learning/step142_syn_lifecycle_prototype.py"
OUTPUT = ROOT / "experiments/deep_learning/step145_lifecycle_edge_cases.json"

tree = ast.parse(PROTOTYPE.read_text(encoding="utf-8-sig"))

candidate_node = next(
    node for node in tree.body
    if isinstance(node, ast.ClassDef)
    and node.name == "CandidateFlowManager"
)

namespace = {
    "AutoDetectionFlowManager": live_detection.AutoDetectionFlowManager,
    "TCP": TCP,
}

exec(
    compile(
        ast.Module(body=[candidate_node], type_ignores=[]),
        str(PROTOTYPE),
        "exec"
    ),
    namespace
)

CandidateFlowManager = namespace["CandidateFlowManager"]


def make_packet(timestamp, flags, seq, reverse=False):
    if reverse:
        src, dst = "192.168.1.20", "192.168.1.10"
        sport, dport = 443, 50000
    else:
        src, dst = "192.168.1.10", "192.168.1.20"
        sport, dport = 50000, 443

    pkt = IP(src=src, dst=dst) / TCP(
        sport=sport,
        dport=dport,
        flags=flags,
        seq=seq,
        window=1024
    )

    pkt = IP(bytes(pkt))
    pkt.time = timestamp

    return pkt


def run_case(name, specs):
    manager = CandidateFlowManager(
        inactivity_timeout=5.0
    )

    for spec in specs:
        manager.add_packet(make_packet(**spec))

    active = [
        [float(p.time) for p in packets]
        for packets in manager.flows.values()
    ]

    detached = [
        {
            "reason": reason,
            "timestamps": [float(p.time) for p in packets]
        }
        for _, packets, reason in manager.ready_flows
    ]

    return {
        "scenario": name,
        "active": active,
        "detached": detached,
        "last_seen": list(manager.last_seen.values()),
    }


scenarios = [
    run_case(
        "out_of_order_timestamps",
        [
            {"timestamp": 10.0, "flags": "S", "seq": 100},
            {"timestamp": 9.0, "flags": "A", "seq": 101},
            {"timestamp": 14.5, "flags": "A", "seq": 102},
        ]
    ),
    run_case(
        "repeated_identical_syn",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {"timestamp": 0.1, "flags": "S", "seq": 100},
            {"timestamp": 0.2, "flags": "S", "seq": 100},
        ]
    ),
    run_case(
        "opposite_direction_syn",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {
                "timestamp": 0.1,
                "flags": "S",
                "seq": 900,
                "reverse": True
            },
        ]
    ),
    run_case(
        "midstream_then_syn",
        [
            {"timestamp": 0.0, "flags": "A", "seq": 101},
            {"timestamp": 0.1, "flags": "PA", "seq": 102},
            {"timestamp": 0.2, "flags": "S", "seq": 500},
        ]
    ),
]

print("=" * 76)
print("STEP 145 - LIFECYCLE EDGE-CASE AUDIT")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Active:", result["active"])
    print("Detached:", result["detached"])
    print("Last seen:", result["last_seen"])

# Record observations without forcing an expected result.
# This is a diagnostic step, not a pass/fail validation.

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 145,
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 145 COMPLETE")
print("Edge cases recorded for review.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
