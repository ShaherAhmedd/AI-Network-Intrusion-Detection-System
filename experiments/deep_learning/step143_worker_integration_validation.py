from pathlib import Path
from unittest.mock import patch
from scapy.all import IP, TCP
import importlib.util
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PROTOTYPE = ROOT / "experiments/deep_learning/step142_syn_lifecycle_prototype.py"
OUTPUT = ROOT / "experiments/deep_learning/step143_worker_integration_validation.json"

# Load only the candidate class definition, avoiding execution
# of the prototype's standalone test scenarios.
source = PROTOTYPE.read_text(encoding="utf-8-sig")
import ast
tree = ast.parse(source)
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


def packet(timestamp, flags, seq, reverse=False):
    src, dst = (
        ("192.168.1.20", "192.168.1.10")
        if reverse
        else ("192.168.1.10", "192.168.1.20")
    )

    sport, dport = (
        (443, 50000)
        if reverse
        else (50000, 443)
    )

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


def run_scenario(name, specifications, check_time):
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0,
        check_interval=1.0
    )

    engine.flow_manager = CandidateFlowManager(
        inactivity_timeout=5.0
    )

    inference_calls = []

    def fake_inference(packets):
        timestamps = [
            float(pkt.time)
            for pkt in packets
        ]

        inference_calls.append(timestamps)

        return {
            "classification": "BENIGN",
            "attack_probability": 0.01,
            "packets_processed": len(packets),
            "model": "MOCK_MODEL"
        }

    with patch.object(
        live_detection,
        "analyze_packet_flow",
        side_effect=fake_inference
    ), patch.object(
        live_detection.time,
        "time",
        return_value=check_time
    ):
        for spec in specifications:
            engine.process_packet(packet(**spec))

        results = engine.check_expired_flows()

    return {
        "scenario": name,
        "inference_calls": inference_calls,
        "results": [
            {
                "expiration_reason": item["expiration_reason"],
                "packets_processed": item["packets_processed"]
            }
            for item in results
        ],
        "active_flow_count": engine.flow_manager.get_flow_count(),
        "remaining_ready_flows": len(
            engine.flow_manager.ready_flows
        ),
        "remaining_pending_flows": len(
            engine._pending_expired_flows
        )
    }


scenarios = [
    run_scenario(
        "new_connection_reaches_worker",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {"timestamp": 0.1, "flags": "A", "seq": 101},
            {"timestamp": 0.2, "flags": "S", "seq": 500}
        ],
        check_time=0.3
    ),
    run_scenario(
        "expired_connection_reaches_worker",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {"timestamp": 0.1, "flags": "A", "seq": 101},
            {"timestamp": 10.0, "flags": "S", "seq": 500}
        ],
        check_time=10.1
    ),
    run_scenario(
        "reverse_syn_ack_preserves_connection",
        [
            {"timestamp": 0.0, "flags": "S", "seq": 100},
            {
                "timestamp": 0.1,
                "flags": "SA",
                "seq": 200,
                "reverse": True
            },
            {"timestamp": 0.2, "flags": "A", "seq": 101}
        ],
        check_time=0.3
    ),
    run_scenario(
        "midstream_capture",
        [
            {"timestamp": 0.0, "flags": "A", "seq": 101},
            {
                "timestamp": 0.1,
                "flags": "PA",
                "seq": 201,
                "reverse": True
            }
        ],
        check_time=0.2
    )
]

print("=" * 76)
print("STEP 143 - WORKER INTEGRATION VALIDATION")
print("=" * 76)

for result in scenarios:
    print("\nSCENARIO:", result["scenario"])
    print("Inference calls:", result["inference_calls"])
    print("Results:", result["results"])
    print("Active flows:", result["active_flow_count"])
    print("Ready queue:", result["remaining_ready_flows"])
    print("Pending queue:", result["remaining_pending_flows"])

first, second, third, fourth = scenarios

assert first["inference_calls"] == [[0.0, 0.1]]
assert first["results"][0]["expiration_reason"] == (
    "NEW_TCP_SYN_SEQUENCE"
)

assert second["inference_calls"] == [[0.0, 0.1]]
assert second["results"][0]["expiration_reason"] == (
    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
)

assert third["inference_calls"] == []
assert third["active_flow_count"] == 1

assert fourth["inference_calls"] == []
assert fourth["active_flow_count"] == 1

for result in scenarios:
    assert result["remaining_ready_flows"] == 0
    assert result["remaining_pending_flows"] == 0

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 143,
        "status": "PASS",
        "scenarios": scenarios,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 143 PASSED")
print("Worker integration and edge cases validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
