from pathlib import Path
from unittest.mock import patch
from scapy.all import IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PROTOTYPE = ROOT / "experiments/deep_learning/step146_refined_lifecycle.py"
OUTPUT = ROOT / "experiments/deep_learning/step147_worker_regression.json"

tree = ast.parse(PROTOTYPE.read_text(encoding="utf-8-sig"))

candidate_node = next(
    node for node in tree.body
    if isinstance(node, ast.ClassDef)
    and node.name == "CandidateFlowManagerV2"
)

namespace = {
    "live_detection": live_detection,
    "TCP": TCP,
    "packet_to_tracker_input_v2": live_detection.packet_to_tracker_input_v2,
}

exec(
    compile(
        ast.Module(body=[candidate_node], type_ignores=[]),
        str(PROTOTYPE),
        "exec"
    ),
    namespace
)

CandidateFlowManagerV2 = namespace["CandidateFlowManagerV2"]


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


def create_engine(candidate=True):
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0,
        check_interval=1.0
    )

    if candidate:
        engine.flow_manager = CandidateFlowManagerV2(
            inactivity_timeout=5.0
        )

    return engine


def populate(engine):
    for timestamp, flags, seq in [
        (0.0, "S", 100),
        (0.1, "A", 101),
        (0.2, "S", 500),
        (0.3, "A", 501),
        (0.4, "S", 900),
    ]:
        engine.process_packet(
            make_packet(timestamp, flags, seq)
        )


def fake_result(packets):
    return {
        "classification": "BENIGN",
        "attack_probability": 0.01,
        "packets_processed": len(packets),
        "model": "MOCK_MODEL",
    }


def test_successful_worker_integration():
    engine = create_engine()
    populate(engine)

    calls = []

    def inference(packets):
        timestamps = [float(p.time) for p in packets]
        calls.append(timestamps)
        return fake_result(packets)

    with patch.object(
        live_detection,
        "analyze_packet_flow",
        side_effect=inference
    ), patch.object(
        live_detection.time,
        "time",
        return_value=0.5
    ):
        results = engine.check_expired_flows()

    assert calls == [
        [0.0, 0.1],
        [0.2, 0.3],
    ]

    assert len(results) == 2
    assert all(
        result["expiration_reason"] == "NEW_TCP_SYN_SEQUENCE"
        for result in results
    )

    assert len(engine.detection_results) == 2
    assert len(engine.flow_manager.ready_flows) == 0
    assert len(engine._pending_expired_flows) == 0
    assert engine.flow_manager.get_flow_count() == 1

    return {
        "scenario": "successful_worker_integration",
        "inference_calls": calls,
        "published_results": len(engine.detection_results),
        "active_flows": engine.flow_manager.get_flow_count(),
    }


def test_retry_after_failure():
    engine = create_engine()
    populate(engine)

    calls = []
    attempt = 0

    def inference(packets):
        nonlocal attempt
        attempt += 1

        timestamps = [float(p.time) for p in packets]
        calls.append(timestamps)

        if attempt == 2:
            raise RuntimeError("SIMULATED_INFERENCE_FAILURE")

        return fake_result(packets)

    with patch.object(
        live_detection,
        "analyze_packet_flow",
        side_effect=inference
    ), patch.object(
        live_detection.time,
        "time",
        return_value=0.5
    ):
        try:
            engine.check_expired_flows()
        except RuntimeError as exc:
            assert str(exc) == "SIMULATED_INFERENCE_FAILURE"
        else:
            raise AssertionError("Expected simulated failure")

        published_before_retry = len(engine.detection_results)
        pending_before_retry = len(engine._pending_expired_flows)

        retry_results = engine.check_expired_flows()

    assert published_before_retry == 1
    assert pending_before_retry == 1
    assert len(retry_results) == 1
    assert len(engine.detection_results) == 2

    assert calls == [
        [0.0, 0.1],
        [0.2, 0.3],
        [0.2, 0.3],
    ]

    assert len(engine._pending_expired_flows) == 0
    assert len(engine.flow_manager.ready_flows) == 0

    return {
        "scenario": "retry_after_failure",
        "inference_calls": calls,
        "published_before_retry": published_before_retry,
        "pending_before_retry": pending_before_retry,
        "total_published": len(engine.detection_results),
    }


def test_legacy_behavior_unchanged():
    engine = create_engine(candidate=False)

    populate(engine)

    active = [
        [float(p.time) for p in packets]
        for packets in engine.flow_manager.flows.values()
    ]

    assert active == [[0.0, 0.1, 0.2, 0.3, 0.4]]

    assert engine.flow_manager.get_flow_count() == 1
    assert len(engine.flow_manager.ready_flows) == 0

    return {
        "scenario": "legacy_behavior_unchanged",
        "active_packets": active,
        "active_flows": engine.flow_manager.get_flow_count(),
    }


print("=" * 76)
print("STEP 147 - WORKER INTEGRATION AND REGRESSION")
print("=" * 76)

tests = [
    test_successful_worker_integration,
    test_retry_after_failure,
    test_legacy_behavior_unchanged,
]

results = []

for test in tests:
    result = test()
    results.append(result)

    print("\nSCENARIO:", result["scenario"])

    for key, value in result.items():
        if key != "scenario":
            print(f"{key}: {value}")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 147,
        "status": "PASS",
        "scenarios": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 147 PASSED")
print("Worker integration, retry, and legacy regression validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
