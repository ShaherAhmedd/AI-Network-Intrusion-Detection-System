from pathlib import Path
from unittest.mock import patch
from scapy.all import IP, TCP
import ast
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

PROTOTYPE = ROOT / "experiments/deep_learning/step142_syn_lifecycle_prototype.py"
OUTPUT = ROOT / "experiments/deep_learning/step144_inference_retry_validation.json"

# Load the experimental candidate class without running
# STEP 142's standalone tests.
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


def make_packet(timestamp, flags, seq):
    pkt = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        /
        TCP(
            sport=50000,
            dport=443,
            flags=flags,
            seq=seq,
            window=1024
        )
    )
    pkt = IP(bytes(pkt))
    pkt.time = timestamp
    return pkt


def prepare_engine():
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0,
        check_interval=1.0
    )

    engine.flow_manager = CandidateFlowManager(
        inactivity_timeout=5.0
    )

    # Create two detached flows and one active flow.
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

    assert len(engine.flow_manager.ready_flows) == 2
    assert engine.flow_manager.get_flow_count() == 1

    return engine


def fake_result(packets):
    return {
        "classification": "BENIGN",
        "attack_probability": 0.01,
        "packets_processed": len(packets),
        "model": "MOCK_MODEL",
    }


def test_failure_on_first_flow():
    engine = prepare_engine()
    calls = []
    fail_once = True

    def inference(packets):
        nonlocal fail_once
        timestamps = [float(p.time) for p in packets]
        calls.append(timestamps)

        if fail_once:
            fail_once = False
            raise RuntimeError("SIMULATED_FIRST_FLOW_FAILURE")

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
            assert str(exc) == "SIMULATED_FIRST_FLOW_FAILURE"
        else:
            raise AssertionError("Expected inference failure")

        pending_after_failure = len(
            engine._pending_expired_flows
        )

        results = engine.check_expired_flows()

    assert pending_after_failure == 2
    assert len(results) == 2
    assert len(engine._pending_expired_flows) == 0
    assert len(engine.flow_manager.ready_flows) == 0
    assert engine.flow_manager.get_flow_count() == 1

    return {
        "scenario": "failure_on_first_flow",
        "inference_calls": calls,
        "pending_after_failure": pending_after_failure,
        "successful_results_after_retry": len(results),
        "remaining_pending": len(engine._pending_expired_flows),
    }


def test_failure_on_second_flow():
    engine = prepare_engine()
    calls = []
    attempt = 0

    def inference(packets):
        nonlocal attempt
        attempt += 1
        timestamps = [float(p.time) for p in packets]
        calls.append(timestamps)

        if attempt == 2:
            raise RuntimeError("SIMULATED_SECOND_FLOW_FAILURE")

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
            assert str(exc) == "SIMULATED_SECOND_FLOW_FAILURE"
        else:
            raise AssertionError("Expected inference failure")

        published_after_failure = len(
            engine.detection_results
        )

        pending_after_failure = len(
            engine._pending_expired_flows
        )

        retry_results = engine.check_expired_flows()

    assert published_after_failure == 1
    assert pending_after_failure == 1
    assert len(retry_results) == 1
    assert len(engine.detection_results) == 2
    assert len(engine._pending_expired_flows) == 0
    assert len(engine.flow_manager.ready_flows) == 0
    assert engine.flow_manager.get_flow_count() == 1

    return {
        "scenario": "failure_on_second_flow",
        "inference_calls": calls,
        "published_after_failure": published_after_failure,
        "pending_after_failure": pending_after_failure,
        "successful_results_after_retry": len(retry_results),
        "total_published_results": len(engine.detection_results),
        "remaining_pending": len(engine._pending_expired_flows),
    }


print("=" * 76)
print("STEP 144 - INFERENCE FAILURE AND RETRY VALIDATION")
print("=" * 76)

first = test_failure_on_first_flow()
second = test_failure_on_second_flow()

for result in [first, second]:
    print("\nSCENARIO:", result["scenario"])
    for key, value in result.items():
        if key != "scenario":
            print(f"{key}: {value}")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps({
        "step": 144,
        "status": "PASS",
        "scenarios": [first, second],
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 144 PASSED")
print("Both inference failure/retry scenarios validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
