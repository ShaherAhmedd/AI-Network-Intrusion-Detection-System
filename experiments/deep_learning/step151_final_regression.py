from pathlib import Path
from unittest.mock import patch
from scapy.all import IP, TCP
import json
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

import live_detection

OUTPUT = ROOT / "experiments/deep_learning/step151_final_regression.json"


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


def feed_packets(engine):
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


def test_default_mode():
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0
    )

    assert type(engine.flow_manager).__name__ == (
        "AutoDetectionFlowManager"
    )

    feed_packets(engine)

    active = [
        [float(pkt.time) for pkt in packets]
        for packets in engine.flow_manager.flows.values()
    ]

    assert active == [[0.0, 0.1, 0.2, 0.3, 0.4]]
    assert len(engine.flow_manager.ready_flows) == 0

    return {
        "scenario": "default_legacy_mode",
        "manager": type(engine.flow_manager).__name__,
        "active_packets": active,
    }


def test_v2_mode():
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0,
        lifecycle_v2=True
    )

    assert type(engine.flow_manager).__name__ == (
        "CandidateFlowManagerV2"
    )

    feed_packets(engine)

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

    assert calls == [[0.0, 0.1], [0.2, 0.3]]
    assert len(results) == 2

    assert all(
        result["expiration_reason"] == "NEW_TCP_SYN_SEQUENCE"
        for result in results
    )

    assert len(engine.detection_results) == 2
    assert len(engine._pending_expired_flows) == 0
    assert len(engine.flow_manager.ready_flows) == 0
    assert engine.flow_manager.get_flow_count() == 1

    return {
        "scenario": "optional_v2_mode",
        "manager": type(engine.flow_manager).__name__,
        "inference_calls": calls,
        "published_results": len(engine.detection_results),
        "active_flows": engine.flow_manager.get_flow_count(),
    }


def test_v2_retry():
    engine = live_detection.LiveDetectionEngine(
        inactivity_timeout=5.0,
        lifecycle_v2=True
    )

    feed_packets(engine)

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

    return {
        "scenario": "v2_inference_retry",
        "inference_calls": calls,
        "published_before_retry": published_before_retry,
        "pending_before_retry": pending_before_retry,
        "total_published": len(engine.detection_results),
    }


def test_flag_interaction():
    legacy_termination = live_detection.LiveDetectionEngine(
        termination_aware=True,
        lifecycle_v2=False
    )

    v2_termination = live_detection.LiveDetectionEngine(
        termination_aware=True,
        lifecycle_v2=True
    )

    assert type(legacy_termination.flow_manager).__name__ == (
        "AutoDetectionFlowManager"
    )

    assert legacy_termination.flow_manager.termination_aware is True

    assert type(v2_termination.flow_manager).__name__ == (
        "CandidateFlowManagerV2"
    )

    assert v2_termination.flow_manager.termination_aware is False

    return {
        "scenario": "flag_interaction",
        "legacy_termination_aware": (
            legacy_termination.flow_manager.termination_aware
        ),
        "v2_termination_aware": (
            v2_termination.flow_manager.termination_aware
        ),
        "note": (
            "V2 currently ignores termination_aware=True. "
            "Do not combine these flags until explicitly supported."
        ),
    }


print("=" * 76)
print("STEP 151 - FINAL CONSTRUCTOR AND WORKER REGRESSION")
print("=" * 76)

tests = [
    test_default_mode,
    test_v2_mode,
    test_v2_retry,
    test_flag_interaction,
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
        "step": 151,
        "status": "PASS",
        "scenarios": results,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False,
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 151 PASSED")
print("Default and optional lifecycle modes validated.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
