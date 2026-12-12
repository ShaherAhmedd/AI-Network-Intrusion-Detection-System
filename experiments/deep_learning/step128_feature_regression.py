from pathlib import Path
import importlib.util
import json
import math
import sys

from scapy.all import IP, TCP, Raw

ROOT = Path.cwd()
CURRENT = ROOT / "src/feature_extraction.py"
BACKUP = ROOT / "experiments/deep_learning/step127_feature_extraction_backup.py"
OUTPUT = ROOT / "experiments/deep_learning/step128_feature_regression.json"

def load_module(name, path):
    # The original module resolves its schema relative to __file__.
    # Compile its source using the production module path so both
    # versions resolve models/feature_schema.json correctly.
    module = type(sys)(name)
    module.__file__ = str(CURRENT)
    module.__package__ = ""
    sys.modules[name] = module

    code = compile(
        path.read_text(encoding="utf-8-sig"),
        str(CURRENT),
        "exec"
    )
    exec(code, module.__dict__)
    return module

old = load_module("step128_original", BACKUP)
new = load_module("step128_corrected", CURRENT)

def make_packet(payload_size, padding_size=0, flags="A"):
    packet = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags=flags)
        / Raw(load=b"X" * payload_size)
    )

    raw = bytes(packet)

    if padding_size:
        raw += b"\x0e\x4a\x00\x00\x00\x00"[:padding_size]

    return IP(raw)

def compare_packet(name, packet, expected_old, expected_new):
    old_data = old.packet_to_tracker_input_v2(packet)
    new_data = new.packet_to_tracker_input_v2(packet)

    assert old_data is not None
    assert new_data is not None

    assert old_data["packet_length"] == expected_old
    assert new_data["packet_length"] == expected_new

    differences = {
        key: {
            "old": old_data[key],
            "new": new_data[key]
        }
        for key in old_data
        if old_data[key] != new_data[key]
    }

    assert set(differences).issubset({
        "packet_length",
        "tcp_payload_length"
    }), differences

    print(
        f"PASS: {name} | "
        f"old={expected_old} | "
        f"new={expected_new}"
    )

    return differences

results = {}

results["normal"] = compare_packet(
    "Normal TCP payload",
    make_packet(100),
    100,
    100
)

results["padding"] = compare_packet(
    "Six-byte padding",
    make_packet(0, padding_size=6),
    6,
    0
)

results["oversized"] = compare_packet(
    "Oversized TCP payload",
    make_packet(28640),
    28640,
    28640
)

def make_flow(module, packets):
    tracker = module.BinaryFlagCompatibilityTracker()

    for index, packet in enumerate(packets):
        data = module.packet_to_tracker_input_v2(packet)

        flags = {
            flag: bool(getattr(packet[TCP].flags, symbol))
            for flag, symbol in {
                "FIN": "F",
                "SYN": "S",
                "RST": "R",
                "PSH": "P",
                "ACK": "A",
                "URG": "U",
                "ECE": "E",
                "CWE": "C"
            }.items()
        }

        tracker.update(
            direction="Forward",
            packet_length=data["packet_length"],
            timestamp=float(index + 1),
            protocol=6,
            tcp_flags=flags,
            header_length=data["header_length"],
            tcp_payload_length=data["tcp_payload_length"],
            tcp_window_size=data["tcp_window_size"]
        )

    return tracker.get_features()

normal_flow = [
    make_packet(100),
    make_packet(200),
    make_packet(300)
]

padding_flow = [
    make_packet(100),
    make_packet(0, padding_size=6),
    make_packet(200)
]

oversized_flow = [
    make_packet(100),
    make_packet(28640),
    make_packet(200)
]

for name, packets in (
    ("normal_flow", normal_flow),
    ("padding_flow", padding_flow),
    ("oversized_flow", oversized_flow)
):
    before = make_flow(old, packets)
    after = make_flow(new, packets)

    assert len(before) == 63
    assert len(after) == 63
    assert set(before) == set(after)

    for value in after.values():
        assert isinstance(value, (int, float))
        assert math.isfinite(value)

    changed = {
        key: {
            "old": float(before[key]),
            "new": float(after[key])
        }
        for key in before
        if not math.isclose(
            float(before[key]),
            float(after[key]),
            rel_tol=1e-12,
            abs_tol=1e-12
        )
    }

    if name != "padding_flow":
        assert not changed, changed
    else:
        assert changed, "Padding flow should change."

    results[name] = changed

    print(
        f"PASS: {name} | "
        f"63 features | "
        f"changed={len(changed)}"
    )

OUTPUT.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\nSTEP 128 COMPLETE")
print("All feature regression checks passed.")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Network settings modified: NO")
