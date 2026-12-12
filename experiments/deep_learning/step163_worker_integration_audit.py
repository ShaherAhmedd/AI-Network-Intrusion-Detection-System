from pathlib import Path
import ast
import inspect
import json
import sys

ROOT = Path.cwd()
SRC = ROOT / "src"
EXP = ROOT / "experiments/deep_learning"

sys.path.insert(0, str(SRC))

import live_detection

OUTPUT = EXP / "step163_worker_integration_audit.json"

ENGINE = live_detection.LiveDetectionEngine

print("=" * 76)
print("STEP 163 - LIVE DETECTION WORKER INTEGRATION AUDIT")
print("=" * 76)

print("\n[1] ENGINE CONSTRUCTOR")
print(inspect.signature(ENGINE.__init__))

print("\n[2] ENGINE METHODS")

methods = {}

for name, member in inspect.getmembers(
    ENGINE,
    predicate=inspect.isfunction
):
    try:
        signature = str(inspect.signature(member))
    except (TypeError, ValueError):
        signature = "(signature unavailable)"

    methods[name] = signature

    print(f"{name}{signature}")

print("\n[3] RELEVANT ENGINE SOURCE")

source = inspect.getsource(ENGINE)
lines = source.splitlines()

keywords = (
    "worker",
    "retry",
    "queue",
    "expire",
    "analy",
    "predict",
    "flow_manager",
    "lifecycle_v2",
    "lock",
    "start",
    "stop",
)

selected = set()

for index, line in enumerate(lines):
    if any(word in line.lower() for word in keywords):
        for nearby in range(
            max(0, index - 2),
            min(len(lines), index + 4)
        ):
            selected.add(nearby)

for index in sorted(selected):
    print(f"{index + 1:04d}: {lines[index]}")

print("\n[4] FLOW MANAGER INTERFACES")

manager_classes = [
    "NetworkFlowManager",
    "AutoDetectionFlowManager",
    "CandidateFlowManagerV2",
]

manager_info = {}

for name in manager_classes:
    cls = getattr(live_detection, name, None)

    if cls is None:
        manager_info[name] = {
            "available": False
        }
        continue

    manager_info[name] = {
        "available": True,
        "constructor": str(inspect.signature(cls.__init__)),
        "methods": {}
    }

    print(f"\n{name}")
    print("Constructor:", inspect.signature(cls.__init__))

    for method_name in (
        "add_packet",
        "check_expired_flows",
        "_detach_one",
        "get_flow_key",
    ):
        method = getattr(cls, method_name, None)

        if method is not None:
            signature = str(inspect.signature(method))

            manager_info[name]["methods"][
                method_name
            ] = signature

            print(f"  {method_name}{signature}")

print("\n[5] EXPERIMENTAL PROTOTYPE FILES")

prototype_files = [
    "step158_v3_prototype.py",
    "step160_late_syn_prototype.py",
    "step162_quarantine_consumer.py",
]

prototypes = {}

for filename in prototype_files:
    path = EXP / filename

    if not path.exists():
        prototypes[filename] = {
            "exists": False
        }
        print(filename, "MISSING")
        continue

    tree = ast.parse(
        path.read_text(encoding="utf-8-sig")
    )

    classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    ]

    prototypes[filename] = {
        "exists": True,
        "classes": classes
    }

    print(filename, "classes:", classes)

report = {
    "step": 163,
    "status": "AUDIT_COMPLETE",
    "engine_constructor": str(
        inspect.signature(ENGINE.__init__)
    ),
    "engine_methods": methods,
    "manager_interfaces": manager_info,
    "prototype_files": prototypes,
    "engine_source": source,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False,
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 163 AUDIT COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
