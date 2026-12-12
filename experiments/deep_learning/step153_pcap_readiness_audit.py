from pathlib import Path
import ast
import json
import subprocess
import sys

ROOT = Path.cwd()
SRC = ROOT / "src"
OUTPUT = ROOT / "experiments/deep_learning/step153_pcap_readiness_audit.json"

sys.path.insert(0, str(SRC))

import live_detection

print("=" * 76)
print("STEP 153 - POST-CHANGE REGRESSION AND PCAP READINESS")
print("=" * 76)

print("\n[1] Production configuration validation")

legacy = live_detection.LiveDetectionEngine()
v2 = live_detection.LiveDetectionEngine(lifecycle_v2=True)
termination = live_detection.LiveDetectionEngine(
    termination_aware=True
)

assert type(legacy.flow_manager).__name__ == "AutoDetectionFlowManager"
assert type(v2.flow_manager).__name__ == "CandidateFlowManagerV2"
assert termination.flow_manager.termination_aware is True

try:
    live_detection.LiveDetectionEngine(
        lifecycle_v2=True,
        termination_aware=True
    )
except ValueError:
    conflict_rejected = True
else:
    conflict_rejected = False

assert conflict_rejected

print("Default manager: PASS")
print("Lifecycle V2 manager: PASS")
print("Termination-aware manager: PASS")
print("Conflicting flags rejected: PASS")


print("\n[2] Previous regression scripts")

scripts = [
    "step149_production_import_validation.py",
    "step147_worker_regression.py",
]

regression_results = []

for script in scripts:
    path = ROOT / "experiments/deep_learning" / script

    result = subprocess.run(
        [sys.executable, str(path)],
        cwd=str(ROOT),
        capture_output=True,
        text=True
    )

    status = "PASS" if result.returncode == 0 else "FAIL"

    regression_results.append({
        "script": script,
        "status": status,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr
    })

    print(f"{script}: {status}")

    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr)


print("\n[3] PCAP processing source audit")

files = [
    SRC / "pcap_detection.py",
    SRC / "run_detection.py",
    SRC / "remote_live_capture.py",
]

source_audit = []

for path in files:
    if not path.exists():
        print(f"\nMissing: {path.name}")
        continue

    source = path.read_text(encoding="utf-8-sig")
    lines = source.splitlines()

    matches = []

    terms = [
        "LiveDetectionEngine",
        "AutoDetectionFlowManager",
        "NetworkFlowManager",
        "analyze_packet_flow",
        "process_packet",
        "PcapReader",
        "rdpcap",
        "sniff(",
        "termination_aware",
        "lifecycle_v2",
    ]

    for index, line in enumerate(lines):
        if any(term in line for term in terms):
            start = max(0, index - 3)
            end = min(len(lines), index + 4)

            matches.append({
                "line": index + 1,
                "context": [
                    f"{i + 1}: {lines[i]}"
                    for i in range(start, end)
                ]
            })

    source_audit.append({
        "file": str(path.relative_to(ROOT)),
        "matches": matches
    })

    print(f"\nFILE: {path.relative_to(ROOT)}")

    for match in matches:
        print("-" * 60)
        print("\n".join(match["context"]))


print("\n[4] Available PCAP files")

captures = ROOT / "captures"

pcaps = []

if captures.exists():
    for path in sorted(captures.rglob("*")):
        if path.is_file() and path.suffix.lower() in (
            ".pcap", ".pcapng"
        ):
            pcaps.append({
                "path": str(path.relative_to(ROOT)),
                "size_bytes": path.stat().st_size
            })

for item in pcaps:
    print(
        f"{item['path']} "
        f"({item['size_bytes']} bytes)"
    )


all_regressions_passed = all(
    item["status"] == "PASS"
    for item in regression_results
)

report = {
    "step": 153,
    "configuration_validation": "PASS",
    "regressions": regression_results,
    "all_regressions_passed": all_regressions_passed,
    "source_audit": source_audit,
    "pcap_files": pcaps,
    "production_modified": False,
    "model_modified": False,
    "network_settings_modified": False
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 76)
print("STEP 153 SUMMARY")
print("=" * 76)
print("Configuration validation: PASS")
print(
    "Previous regressions:",
    "PASS" if all_regressions_passed else "FAIL"
)
print("PCAP files found:", len(pcaps))
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")

if not all_regressions_passed:
    raise SystemExit(
        "STEP 153 failed: previous regression failure."
    )

print("\nSTEP 153 COMPLETE")
