from pathlib import Path
import json
import math

ROOT = Path.cwd()
REPORT = ROOT / "experiments/deep_learning/step117_https_alert_feature_diagnostic.json"
OUTPUT = ROOT / "experiments/deep_learning/step136_https_consistency_audit.json"

data = json.loads(REPORT.read_text(encoding="utf-8-sig"))

features = {
    item["feature"]: float(item["live_value"])
    for item in data["all_comparisons"]
}

print("=" * 76)
print("STEP 136 - HTTPS FEATURE CONSISTENCY AUDIT")
print("=" * 76)

checks = []

def check(name, observed, expected, tolerance=1e-5):
    passed = math.isclose(
        observed,
        expected,
        rel_tol=tolerance,
        abs_tol=tolerance
    )

    checks.append({
        "name": name,
        "observed": observed,
        "expected": expected,
        "passed": passed
    })

    print(
        f"{'PASS' if passed else 'REVIEW'}: {name}"
    )
    print(f"  Observed: {observed:.6f}")
    print(f"  Expected: {expected:.6f}")

fwd = features["Total Fwd Packets"]
bwd = features["Total Backward Packets"]
total = fwd + bwd

fwd_bytes = features["Fwd Packets Length Total"]
bwd_bytes = features["Bwd Packets Length Total"]

duration_us = features["Flow Duration"]
duration_s = duration_us / 1_000_000

print("\nPACKET COUNTS")
print("-" * 76)
print("Forward packets:", fwd)
print("Backward packets:", bwd)
print("Total packets:", total)

print("\nPAYLOAD LENGTH CONSISTENCY")
print("-" * 76)

if fwd > 0:
    check(
        "Forward mean * forward count = forward bytes",
        features["Fwd Packet Length Mean"] * fwd,
        fwd_bytes
    )

if bwd > 0:
    check(
        "Backward mean * backward count = backward bytes",
        features["Bwd Packet Length Mean"] * bwd,
        bwd_bytes
    )

print("\nTIMING CONSISTENCY")
print("-" * 76)

if duration_s > 0:
    check(
        "Flow packets/s",
        features["Flow Packets/s"],
        total / duration_s,
        tolerance=0.02
    )

    check(
        "Forward packets/s",
        features["Fwd Packets/s"],
        fwd / duration_s,
        tolerance=0.02
    )

    check(
        "Backward packets/s",
        features["Bwd Packets/s"],
        bwd / duration_s,
        tolerance=0.02
    )

    check(
        "Flow bytes/s",
        features["Flow Bytes/s"],
        (fwd_bytes + bwd_bytes) / duration_s,
        tolerance=0.02
    )

print("\nHEADER LENGTH CONSISTENCY")
print("-" * 76)

if fwd > 0:
    print(
        "Average forward header bytes:",
        features["Fwd Header Length"] / fwd
    )

if bwd > 0:
    print(
        "Average backward header bytes:",
        features["Bwd Header Length"] / bwd
    )

print("\nADDITIONAL FEATURE VALUES")
print("-" * 76)

for name in [
    "Avg Packet Size",
    "Packet Length Mean",
    "Fwd Act Data Packets",
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes",
    "Down/Up Ratio"
]:
    print(f"{name}: {features[name]:.6f}")

passed = sum(item["passed"] for item in checks)
review = len(checks) - passed

OUTPUT.write_text(
    json.dumps({
        "step": 136,
        "checks": checks,
        "passed": passed,
        "review": review,
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSUMMARY")
print("-" * 76)
print("Checks passed:", passed)
print("Checks requiring review:", review)

print("\nSTEP 136 COMPLETE")
print("Report:", OUTPUT)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
