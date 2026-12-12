from pathlib import Path
import ast
import json
import re

ROOT = Path.cwd()
OUTPUT = ROOT / "experiments" / "deep_learning"
OUTPUT.mkdir(parents=True, exist_ok=True)

REPORT = OUTPUT / "realtime_pipeline_audit.txt"

EXCLUDED = {
    ".venv", "venv", ".git", "__pycache__",
    "node_modules", ".pytest_cache", "site-packages",
    "processed", "processed_before_conflict_fix",
}

KEYWORDS = {
    "packet_capture": [
        "scapy", "sniff(", "tcpdump", "pyshark",
        "pcap", "packet_capture", "packet_listener"
    ],
    "flow_extraction": [
        "flow_features", "flow_extractor",
        "flow_timeout", "flow_duration",
        "packet_count", "flow_stats",
        "feature_extraction"
    ],
    "inference": [
        "predict_proba", ".predict(",
        "torch.load", "joblib.load",
        "inference", "model.predict"
    ],
    "alerting": [
        "alert", "intrusion_detected",
        "websocket", "socketio",
        "notification", "send_alert"
    ],
}

TIMING_PATTERNS = [
    "time.sleep",
    "asyncio.sleep",
    "timeout",
    "interval",
    "batch_size",
    "queue",
    "threading",
    "multiprocessing",
    "perf_counter",
    "time.monotonic",
    "time.time",
]

MAX_FILE_SIZE = 500_000
MAX_MATCHES_PER_CATEGORY = 15

def relevant_files():
    for path in ROOT.rglob("*.py"):
        if any(part in EXCLUDED for part in path.parts):
            continue

        if path.stat().st_size > MAX_FILE_SIZE:
            continue

        if path.name in {
            "realtime_pipeline_audit.py",
            "benchmark_realtime.py"
        }:
            continue

        yield path

def relative(path):
    return str(path.relative_to(ROOT))

def line_matches(lines, patterns, limit=15):
    matches = []

    for number, line in enumerate(lines, 1):
        if any(
            pattern.lower() in line.lower()
            for pattern in patterns
        ):
            matches.append(
                (number, line.strip()[:180])
            )

        if len(matches) >= limit:
            break

    return matches

def functions_in_file(source):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    functions = []

    for node in ast.walk(tree):
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            functions.append(
                f"{node.name} (line {node.lineno})"
            )

    return functions[:30]

files = list(relevant_files())

report = []

report.append("=" * 80)
report.append("STEP 64 - REAL-TIME IDS PIPELINE AUDIT")
report.append("=" * 80)
report.append(f"Project: {ROOT}")
report.append(f"Python files inspected: {len(files)}")

report.append("\n" + "=" * 80)
report.append("1. PIPELINE COMPONENT DISCOVERY")
report.append("=" * 80)

discovered = {}

for category, patterns in KEYWORDS.items():
    matches = []

    for path in files:
        try:
            source = path.read_text(
                encoding="utf-8-sig",
                errors="replace"
            )
        except OSError:
            continue

        if any(
            keyword.lower() in source.lower()
            for keyword in patterns
        ):
            matches.append(path)

    discovered[category] = matches

    report.append(
        f"\n{category.upper()} ({len(matches)} files)"
    )

    for path in matches[:25]:
        report.append(f"  {relative(path)}")

report.append("\n" + "=" * 80)
report.append("2. LIVE IMPLEMENTATION DETAILS")
report.append("=" * 80)

candidate_files = set()

for paths in discovered.values():
    candidate_files.update(paths)

for path in sorted(candidate_files):
    try:
        source = path.read_text(
            encoding="utf-8-sig",
            errors="replace"
        )
    except OSError:
        continue

    lines = source.splitlines()

    report.append(f"\nFILE: {relative(path)}")
    report.append("-" * 70)

    functions = functions_in_file(source)

    if functions:
        report.append("Functions/classes methods:")

        for item in functions:
            report.append(f"  {item}")

    for category, patterns in KEYWORDS.items():
        matches = line_matches(
            lines,
            patterns,
            MAX_MATCHES_PER_CATEGORY
        )

        if matches:
            report.append(f"\n{category} references:")

            for number, content in matches:
                report.append(
                    f"  L{number}: {content}"
                )

    timing = line_matches(
        lines,
        TIMING_PATTERNS,
        25
    )

    if timing:
        report.append("\nTiming / concurrency references:")

        for number, content in timing:
            report.append(
                f"  L{number}: {content}"
            )

report.append("\n" + "=" * 80)
report.append("3. TRAINED FEATURE SCHEMA")
report.append("=" * 80)

schema_path = ROOT / "models" / "feature_schema.json"

if schema_path.exists():
    schema = json.loads(
        schema_path.read_text(encoding="utf-8-sig")
    )

    feature_names = schema.get(
        "feature_names", []
    )

    report.append(
        f"Trained features: {len(feature_names)}"
    )

    for index, name in enumerate(feature_names, 1):
        report.append(f"{index:02d}. {name}")
else:
    feature_names = []
    report.append("Feature schema not found.")

report.append("\n" + "=" * 80)
report.append("4. LIVE FEATURE COVERAGE CANDIDATES")
report.append("=" * 80)

feature_files = discovered["flow_extraction"]

combined_source = ""

for path in feature_files:
    try:
        combined_source += "\n" + path.read_text(
            encoding="utf-8-sig",
            errors="replace"
        )
    except OSError:
        pass

matched = []
unmatched = []

for feature in feature_names:
    if feature.lower() in combined_source.lower():
        matched.append(feature)
    else:
        unmatched.append(feature)

report.append(
    f"Feature names referenced in candidate code: "
    f"{len(matched)}/{len(feature_names)}"
)

report.append(
    "WARNING: Text matching is not proof that a "
    "feature is correctly calculated."
)

report.append("\nREFERENCED FEATURES:")

for name in matched:
    report.append(f"  [FOUND] {name}")

report.append("\nFEATURES NOT REFERENCED:")

for name in unmatched:
    report.append(f"  [CHECK] {name}")

report.append("\n" + "=" * 80)
report.append("5. REAL-TIME PERFORMANCE AUDIT TARGETS")
report.append("=" * 80)

report.extend([
    "",
    "A. Packet capture overhead",
    "B. Flow creation and update latency",
    "C. Flow expiration and timeout delays",
    "D. Feature computation time",
    "E. Preprocessing and feature alignment",
    "F. Model inference time",
    "G. Alert generation and delivery time",
    "H. Queue growth and dropped packets",
    "I. CPU and memory consumption",
    "J. End-to-end capture-to-alert latency",
    "",
    "NOTE: This is a static code audit.",
    "No live traffic or latency has been measured.",
    "Feature-name matches require semantic verification.",
])

REPORT.write_text(
    "\n".join(report),
    encoding="utf-8"
)

print("=" * 72)
print("STEP 64 COMPLETE")
print("=" * 72)

print(f"Python files inspected: {len(files)}")

for category, paths in discovered.items():
    print(
        f"{category}: {len(paths)} candidate files"
    )

print(
    f"Referenced feature names: "
    f"{len(matched)}/{len(feature_names)}"
)

print("\nAudit saved:")
print(REPORT)

print("\nExisting datasets and models unchanged.")
