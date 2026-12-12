from pathlib import Path
import json

root = Path.cwd()
extensions = {".pcap", ".pcapng", ".cap"}

print("=" * 72)
print("STEP 132 - REAL CAPTURE INVENTORY")
print("=" * 72)

captures = []

for path in root.rglob("*"):
    if not path.is_file():
        continue

    if path.suffix.lower() in extensions:
        captures.append({
            "path": str(path.relative_to(root)),
            "size_mb": round(path.stat().st_size / (1024 ** 2), 3)
        })

print("\nCAPTURE FILES")
print("-" * 72)

if captures:
    for item in captures:
        print(
            f"{item['path']} | "
            f"{item['size_mb']} MB"
        )
else:
    print("No PCAP/PCAPNG/CAP files found inside project.")

print("\nRECENT EXPERIMENT REPORTS")
print("-" * 72)

report_dir = root / "experiments" / "deep_learning"

reports = sorted(
    report_dir.glob("step*.json"),
    key=lambda p: p.stat().st_mtime,
    reverse=True
)[:20]

for path in reports:
    print(path.name)

output = report_dir / "step132_capture_inventory.json"

output.write_text(
    json.dumps({
        "step": 132,
        "captures": captures,
        "recent_reports": [p.name for p in reports],
        "production_modified": False,
        "model_modified": False,
        "network_settings_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("\nSTEP 132 COMPLETE")
print("Capture files found:", len(captures))
print("Report:", output)
print("Production files modified: NO")
print("Model files modified: NO")
print("Network settings modified: NO")
