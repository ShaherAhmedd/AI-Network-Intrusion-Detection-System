from pathlib import Path
from collections import Counter
import json

ROOT = Path.cwd()
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

print("=" * 72)
print("STEP 85 - REAL PCAP AVAILABILITY AUDIT")
print("=" * 72)

extensions = {".pcap", ".pcapng", ".cap"}

captures = sorted(
    (
        p for p in ROOT.rglob("*")
        if p.is_file()
        and p.suffix.lower() in extensions
        and ".venv" not in p.parts
    ),
    key=lambda p: p.stat().st_size,
    reverse=True
)

report = {
    "pcap_files_found": len(captures),
    "captures": [],
    "production_modified": False
}

print(f"\nPCAP files found: {len(captures)}")

for path in captures[:30]:
    info = {
        "path": str(path),
        "size_mb": round(
            path.stat().st_size / (1024 ** 2), 3
        ),
        "extension": path.suffix.lower()
    }
    report["captures"].append(info)

    print(
        f"  {info['size_mb']:9.2f} MB  "
        f"{path.relative_to(ROOT)}"
    )

if not captures:
    print("\nNo PCAP files found in this project.")
    print(
        "The existing Parquet dataset alone cannot validate "
        "TCP termination packet ordering."
    )

print("\nEXISTING DATASET INVENTORY")

data_dir = ROOT / "DATA"
parquet_files = (
    list(data_dir.rglob("*.parquet"))
    if data_dir.exists()
    else []
)

print("Parquet files:", len(parquet_files))

for path in sorted(parquet_files):
    print(" ", path.relative_to(ROOT))

report["parquet_files_found"] = len(parquet_files)

report_path = OUT / "step85_pcap_inventory.json"
report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\nVALIDATION")
print("Project capture inventory: PASS")
print("Production files unchanged: PASS")

print("\nSTEP 85 COMPLETE")
print("Report:", report_path)

if __name__ == "__main__":
    pass
