from pathlib import Path
import json

root = Path("experiments/deep_learning")

files = [
    root / "prepare_data.py",
    root / "build_unseen_datasets.py",
    root / "preprocessing_compatibility_audit.json",
    root / "unseen_attacks/unseen_bot/metadata.json",
    root / "unseen_attacks/unseen_portscan/metadata.json",
]

print("=" * 75)
print("STEP 187 - DATA PIPELINE REVIEW")
print("=" * 75)

for path in files:
    print("\n" + "=" * 75)
    print("FILE:", path)
    print("=" * 75)

    if not path.exists():
        print("FILE NOT FOUND")
        continue

    if path.suffix == ".json":
        data = json.loads(
            path.read_text(encoding="utf-8-sig")
        )
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        lines = path.read_text(
            encoding="utf-8-sig"
        ).splitlines()

        for number, line in enumerate(lines, start=1):
            print(f"{number:4}: {line}")

print("\n" + "=" * 75)
print("STEP 187 COMPLETE - READ ONLY")
print("=" * 75)
