from pathlib import Path
import json
import ast

root = Path.cwd()
out = root / "experiments/deep_learning/step65_source_review.txt"
out.parent.mkdir(parents=True, exist_ok=True)

files = [
    "src/feature_extraction.py",
    "src/live_detection.py",
    "src/inference.py",
    "src/remote_live_capture.py",
    "src/run_detection.py",
]

schema = json.loads(
    (root / "models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)
features = schema["feature_names"]

with out.open("w", encoding="utf-8") as report:
    report.write("STEP 65 - LIVE IDS SOURCE REVIEW\n")
    report.write("=" * 80 + "\n\n")

    report.write("REQUIRED MODEL FEATURES\n")
    for i, name in enumerate(features, 1):
        report.write(f"{i:02d}. {name}\n")

    for filename in files:
        path = root / filename
        report.write("\n" + "=" * 80 + "\n")
        report.write(f"FILE: {filename}\n")
        report.write("=" * 80 + "\n")

        if not path.exists():
            report.write("FILE NOT FOUND\n")
            continue

        source = path.read_text(
            encoding="utf-8-sig",
            errors="replace"
        )

        for number, line in enumerate(source.splitlines(), 1):
            report.write(f"{number:04d}: {line}\n")

        try:
            ast.parse(source)
            report.write("\nSYNTAX: VALID\n")
        except SyntaxError as error:
            report.write(f"\nSYNTAX ERROR: {error}\n")

print("=" * 72)
print("STEP 65 COMPLETE")
print("=" * 72)
print("Report:", out)
print("Source files collected:", len(files))
print("Required model features:", len(features))
print("Existing code and models unchanged.")
