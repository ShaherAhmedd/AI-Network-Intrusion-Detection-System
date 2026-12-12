from pathlib import Path

root = Path("experiments/deep_learning")

scripts = [
    root / "train_mlp.py",
    root / "train_cnn.py",
    root / "optimize_thresholds.py"
]

output = root / "unseen_training_configuration_audit.txt"

with output.open("w", encoding="utf-8") as report:

    report.write(
        "=" * 75 +
        "\nSTEP 58 - ORIGINAL DEEP LEARNING CONFIGURATIONS\n" +
        "=" * 75 + "\n"
    )

    for path in scripts:

        report.write("\n" + "=" * 75 + "\n")
        report.write(f"FILE: {path}\n")
        report.write("=" * 75 + "\n")

        if not path.exists():
            report.write("FILE NOT FOUND\n")
            continue

        lines = path.read_text(
            encoding="utf-8-sig"
        ).splitlines()

        for number, line in enumerate(lines, start=1):
            report.write(
                f"{number:04d}: {line}\n"
            )

print("=" * 70)
print("STEP 58 COMPLETE")
print("=" * 70)
print("Audit saved:", output)
print("Existing datasets and models unchanged.")
