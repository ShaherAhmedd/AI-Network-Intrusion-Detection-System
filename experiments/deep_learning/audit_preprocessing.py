from pathlib import Path

path = Path("experiments/deep_learning/prepare_data.py")
lines = path.read_text(encoding="utf-8-sig").splitlines()

print("=" * 75)
print("STEP 52 - DEEP LEARNING PREPROCESSING CODE")
print("=" * 75)

for number, line in enumerate(lines, start=1):
    print(f"{number:04d}: {line}")

print("\nREAD-ONLY AUDIT COMPLETE")
