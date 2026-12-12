from pathlib import Path
import json
import os
import torch

ROOT = Path("experiments/deep_learning")

experiments = {
    "Original MLP": ROOT / "models/mlp_metrics.json",
    "Original CNN": ROOT / "models/cnn1d_metrics.json",
    "Unseen Botnet MLP": ROOT / "unseen_attacks/unseen_bot/mlp_results.json",
    "Unseen Botnet CNN": ROOT / "unseen_attacks/unseen_bot/cnn1d_results.json",
    "Unseen Portscan MLP": ROOT / "unseen_attacks/unseen_portscan/mlp_results.json",
    "Unseen Portscan CNN": ROOT / "unseen_attacks/unseen_portscan/cnn1d_results.json",
}

print("=" * 75)
print("STEP 183 - DEEP LEARNING MODEL RESULTS")
print("=" * 75)

for name, path in experiments.items():
    print(f"\n{'=' * 65}")
    print(name)
    print("=" * 65)

    if not path.exists():
        print("RESULT FILE NOT FOUND")
        continue

    data = json.loads(path.read_text(encoding="utf-8-sig"))
    print(json.dumps(data, indent=2, ensure_ascii=False))

print("\n" + "=" * 75)
print("TRAINING CONFIGURATION")
print("=" * 75)

scripts = [
    ROOT / "train_mlp.py",
    ROOT / "train_cnn.py",
    ROOT / "train_unseen_dl.py",
]

keywords = (
    "epochs", "batch_size", "learning_rate",
    "train_test_split", "random_state",
    "StandardScaler", "RobustScaler",
    "class_weight", "CrossEntropyLoss",
    "BCEWithLogitsLoss", "Adam",
    "hidden", "dropout", "seed",
    "test_size", "validation",
    "holdout", "unseen"
)

for path in scripts:
    print(f"\n--- {path.name} ---")

    if not path.exists():
        continue

    for number, line in enumerate(
        path.read_text(
            encoding="utf-8-sig"
        ).splitlines(),
        start=1
    ):
        if any(
            keyword.lower() in line.lower()
            for keyword in keywords
        ):
            print(f"{number}: {line[:180]}")

print("\n" + "=" * 75)
print("COMPUTE")
print("=" * 75)

print("CPU cores:", os.cpu_count())
print("PyTorch version:", torch.__version__)
print("CUDA available:", torch.cuda.is_available())

print("\n" + "=" * 75)
print("STEP 183 COMPLETE")
print("No files modified.")
print("=" * 75)
