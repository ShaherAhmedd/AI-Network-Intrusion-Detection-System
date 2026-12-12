from pathlib import Path
import json
import ast

ROOT = Path("experiments/deep_learning")

print("=" * 75)
print("STEP 184 - UNSEEN DETECTION DIAGNOSIS")
print("=" * 75)

print("\n[1] THRESHOLD AND VALIDATION LOGIC")

path = ROOT / "train_unseen_dl.py"
lines = path.read_text(encoding="utf-8-sig").splitlines()

keywords = (
    "threshold", "precision_recall_curve",
    "roc_auc", "average_precision",
    "train_test_split", "X_val",
    "X_test", "predict_proba",
    "sigmoid", "unseen", "scaler"
)

matches = [
    i for i, line in enumerate(lines)
    if any(k.lower() in line.lower() for k in keywords)
]

selected = set()

for i in matches:
    selected.update(
        range(max(0, i - 3), min(len(lines), i + 5))
    )

previous = -2

for i in sorted(selected):
    if i > previous + 1:
        print("...")
    print(f"{i + 1:4}: {lines[i]}")
    previous = i

print("\n[2] SAVED PREDICTION FILES")

extensions = {
    ".npy", ".npz", ".csv",
    ".parquet", ".json"
}

for folder in (
    ROOT / "models",
    ROOT / "unseen_attacks"
):
    for file in sorted(folder.rglob("*")):
        if not file.is_file():
            continue

        name = file.name.lower()

        if (
            file.suffix.lower() in extensions
            and any(
                term in name
                for term in (
                    "prob", "pred", "score",
                    "threshold", "roc", "pr_curve"
                )
            )
        ):
            print(
                file.relative_to(ROOT),
                "|",
                file.stat().st_size,
                "bytes"
            )

print("\n[3] THRESHOLD COMPARISON")

for scenario in ("unseen_bot", "unseen_portscan"):
    for model in ("mlp", "cnn1d"):
        file = (
            ROOT / "unseen_attacks"
            / scenario
            / f"{model}_results.json"
        )

        data = json.loads(
            file.read_text(encoding="utf-8-sig")
        )

        print(
            scenario,
            model,
            "| threshold:",
            round(data["threshold"], 4),
            "| recall:",
            round(data["recall"], 4),
            "| ROC-AUC:",
            round(data["roc_auc"], 4),
            "| AP:",
            round(data["average_precision"], 4)
        )

print("\n[4] TRAINING SCRIPT VALIDATION")

for name in (
    "train_mlp.py",
    "train_cnn.py",
    "train_unseen_dl.py"
):
    file = ROOT / name
    ast.parse(file.read_text(encoding="utf-8-sig"))
    print(name, ": PASS")

print("\n" + "=" * 75)
print("STEP 184 COMPLETE - READ ONLY")
print("=" * 75)
