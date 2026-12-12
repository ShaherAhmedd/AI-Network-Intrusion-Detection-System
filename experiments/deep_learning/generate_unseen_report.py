from pathlib import Path
import json
import csv

ROOT = Path("experiments/deep_learning/unseen_attacks")
REPORT = ROOT / "unseen_attack_comparison.md"
CSV = ROOT / "unseen_attack_comparison.csv"

experiments = [
    ("unseen_bot", "Bot"),
    ("unseen_portscan", "PortScan")
]

models = [
    ("HGB", "hgb_results.json"),
    ("MLP", "mlp_results.json"),
    ("CNN1D", "cnn1d_results.json")
]

rows = []

for experiment, attack in experiments:
    folder = ROOT / experiment

    for model, filename in models:
        path = folder / filename

        if not path.exists():
            raise FileNotFoundError(path)

        data = json.loads(
            path.read_text(encoding="utf-8")
        )

        rows.append({
            "Experiment": experiment,
            "Unseen Attack": attack,
            "Model": model,
            "Accuracy": data["accuracy"],
            "Precision": data["precision"],
            "Recall": data["recall"],
            "F1": data["f1"],
            "FPR": data["false_positive_rate"],
            "ROC-AUC": data.get("roc_auc"),
            "Average Precision": data.get(
                "average_precision"
            ),
            "Threshold": data["threshold"],
            "TP": data["true_positives"],
            "FP": data["false_positives"],
            "FN": data["false_negatives"],
            "TN": data["true_negatives"],
        })

with CSV.open(
    "w", newline="", encoding="utf-8"
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0].keys())
    )
    writer.writeheader()
    writer.writerows(rows)

lines = [
    "# AI Network Intrusion Detection",
    "## Unseen Attack Generalization Evaluation",
    "",
    "### Experimental methodology",
    "",
    "Two independent held-out-capture experiments "
    "were performed using CIC-IDS2017.",
    "",
    "- Experiment A: Botnet-Friday capture excluded "
    "from training and validation.",
    "- Experiment B: Portscan-Friday capture excluded "
    "from training and validation.",
    "- Binary classification: benign versus attack.",
    "- Training and validation used the remaining "
    "seven capture files.",
    "- Imputation and scaling were fitted on "
    "training data only.",
    "- Classification thresholds were selected "
    "using validation F1.",
    "- Held-out capture labels were used for "
    "final evaluation.",
    "",
    "### Results",
    "",
    "| Attack | Model | Accuracy | Precision | "
    "Recall | F1 | FPR | TP | FP | FN |",
    "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"
]

for r in rows:
    lines.append(
        f"| {r['Unseen Attack']} "
        f"| {r['Model']} "
        f"| {r['Accuracy']:.4f} "
        f"| {r['Precision']:.4f} "
        f"| {r['Recall']:.4f} "
        f"| {r['F1']:.4f} "
        f"| {r['FPR']:.4f} "
        f"| {r['TP']} "
        f"| {r['FP']} "
        f"| {r['FN']} |"
    )

lines.extend([
    "",
    "### Interpretation",
    "",
    "**Unseen Bot:** All three models achieved "
    "zero recall at their validation-selected "
    "thresholds. All 1,437 Bot attacks were missed.",
    "",
    "**Unseen PortScan:** CNN achieved the highest "
    "recall and F1, while MLP achieved the lowest "
    "false-positive rate.",
    "",
    "### Important limitations",
    "",
    "- The original random-split results and "
    "held-out-capture results are not directly "
    "controlled comparisons.",
    "- Each experiment holds out one capture, "
    "so attack novelty and capture-specific "
    "distribution shift cannot be separated.",
    "- The remaining training and validation "
    "records are randomly partitioned, rather "
    "than separated by capture.",
    "- Validation-selected thresholds optimize "
    "performance on known attack categories.",
    "- Held-out test thresholds must not be "
    "retuned using test labels.",
    "- These results do not establish real-world "
    "deployment performance.",
    "",
    "### Conclusion",
    "",
    "High random-split classification performance "
    "does not guarantee reliable detection of "
    "previously unseen attack categories.",
    "",
    "In these experiments, all three models failed "
    "to detect unseen Bot traffic at their "
    "validation-selected thresholds. CNN detected "
    "the greatest proportion of unseen PortScan "
    "attacks, but recall remained below 20%.",
    "",
    "Further evaluation should investigate "
    "capture-separated validation, feature "
    "distribution shifts, and anomaly detection.",
    ""
])

REPORT.write_text(
    "\n".join(lines),
    encoding="utf-8"
)

print("=" * 72)
print("STEP 60 COMPLETE")
print("=" * 72)
print("CSV:", CSV)
print("Markdown report:", REPORT)
print("\nRESULTS SUMMARY")

for r in rows:
    print(
        f"{r['Unseen Attack']:8s} | "
        f"{r['Model']:5s} | "
        f"Recall={r['Recall']:.4f} | "
        f"F1={r['F1']:.4f} | "
        f"FPR={r['FPR']:.4f}"
    )
