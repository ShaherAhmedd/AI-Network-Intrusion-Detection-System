from pathlib import Path
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)

ROOT = Path("experiments/deep_learning/unseen_attacks")

schema = json.loads(
    Path("models/feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)

features = schema["feature_names"]

for experiment in ["unseen_bot", "unseen_portscan"]:

    folder = ROOT / experiment

    print("\n" + "=" * 70)
    print("STEP 57:", experiment.upper())
    print("=" * 70)

    model = joblib.load(folder / "hgb_model.joblib")
    scaler = joblib.load(folder / "scaler.joblib")

    X_scaled = np.load(
        folder / "X_test.npy",
        mmap_mode="r"
    )

    y = np.load(folder / "y_test.npy")

    X = pd.DataFrame(
        scaler.inverse_transform(X_scaled),
        columns=features
    )

    probabilities = model.predict_proba(X)[:, 1]

    benign = probabilities[y == 0]
    attacks = probabilities[y == 1]

    print("\nPROBABILITY DISTRIBUTION")

    for name, values in [
        ("Benign", benign),
        ("Unseen attacks", attacks)
    ]:
        print(f"\n{name}:")
        print("Count:", len(values))
        print("Minimum:", f"{values.min():.8f}")
        print("Median:", f"{np.median(values):.8f}")
        print("95th percentile:", f"{np.percentile(values, 95):.8f}")
        print("99th percentile:", f"{np.percentile(values, 99):.8f}")
        print("Maximum:", f"{values.max():.8f}")

    roc_auc = roc_auc_score(y, probabilities)
    pr_auc = average_precision_score(y, probabilities)

    print("\nTHRESHOLD-INDEPENDENT METRICS")
    print("ROC-AUC:", f"{roc_auc:.6f}")
    print("Average precision:", f"{pr_auc:.6f}")
    print("Attack prevalence:", f"{np.mean(y):.6f}")

    print("\nEXPLORATORY THRESHOLD ANALYSIS")
    print(
        f"{'Threshold':>12} "
        f"{'Recall':>12} "
        f"{'FPR':>12} "
        f"{'TP':>10} "
        f"{'FP':>10}"
    )

    threshold_results = []

    for threshold in [
        0.50,
        0.30,
        0.10,
        0.05,
        0.01,
        0.001
    ]:
        predicted = (
            probabilities >= threshold
        ).astype(np.int8)

        tn, fp, fn, tp = confusion_matrix(
            y,
            predicted,
            labels=[0, 1]
        ).ravel()

        recall = tp / (tp + fn)
        fpr = fp / (fp + tn)

        print(
            f"{threshold:12.3f} "
            f"{recall:12.6f} "
            f"{fpr:12.6f} "
            f"{tp:10,d} "
            f"{fp:10,d}"
        )

        threshold_results.append({
            "threshold": threshold,
            "recall": float(recall),
            "fpr": float(fpr),
            "tp": int(tp),
            "fp": int(fp)
        })

    results = {
        "experiment": experiment,
        "roc_auc": float(roc_auc),
        "average_precision": float(pr_auc),
        "attack_prevalence": float(np.mean(y)),
        "benign_median_probability": float(np.median(benign)),
        "attack_median_probability": float(np.median(attacks)),
        "threshold_analysis": threshold_results
    }

    output = folder / "hgb_diagnostic.json"

    output.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8"
    )

    print("\nSaved:", output)

print("\n" + "=" * 70)
print("STEP 57 COMPLETE")
print("Existing models and datasets unchanged.")
print("=" * 70)
