"""Read-only, session-grouped baseline scoring for existing known-normal CICIoT2023 lab windows.

Run from NIDPS project root with its .venv:
    python scripts/evaluate_nidps_local_inventory.py
Does NOT perform model fitting, network capture or changes to model/engine/firewall.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))
from ciciot2023_inference import CICIoT2023Inference

SOURCE = ROOT / "results/local_generalization/inventory/benign_windows_evaluation_only.csv"
OUT = ROOT / "results/local_generalization/baseline"


def main():
    if not SOURCE.is_file():
        raise SystemExit(f"Inventory missing: {SOURCE}\nRun prepare_nidps_local_dataset.py first.")

    data = pd.read_csv(SOURCE)
    if data.empty:
        raise SystemExit("No windows in inventory; no scoring performed.")
    required_metadata = {"session_id", "pcap_sha256", "window_index", "label", "split"}
    missing = required_metadata - set(data.columns)
    if missing:
        raise SystemExit(f"Inventory lacks required fields: {sorted(missing)}")
    if not data.label.eq("BENIGN").all() or not data.split.eq("evaluation_only").all():
        raise SystemExit("Inventory contains non-BENIGN or non-evaluation-only rows; refusing to score as known-normal")

    model = CICIoT2023Inference(project_dir=ROOT, device="cpu")
    feature_names = list(model.feature_columns)
    if len(feature_names) != 39:
        raise SystemExit(f"Expected 39 features, got {len(feature_names)}")
    missing_features = set(feature_names) - set(data.columns)
    if missing_features:
        raise SystemExit(f"Missing features: {sorted(missing_features)}")

    x = data[feature_names].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(x).all():
        raise SystemExit("Found non-finite or missing feature values; refusing to silently impute")
    scaled = model.scaler.transform(x).astype(np.float32)
    if not np.isfinite(scaled).all():
        raise SystemExit("Scaler produced non-finite values")
    with torch.inference_mode():
        tensor = torch.from_numpy(scaled).to(model.device)
        raw = model.model(tensor).reshape(-1)
        probabilities = torch.sigmoid(raw).cpu().numpy().astype(np.float64)
    threshold = float(model.threshold)
    predicted_attack = probabilities >= threshold

    records = data[["session_id", "pcap_sha256", "window_index", "label", "split"]].copy()
    records["attack_probability"] = probabilities
    records["prediction"] = np.where(predicted_attack, "ATTACK", "BENIGN")
    session_data = []
    for session_id, group in records.groupby("session_id", sort=True):
        digest_count = int(group.pcap_sha256.nunique())
        n = len(group)
        attacks = int(group.prediction.eq("ATTACK").sum())
        session_data.append({
            "session_id": str(session_id),
            "distinct_capture_hashes": digest_count,
            "windows": n,
            "false_positive_windows": attacks,
            "window_false_positive_fraction": attacks / n,
            "any_alert_in_session": bool(attacks),
            "median_attack_probability": float(group.attack_probability.median()),
            "min_attack_probability": float(group.attack_probability.min()),
            "max_attack_probability": float(group.attack_probability.max()),
        })

    OUT.mkdir(parents=True, exist_ok=True)
    records.to_csv(OUT / "window_scores.csv", index=False)
    pd.DataFrame(session_data).to_csv(OUT / "session_scores.csv", index=False)
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": str(SOURCE.relative_to(ROOT)),
        "threshold": threshold,
        "known_normal_sessions": len(session_data),
        "known_normal_windows": len(records),
        "false_positive_windows": int(predicted_attack.sum()),
        "window_false_positive_fraction": float(predicted_attack.mean()),
        "sessions_with_any_false_positive": sum(int(s["any_alert_in_session"]) for s in session_data),
        "cautions": [
            "These two captures contain nearly identical scripted HTTP traffic, not diverse independent benign sessions.",
            "Window-level samples are correlated within each session; do not claim a general population false-positive rate.",
            "Never train/tune on these evaluation-only captures if preserving them as evaluation data.",
            "Experimental MLP remains LAB-ONLY (TCP port 8765) and DRY_RUN; no real blocking.",
        ],
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("========== LOCAL BENIGN BASELINE (READ-ONLY) ==========")
    print(f"Model threshold: {threshold:.9f}")
    print(f"Known-normal captures: {len(session_data)}")
    print(f"Known-normal windows: {len(records)}")
    print(f"False-positive windows: {int(predicted_attack.sum())}/{len(records)} ({predicted_attack.mean():.1%})")
    print(f"Sessions with at least one alert: {summary['sessions_with_any_false_positive']}/{len(session_data)}")
    for s in session_data:
        print(f"  {s['session_id']}: false positives {s['false_positive_windows']}/{s['windows']}, median P(attack)={s['median_attack_probability']:.6f}")
    print("Outputs:")
    for filename in ("window_scores.csv", "session_scores.csv", "summary.json"):
        print(" ", OUT / filename)
    print("CAUTION: Same scripted traffic in just two sessions; NOT an independent generalization estimate.")
    print("NO TRAINING. NO NEW TRAFFIC. NO MODEL, ENGINE OR FIREWALL CHANGES. DRY_RUN ONLY.")


if __name__ == "__main__":
    main()
