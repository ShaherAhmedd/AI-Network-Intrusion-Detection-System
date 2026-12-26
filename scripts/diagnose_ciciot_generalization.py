"""Read-only diagnostic for CICIoT2023 MLP lab false-positive investigation.

Usage (from NIDPS project root):
  python scripts/diagnose_ciciot_generalization.py
Does not modify engine, model, firewall, threshold, or datasets. No network activity.
"""
from __future__ import annotations

import json
import math
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from scapy.all import rdpcap

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))
from ciciot2023_inference import CICIoT2023Inference
from ciciot2023_live_features import extract_ciciot2023_live_features

REPORT_DIR = ROOT / "results" / "attack_coverage" / "ciciot_generalization_diagnostic"
BENIGN_CSV = ROOT / "DATA" / "CICIoT2023" / "raw" / "Benign" / "BenignTraffic.pcap.csv"
PROC = ROOT / "DATA" / "CICIoT2023" / "processed"
EQ = ROOT / "outputs" / "ciciot_equivalence"
MAX_BENIGN_RAW = 20000
MAX_HELDOUT_BENIGN = 20000
MAX_HELDOUT_ATTACK = 20000


def probability_from_scaled(engine, arr, batch_size=4096):
    """Model consumes ALREADY standardized data; do not scale it again."""
    result = []
    for start in range(0, len(arr), batch_size):
        b = np.array(arr[start:start + batch_size], dtype=np.float32, copy=True)
        if not np.isfinite(b).all():
            raise ValueError("Non-finite scaled test inputs; refusing to score")
        with torch.inference_mode():
            raw = engine.model(torch.from_numpy(b).to(engine.device)).reshape(-1)
            result.append(torch.sigmoid(raw).cpu().numpy().astype(np.float64))
    return np.concatenate(result) if result else np.array([], dtype=np.float64)


def standardize(engine, dataframe):
    cols = engine.feature_columns
    if set(cols) - set(dataframe.columns):
        raise ValueError("Missing required feature columns")
    x = dataframe.loc[:, cols].to_numpy(dtype=np.float64, copy=True)
    x[~np.isfinite(x)] = np.nan
    row, col = np.where(np.isnan(x))
    if len(row):
        x[row, col] = engine.scaler.mean_[col]
    scaled = engine.scaler.transform(x).astype(np.float32)
    if not np.isfinite(scaled).all():
        raise ValueError("Non-finite standardized input")
    return scaled


def summarise(name, probabilities, threshold):
    return {
        "group": name,
        "n": int(len(probabilities)),
        "attack_rate": float(np.mean(probabilities >= threshold)) if len(probabilities) else None,
        "prob_median": float(np.median(probabilities)) if len(probabilities) else None,
        "prob_p95": float(np.quantile(probabilities, .95)) if len(probabilities) else None,
        "prob_max": float(np.max(probabilities)) if len(probabilities) else None,
    }


def load_last_saved_window():
    candidates = sorted(EQ.glob("*/first_10_packets.pcap"), reverse=True)
    for pcap in candidates:
        official = pcap.with_name("official_10.csv")
        if official.is_file():
            return pcap, official
    raise FileNotFoundError("No saved 10-packet PCAP with official_10.csv was found")


def main():
    engine = CICIoT2023Inference(project_dir=ROOT, device="cpu")
    names = engine.feature_columns
    if len(names) != 39:
        raise ValueError(f"Expected 39 features, found {len(names)}")
    pcap, official_path = load_last_saved_window()
    packets = list(rdpcap(str(pcap)))
    if len(packets) != 10:
        raise ValueError(f"Saved comparison PCAP has {len(packets)} packets; expected exactly 10")
    live = extract_ciciot2023_live_features(packets)
    official = pd.read_csv(official_path)
    if len(official) != 1:
        raise ValueError("Expected one official feature row")
    live_df = pd.DataFrame([live]).reindex(columns=names)
    off_df = official.reindex(columns=names)
    v1 = live_df.iloc[0].to_numpy(dtype=float)
    v2 = off_df.iloc[0].to_numpy(dtype=float)
    matched = np.isclose(v1, v2, rtol=1e-5, atol=1e-5, equal_nan=True)
    p_live = float(probability_from_scaled(engine, standardize(engine, live_df))[0])
    p_off = float(probability_from_scaled(engine, standardize(engine, off_df))[0])

    print("========== CICIoT2023 GENERALIZATION DIAGNOSTIC ==========")
    print("SAVED PCAP:", pcap)
    print("39-feature equivalence:", int(matched.sum()), "/", len(matched))
    print("Official P(attack):", f"{p_off:.9f}")
    print("Live     P(attack):", f"{p_live:.9f}")
    print("Threshold:", engine.threshold)

    if not BENIGN_CSV.is_file():
        raise FileNotFoundError(f"Missing original benign CSV: {BENIGN_CSV}")
    reference = pd.read_csv(BENIGN_CSV, usecols=names, nrows=MAX_BENIGN_RAW, low_memory=False)
    reference = reference.apply(pd.to_numeric, errors="coerce")
    reference = reference.replace([np.inf, -np.inf], np.nan)
    n_complete = int(reference.notna().all(axis=1).sum())
    ref_prob = probability_from_scaled(engine, standardize(engine, reference))
    groups = [summarise("raw_benign_csv_first_20000", ref_prob, engine.threshold)]
    print("\nBENIGN RAW CSV (first", len(reference), "rows; complete", n_complete, ")")
    print("Predicted attack fraction:", f"{groups[0]['attack_rate']:.4%}")
    print("Median P(attack):", f"{groups[0]['prob_median']:.6f}")

    # Compare actual lab vector against the benign reference distribution in original units.
    q01 = reference.quantile(.01)
    q50 = reference.median()
    q99 = reference.quantile(.99)
    s_mean = np.asarray(engine.scaler.mean_, dtype=np.float64)
    s_scale = np.asarray(engine.scaler.scale_, dtype=np.float64)
    feature_rows = []
    for idx, name in enumerate(names):
        val = float(live[name])
        lo, mid, hi = float(q01[name]), float(q50[name]), float(q99[name])
        outside = bool(np.isfinite(lo) and np.isfinite(hi) and (val < lo or val > hi))
        z = float((val - s_mean[idx]) / s_scale[idx]) if s_scale[idx] else np.nan
        feature_rows.append({
            "feature": name,
            "lab_value": val,
            "benign_p01": lo,
            "benign_median": mid,
            "benign_p99": hi,
            "outside_benign_1_99_percentile": outside,
            "train_scaler_z": z,
            "abs_train_scaler_z": abs(z),
        })
    features = pd.DataFrame(feature_rows).sort_values("abs_train_scaler_z", ascending=False)
    print("\nLAB WINDOW vs RAW BENIGN FEATURE DISTRIBUTION")
    print("Features outside 1st–99th benign percentiles:", int(features["outside_benign_1_99_percentile"].sum()), "/39")
    print(features[["feature", "lab_value", "benign_median", "outside_benign_1_99_percentile", "train_scaler_z"]].head(15).to_string(index=False))

    # Held-out X_test.npy is already scaled according to the project training pipeline.
    # We intentionally do not transform it again. Label convention 0=Benign, 1=Attack.
    xfile, yfile = PROC / "X_test.npy", PROC / "y_test.npy"
    if xfile.is_file() and yfile.is_file():
        X = np.load(xfile, mmap_mode="r", allow_pickle=False)
        y = np.load(yfile, mmap_mode="r", allow_pickle=False)
        if X.ndim != 2 or X.shape[1] != len(names) or y.ndim != 1 or len(y) != len(X):
            print("WARNING: Held-out test arrays have inconsistent shapes; skipped")
        else:
            for label, limit, title in [(0, MAX_HELDOUT_BENIGN, "heldout_benign"), (1, MAX_HELDOUT_ATTACK, "heldout_attack")]:
                indices = np.flatnonzero(y == label)
                if len(indices):
                    # Deterministic, evenly spaced sample from the held-out split.
                    indices = indices[np.linspace(0, len(indices) - 1, min(len(indices), limit), dtype=int)]
                    ps = probability_from_scaled(engine, X[indices])
                    groups.append(summarise(title, ps, engine.threshold))
            print("\nHELD-OUT TEST SUBSETS (pre-scaled inputs)")
            for group in groups[1:]:
                print(f"{group['group']}: n={group['n']}, fraction predicted ATTACK={group['attack_rate']:.4%}, median P(attack)={group['prob_median']:.6f}")
            print("CAUTION: Held-out samples share the original dataset domain; they are not independent live-lab validation.")
    else:
        print("\nHELD-OUT ARRAYS UNAVAILABLE: skipped X_test.npy/y_test.npy analysis")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    feature_path = REPORT_DIR / "lab_vs_benign_features.csv"
    summary_path = REPORT_DIR / "score_summary.csv"
    features.to_csv(feature_path, index=False)
    pd.DataFrame(groups).to_csv(summary_path, index=False)
    metadata = {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "pcap": str(pcap), "official": str(official_path),
        "feature_match_count": int(matched.sum()), "feature_count": 39,
        "official_attack_probability": p_off,
        "live_attack_probability": p_live,
        "threshold": float(engine.threshold),
        "reference_raw_benign_rows": int(len(reference)),
        "limits": {"raw_benign_first_rows": MAX_BENIGN_RAW, "heldout_per_class": MAX_HELDOUT_BENIGN},
        "caution": "One saved window and dataset-domain reference do not establish production or live traffic accuracy.",
    }
    (REPORT_DIR / "methodology.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print("\nSAVED REPORTS:")
    print(" ", feature_path)
    print(" ", summary_path)
    print(" ", REPORT_DIR / "methodology.json")
    print("NO LIVE ENGINE, DATASET, THRESHOLD, MODEL OR FIREWALL MODIFICATIONS.")
    print("EXPERIMENTAL PREVENTION MUST REMAIN DRY_RUN.")


if __name__ == "__main__":
    main()
