"""Research-only, isolated lab PortScan evaluation of original and fine-tuned NIDPS MLP.

Run from D:\\AI INTRUSION SYSTEM using the project's .venv.
Only targets 192.168.56.1 TCP ports 8800..8899 from existing Ubuntu Target.
No firewall writes, detection-engine changes, training, or model deployment.
Capture may include packet headers; keep PCAPs local. DRY_RUN ONLY.
"""
from __future__ import annotations
import copy
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
HOST = "192.168.56.1"
TARGET = "192.168.56.101"
IFACE = "Ethernet 2"
KEY = Path.home() / ".ssh" / "nidps_lab_ed25519"
# All targets are local lab host ports, no external hosts / privileged services.
PROFILES = [
    {"name": "scan_8800_8859", "start": 8800, "count": 60, "delay": 0.08},
    {"name": "scan_8840_8899", "start": 8840, "count": 60, "delay": 0.17},
    {"name": "scan_8810_8889", "start": 8810, "count": 80, "delay": 0.04},
]


def fail(msg):
    raise SystemExit("ERROR: " + msg)


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def ssh(args, *, script=None, timeout=20):
    cmd = ["ssh", "-T", "-i", str(KEY), "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
           f"idsuser@{TARGET}", *args]
    return subprocess.run(cmd, input=script, text=True, capture_output=True, timeout=timeout)


def attack_code(profile):
    # Only a limited set of TCP connection attempts against the authorized lab host.
    return f'''import socket, time, json
host={HOST!r}; start={profile["start"]}; count={profile["count"]}; delay={profile["delay"]}
completed=0; successes=0; failures=0
for port in range(start, start+count):
    s=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.4)
    try:
        if s.connect_ex((host, port))==0: successes+=1
        else: failures+=1
        completed+=1
    finally:
        s.close()
    time.sleep(delay)
print('NIDPS_SCAN_REPORT='+json.dumps(dict(completed=completed,successes=successes,failures=failures)))
'''


def load_models():
    sys.path.insert(0, str(ROOT / "src"))
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    inference = CICIoT2023Inference(project_dir=ROOT, device="cpu")
    columns = list(inference.feature_columns)
    if len(columns) != 39:
        fail("39-feature contract mismatch")
    candidates = sorted((ROOT / "results/local_generalization/research_candidates").glob(
        "*/candidate_mlp_research_only.pt"))
    if not candidates:
        fail("Candidate checkpoint missing")
    source = ROOT / "results/CICIoT2023/MLP/best_mlp.pt"
    checkpoint = candidates[-1]
    data = torch.load(checkpoint, map_location="cpu", weights_only=True)
    if not isinstance(data, dict) or data.get("research_only") is not True or data.get("DO_NOT_DEPLOY") is not True:
        fail("Candidate research-only flags invalid")
    if data.get("base_model_sha256") != sha256(source):
        fail("Base checkpoint hash mismatch")
    if list(data.get("feature_columns", [])) != columns:
        fail("Feature ordering mismatch")
    old = inference.model.cpu().eval()
    candidate = copy.deepcopy(old)
    candidate.load_state_dict(data["model_state_dict"], strict=True)
    candidate.eval()
    return inference, extract_ciciot2023_live_features, old, candidate, checkpoint


def predict(model, X, threshold):
    with torch.inference_mode():
        logits = model(torch.from_numpy(X.astype(np.float32, copy=False))).reshape(-1)
        scores = torch.sigmoid(logits).cpu().numpy()
    return scores, scores >= threshold


def main():
    print("NIDPS FRESH LOCAL PORTSCAN CHECK — RESEARCH ONLY")
    print("Authorised, isolated lab host only. No training/firewall/engine changes. DRY_RUN.")
    if not (ROOT / "src/ciciot2023_inference.py").is_file():
        fail("Run from NIDPS project root")
    if not KEY.is_file():
        fail("Missing SSH key")
    from scapy.all import AsyncSniffer, wrpcap
    torch.set_num_threads(min(4, torch.get_num_threads()))
    inference, extract, old, candidate, checkpoint = load_models()
    remote = ssh(["true"], timeout=18)
    if remote.returncode:
        fail("Ubuntu SSH preflight failed: " + remote.stderr[-350:])
    out = ROOT / "results/local_generalization/fresh_local_attack" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out.mkdir(parents=True, exist_ok=False)
    rows, manifests = [], []
    for profile in PROFILES:
        name = profile["name"]
        print(f"\n=== {name} ===", flush=True)
        # Local lab host-to-target TCP only; excludes SSH management packet stream.
        sniffer = AsyncSniffer(iface=IFACE, filter=f"tcp and host {HOST} and host {TARGET} and portrange 8800-8899", store=True)
        sniffer.start()
        try:
            time.sleep(0.8)
            result = ssh(["python3", "-"], script=attack_code(profile), timeout=90)
            time.sleep(1)
        finally:
            packets = list(sniffer.stop())
        if result.returncode:
            fail(f"Remote scan failed: {result.stderr[-600:]}")
        output = [line.split("=", 1)[1] for line in result.stdout.splitlines() if line.startswith("NIDPS_SCAN_REPORT=")]
        if len(output) != 1:
            fail("Missing or ambiguous remote scan confirmation")
        remote_info = json.loads(output[0])
        if remote_info.get("completed") != profile["count"]:
            fail("Incomplete scan, cannot label as complete")
        if len(packets) < 10:
            fail(f"Not enough captured packets for {name}: {len(packets)}")
        pcap = out / f"{name}.pcap"
        wrpcap(str(pcap), packets)
        windows = len(packets) // 10
        print(f"Port attempts={remote_info['completed']} | Captured={len(packets)} | Windows={windows}")
        manifests.append({"profile": profile, "label": "ATTACK", "attack_type": "TCP_PORT_SCAN",
                          "label_basis": "Deliberate sequential connection attempts against many local lab TCP ports",
                          "session_id": name, "pcap": str(pcap), "pcap_sha256": sha256(pcap),
                          "captured_packets": len(packets), "windows": windows,
                          "ssh_report": remote_info, "split": "evaluation_only"})
        for ix in range(windows):
            ten = packets[ix * 10:(ix + 1) * 10]
            prev = None if ix == 0 else float(packets[ix * 10 - 1].time)
            features = extract(ten, previous_packet_timestamp=prev)
            rows.append({"session_id": name, "window_index": ix + 1, **features})
    df = pd.DataFrame(rows)
    features = df[inference.feature_columns].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(features).all():
        fail("Non-finite features")
    X = inference.scaler.transform(features).astype(np.float32)
    if not np.isfinite(X).all():
        fail("Non-finite scaled features")
    threshold = float(inference.threshold)
    p0, flag0 = predict(old, X, threshold)
    p1, flag1 = predict(candidate, X, threshold)
    results = df[["session_id", "window_index"]].copy()
    results["label"] = "ATTACK"
    results["original_p_attack"] = p0
    results["candidate_p_attack"] = p1
    results["original_detected"] = flag0
    results["candidate_detected"] = flag1
    results.to_csv(out / "attack_window_scores.csv", index=False)
    print("\n========== LOCAL PORTSCAN DETECTION ==========")
    session_scores = []
    for m in manifests:
        part = results[results.session_id == m["session_id"]]
        a, b = int(part.original_detected.sum()), int(part.candidate_detected.sum())
        session_scores.append({"session_id": m["session_id"], "windows": len(part),
                               "original_detected": a, "candidate_detected": b,
                               "original_any_alert": bool(a), "candidate_any_alert": bool(b)})
        print(f"{m['session_id']}: original {a}/{len(part)} | candidate {b}/{len(part)} windows flagged")
    print(f"TOTAL: original {int(flag0.sum())}/{len(df)} ({flag0.mean():.1%}), candidate {int(flag1.sum())}/{len(df)} ({flag1.mean():.1%})")
    report = {"type": "research_only_local_portscan", "checkpoint": str(checkpoint), "threshold": threshold,
              "sessions": manifests, "session_scores": session_scores,
              "original_window_detection_fraction": float(flag0.mean()),
              "candidate_window_detection_fraction": float(flag1.mean()),
              "warnings": ["Only local, controlled TCP connect PortScan, not a representative attack benchmark.",
                           "Windows are correlated within each session; window-level recall is not an independent population estimate.",
                           "This offline replay does not validate the restricted live engine's port-8765-only filter.",
                           "Fresh evaluation results must not subsequently be reused as an untouched holdout for model tuning."],
              "safety": "DRY_RUN ONLY; DO NOT DEPLOY"}
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("REPORT:", out / "report.json")
    print("NO TRAINING, FIREWALL, ENGINE, OR MODEL MODIFICATIONS. RESEARCH ONLY.")


if __name__ == "__main__":
    main()
