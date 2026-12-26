"""Passive, research-only shadow scoring of CICIoT2023 diagnostic windows.

Does NOT run capture, edit NIDPS engine, or issue firewall commands.
Live mode ignores pre-existing diagnostics; replay mode explicitly reads saved data.
Run from the NIDPS project root using its .venv Python.
"""
from __future__ import annotations
import argparse
import copy
import csv
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def load_models(root: Path):
    sys.path.insert(0, str(root / 'src'))
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    inference = CICIoT2023Inference(project_dir=root, device='cpu')
    features = list(inference.feature_columns)
    if len(features) != 39:
        raise RuntimeError('Expected exactly 39 CICIoT2023 features')
    original_checkpoint = root / 'results/CICIoT2023/MLP/best_mlp.pt'
    candidates = sorted((root / 'results/local_generalization/research_candidates').glob('*/candidate_mlp_research_only.pt'))
    if not candidates:
        raise RuntimeError('Missing research V1 checkpoint')
    candidate_checkpoint = candidates[-1]
    metadata = torch.load(candidate_checkpoint, map_location='cpu', weights_only=True)
    if metadata.get('research_only') is not True or metadata.get('DO_NOT_DEPLOY') is not True:
        raise RuntimeError('V1 checkpoint has no research-only safety flags')
    if metadata.get('base_model_sha256') != sha256(original_checkpoint):
        raise RuntimeError('V1 base checkpoint hash mismatch')
    if list(metadata.get('feature_columns', [])) != features:
        raise RuntimeError('Feature order mismatch')
    original = inference.model.cpu().eval()
    candidate = copy.deepcopy(original)
    candidate.load_state_dict(metadata['model_state_dict'], strict=True)
    candidate.eval()
    return inference, original, candidate, features, original_checkpoint, candidate_checkpoint


def score(record, source, index, inference, original, candidate, cols):
    raw = record.get('features')
    if not isinstance(raw, dict) or set(raw) != set(cols):
        raise ValueError(f'{source.name}#{index}: missing or unexpected features')
    df = pd.DataFrame([raw], columns=cols)
    x = df.apply(pd.to_numeric, errors='raise').to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(x).all():
        raise ValueError(f'{source.name}#{index}: nonfinite features')
    x = inference.scaler.transform(x).astype(np.float32)
    tensor = torch.from_numpy(x)
    with torch.inference_mode():
        po = float(torch.sigmoid(original(tensor).reshape(-1))[0])
        pv = float(torch.sigmoid(candidate(tensor).reshape(-1))[0])
    t = float(inference.threshold)
    return {
        'observed_utc': datetime.now(timezone.utc).isoformat(),
        'diagnostic_file': source.name,
        'window_number': index,
        'original_probability': f'{po:.9f}',
        'v1_probability': f'{pv:.9f}',
        'original_label': 'ATTACK' if po >= t else 'BENIGN',
        'v1_label': 'ATTACK' if pv >= t else 'BENIGN',
        'disagreement': int((po >= t) != (pv >= t)),
        'ground_truth': 'UNKNOWN',
    }


def jsonl_records(path: Path, offset: int):
    # In watch mode read only complete, newly appended lines; no mutation of source files.
    with path.open('rb') as stream:
        stream.seek(offset)
        payload = stream.read()
    complete = payload.rfind(b'\n')
    if complete < 0:
        return [], offset
    new_offset = offset + complete + 1
    text = payload[:complete + 1].decode('utf-8-sig')
    out = []
    for line in text.splitlines():
        if line.strip():
            obj = json.loads(line)
            if isinstance(obj, dict) and isinstance(obj.get('features'), dict):
                out.append(obj)
    return out, new_offset


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--watch-seconds', type=int, default=180, help='Only new windows from now onward; default 180 s')
    mode.add_argument('--replay-newest', action='store_true', help='Explicitly score the newest SAVED diagnostic file')
    args = ap.parse_args()
    if args.watch_seconds is not None and not 1 <= args.watch_seconds <= 3600:
        ap.error('--watch-seconds must be between 1 and 3600')
    root = Path.cwd()
    if not (root / 'src/ciciot2023_inference.py').is_file():
        ap.error('Run from D:\\AI INTRUSION SYSTEM project directory')
    folder = root / 'outputs/ciciot_live_diagnostics'
    if not folder.is_dir():
        ap.error('Diagnostic folder not found')
    inference, original, candidate, cols, orig_ck, v1_ck = load_models(root)
    output = root / 'results/local_generalization/shadow_watch' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output.mkdir(parents=True, exist_ok=False)
    report = output / 'shadow_scores.csv'
    fields = ['observed_utc','diagnostic_file','window_number','original_probability','v1_probability',
              'original_label','v1_label','disagreement','ground_truth']
    (output / 'manifest.json').write_text(json.dumps({
        'research_only': True, 'read_only_input': True, 'ground_truth': 'UNKNOWN',
        'threshold': float(inference.threshold), 'original_sha256': sha256(orig_ck),
        'v1_sha256': sha256(v1_ck), 'mode': 'replay-newest' if args.replay_newest else 'watch-only-new',
        'caveat': 'Live MLP lab filter currently limited to host-pair TCP/8765; NOT a full-network evaluation',
    }, indent=2), encoding='utf-8')
    count = 0
    disagreements = 0
    with report.open('w', newline='', encoding='utf-8') as sink:
        writer = csv.DictWriter(sink, fieldnames=fields)
        writer.writeheader()
        if args.replay_newest:
            files = sorted(folder.glob('live_features_*.jsonl'), key=lambda p: p.stat().st_mtime)
            if not files:
                ap.error('No previously saved diagnostics')
            path = files[-1]
            print('REPLAYING OLD WINDOW(S), NOT A NEW LIVE SESSION:', path.name, flush=True)
            data = path.read_text(encoding='utf-8-sig').replace('}\\n{', '}\n{')
            records = [json.loads(line) for line in data.splitlines() if line.strip()]
            for index, record in enumerate(records, 1):
                if not isinstance(record, dict) or not isinstance(record.get('features'), dict):
                    continue
                row = score(record, path, index, inference, original, candidate, cols)
                writer.writerow(row)
                count += 1
                disagreements += row['disagreement']
                print(f"#{count}: Original={row['original_probability']} {row['original_label']} | V1={row['v1_probability']} {row['v1_label']}")
        else:
            # Existing files are ignored entirely, even if they are updated after start.
            prior = set(folder.glob('live_features_*.jsonl'))
            print('SHADOW WATCH STARTED. Only files created after NOW are evaluated.', flush=True)
            print('Start a NEW dashboard monitoring session, DRY_RUN only.', flush=True)
            offsets = {}
            counters = {}
            deadline = time.monotonic() + args.watch_seconds
            try:
                while time.monotonic() < deadline:
                    for path in folder.glob('live_features_*.jsonl'):
                        if path in prior:
                            continue
                        try:
                            length = path.stat().st_size
                            if length < offsets.get(path, 0):
                                raise RuntimeError(f'Unexpected file truncate: {path.name}')
                            records, pos = jsonl_records(path, offsets.get(path, 0))
                            offsets[path] = pos
                        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                            print(f'Warning reading {path.name}: {exc}', flush=True)
                            continue
                        for rec in records:
                            counters[path] = counters.get(path, 0) + 1
                            row = score(rec, path, counters[path], inference, original, candidate, cols)
                            writer.writerow(row)
                            sink.flush()
                            count += 1
                            disagreements += row['disagreement']
                            print(f"#{count} {path.name}: Original={row['original_probability']} {row['original_label']} | V1={row['v1_probability']} {row['v1_label']}", flush=True)
                    time.sleep(1)
            except KeyboardInterrupt:
                print('Shadow watch interrupted by user. Scores retained.', flush=True)
    print(f'WINDOWS={count} DISAGREEMENTS={disagreements} REPORT={report}')
    print('Research only. No ground truth, no engine/model/firewall modifications. DRY_RUN ONLY.')


if __name__ == '__main__':
    main()
