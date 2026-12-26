"""NIDPS research-only MLP adaptation experiment; never changes deployed model or engine.

Development candidates are benign-only and all from one host pair/port. Results are
exploratory, not a validated deployment decision. The original model is always kept.
Run from NIDPS project root using its virtual environment.
"""
from __future__ import annotations
import copy
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

ROOT = Path.cwd()
SEED = 20261224
EPOCHS = 5
ORIGINAL_BENIGN = 12000
ORIGINAL_ATTACK = 12000
BATCH = 256
LR = 2e-5
LOCAL_SAMPLES_PER_EPOCH = 4096


def stop(message):
    raise SystemExit('ERROR: ' + message)


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def score(model, X, threshold, batch=8192):
    model.eval()
    out = []
    with torch.inference_mode():
        for i in range(0, len(X), batch):
            x = torch.as_tensor(X[i:i+batch], dtype=torch.float32)
            out.append(torch.sigmoid(model(x)).cpu().numpy().reshape(-1))
    p = np.concatenate(out).astype(np.float64)
    return p, p >= threshold


def safe_arrays(base, name):
    path = base / name
    if not path.exists():
        stop('Missing required array: ' + str(path))
    return np.load(path, mmap_mode='r', allow_pickle=False)


def main():
    if not (ROOT / 'src' / 'ciciot2023_inference.py').exists():
        stop('Run from D:\\AI INTRUSION SYSTEM project directory')
    sys.path.insert(0, str(ROOT / 'src'))
    from ciciot2023_inference import CICIoT2023Inference
    rng = np.random.default_rng(SEED)
    random.seed(SEED)
    torch.manual_seed(SEED)
    torch.set_num_threads(min(4, torch.get_num_threads()))
    inference = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    cols = list(inference.feature_columns)
    if len(cols) != 39:
        stop(f'Unexpected model features: {len(cols)}')
    threshold = float(inference.threshold)
    baseline = inference.model.cpu().eval()

    dev_root = ROOT / 'outputs' / 'local_benign_development'
    batches = sorted((p for p in dev_root.glob('batch_*') if (p / 'sessions.json').is_file() and
                      (p / 'benign_windows_development_candidate.csv').is_file()))
    if not batches:
        stop('No complete development batch found')
    batch_dir = batches[-1]
    manifests = json.loads((batch_dir/'sessions.json').read_text(encoding='utf-8'))
    dev = pd.read_csv(batch_dir/'benign_windows_development_candidate.csv')
    if dev.empty or len(manifests) < 4:
        stop('Need >= 4 development sessions, nonempty CSV')
    if not dev['split'].eq('development_candidate').all() or not dev['label'].eq('BENIGN').all():
        stop('Unsafe development labels or split; refusing training')
    ids = set(dev['session_id'].astype(str))
    if ids != {str(m['session_id']) for m in manifests}:
        stop('Session manifest/CSV disagreement')
    for m in manifests:
        sid = str(m['session_id'])
        p = Path(m['pcap'])
        if not p.is_file() or sha256(p) != m['pcap_sha256']:
            stop('PCAP missing or modified: ' + sid)
        rows = dev[dev.session_id.astype(str) == sid]
        if len(rows) != int(m['windows_of_10']) or not len(rows):
            stop('Window-count mismatch: ' + sid)
        if rows['pcap_sha256'].nunique() != 1 or rows['pcap_sha256'].iloc[0] != m['pcap_sha256']:
            stop('PCAP hash mismatch in CSV: ' + sid)
    if not set(cols).issubset(dev.columns):
        stop('Missing features from development CSV')
    X_local_raw = dev[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(X_local_raw).all():
        stop('Non-finite local development features')
    X_local = inference.scaler.transform(X_local_raw).astype(np.float32)
    if not np.isfinite(X_local).all():
        stop('Non-finite scaled local features')

    # All development-only sessions may be used in fitting. Previously evaluated
    # sessions are NEVER used for fitting or choosing hyperparameters.
    base = ROOT / 'data' / 'CICIoT2023' / 'processed'
    Xtr = safe_arrays(base, 'X_train.npy')
    ytr = np.asarray(safe_arrays(base, 'y_train.npy')).reshape(-1)
    Xte = safe_arrays(base, 'X_test.npy')
    yte = np.asarray(safe_arrays(base, 'y_test.npy')).reshape(-1)
    if Xtr.ndim != 2 or Xtr.shape[1] != len(cols) or len(Xtr) != len(ytr):
        stop('Unexpected train array dimensions')
    if Xte.ndim != 2 or Xte.shape[1] != len(cols) or len(Xte) != len(yte):
        stop('Unexpected test array dimensions')
    if not set(np.unique(ytr)).issubset({0, 1}) or not set(np.unique(yte)).issubset({0, 1}):
        stop('Labels must be binary 0/1')
    inds_b = np.flatnonzero(ytr == 0)
    inds_a = np.flatnonzero(ytr == 1)
    if len(inds_b) < ORIGINAL_BENIGN or len(inds_a) < ORIGINAL_ATTACK:
        stop('Insufficient original training samples')
    selected = np.concatenate([
        rng.choice(inds_b, ORIGINAL_BENIGN, replace=False),
        rng.choice(inds_a, ORIGINAL_ATTACK, replace=False),
    ])
    rng.shuffle(selected)
    X_original = np.asarray(Xtr[selected], dtype=np.float32)
    y_original = ytr[selected].astype(np.float32)
    if not np.isfinite(X_original).all():
        stop('Non-finite original training features')

    candidate = copy.deepcopy(baseline)
    optimizer = torch.optim.AdamW(candidate.parameters(), lr=LR, weight_decay=1e-4)
    history = []
    for epoch in range(1, EPOCHS + 1):
        candidate.train()
        local_idx = rng.choice(len(X_local), LOCAL_SAMPLES_PER_EPOCH, replace=True)
        X = np.concatenate([X_original, X_local[local_idx]], axis=0)
        y = np.concatenate([y_original, np.zeros(len(local_idx), dtype=np.float32)])
        permutation = rng.permutation(len(y))
        total = 0.0
        for inds in np.array_split(permutation, max(1, int(np.ceil(len(y)/BATCH)))):
            xb = torch.from_numpy(X[inds]); yb = torch.from_numpy(y[inds])
            optimizer.zero_grad(set_to_none=True)
            loss = F.binary_cross_entropy_with_logits(candidate(xb), yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(candidate.parameters(), 2.0)
            optimizer.step()
            total += loss.item() * len(inds)
        history.append({'epoch': epoch, 'training_loss': total/len(y)})
        print(f'Epoch {epoch}/{EPOCHS} | training loss={total/len(y):.6f}', flush=True)

    p_base_dev, b_dev = score(baseline, X_local, threshold)
    p_new_dev, n_dev = score(candidate, X_local, threshold)
    # Test values are retrospective diagnostics only; earlier model development
    # has already examined the held-out domain, so not an untouched final test.
    # To cap memory use, sample 20k of each label from the original test partition.
    test_indices = []
    for label in (0, 1):
        indices = np.flatnonzero(yte == label)
        if not len(indices):
            stop(f'Missing original test label {label}')
        test_indices.append(rng.choice(indices, min(20000, len(indices)), replace=False))
    test_idx = np.concatenate(test_indices)
    Xtest = np.asarray(Xte[test_idx], dtype=np.float32)
    yt = yte[test_idx].astype(int)
    if not np.isfinite(Xtest).all():
        stop('Non-finite test inputs')
    p_old, flag_old = score(baseline, Xtest, threshold)
    p_new, flag_new = score(candidate, Xtest, threshold)

    # Previously observed lab eval sessions: descriptive only, never use to choose
    # hyperparameters or certify candidate model.
    eval_root = ROOT / 'outputs' / 'local_benign_sessions'
    eval_batches = sorted(p for p in eval_root.glob('batch_*') if (p/'benign_windows_evaluation_only.csv').exists())
    local_eval = None
    if eval_batches:
        eval_data = pd.read_csv(eval_batches[-1]/'benign_windows_evaluation_only.csv')
        if len(eval_data) and eval_data['split'].eq('evaluation_only').all() and eval_data['label'].eq('BENIGN').all():
            e = eval_data[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
            if np.isfinite(e).all():
                e = inference.scaler.transform(e).astype(np.float32)
                _, eb = score(baseline,e,threshold)
                _, en = score(candidate,e,threshold)
                local_eval={'windows':len(e),'original_false_alert_fraction':float(eb.mean()),
                            'candidate_false_alert_fraction':float(en.mean()),
                            'not_independent':'These previously evaluated sessions were used to diagnose the model and are NOT an untouched final test.'}

    def stats(flag):
        b=(yt==0); a=(yt==1)
        return {'benign_false_alert_fraction':float(flag[b].mean()),
                'attack_recall':float(flag[a].mean()),
                'benign_windows':int(b.sum()),'attack_windows':int(a.sum())}

    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output=ROOT/'results'/'local_generalization'/'research_candidates'/stamp
    output.mkdir(parents=True, exist_ok=False)
    checkpoint=output/'candidate_mlp_research_only.pt'
    torch.save({'model_state_dict': candidate.state_dict(), 'feature_columns': cols,
                'base_model_sha256': sha256(ROOT/'results'/'CICIoT2023'/'MLP'/'best_mlp.pt'),
                'development_batch': batch_dir.name,'research_only':True,
                'DO_NOT_DEPLOY':True},checkpoint)
    report={'timestamp_utc':datetime.now(timezone.utc).isoformat(),
            'seed':SEED,'development_batch':str(batch_dir),'development_sessions':len(manifests),
            'development_windows':len(dev),'original_training_samples':len(y_original),
            'oversampled_local_examples_per_epoch':LOCAL_SAMPLES_PER_EPOCH,
            'epochs':EPOCHS,'lr':LR,'threshold_unchanged':threshold,
            'original_test_retro':{'original':stats(flag_old),'candidate':stats(flag_new)},
            'local_development':{'windows':len(dev),'original_false_alert_fraction':float(b_dev.mean()),
                                 'candidate_false_alert_fraction':float(n_dev.mean()),
                                 'not_independent':'Training development data, not a generalization estimate.'},
            'previous_lab_eval_descriptive':local_eval,
            'training_history':history,
            'limitations':['Only six sessions; same hosts/port; scripted benign, no locally labelled attacks.',
                           'Oversampling can overfit; distribution remains unlike production.',
                           'Old heldout domain and prior lab eval were already inspected during research.',
                           'New untouched BENIGN and ATTACK sessions and source-domain evaluation required for any deployment decision.',
                           'Candidate was NOT registered with NIDPS, dashboard, model selector or prevention.'],
            'safety':'DRY_RUN ONLY; LAB HTTP ISOLATION remains present in live engine.'}
    (output/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('\n========== RESEARCH CANDIDATE (NOT DEPLOYED) ==========')
    print('Candidate:',checkpoint)
    print('Original domain retrospective sample:')
    print('  BEFORE:', stats(flag_old))
    print('  AFTER: ', stats(flag_new))
    print('Development benign windows:',len(dev), 'False alert fraction original/candidate:',
          f'{b_dev.mean():.1%}', '/', f'{n_dev.mean():.1%}')
    if local_eval:
        print('PREVIOUSLY OBSERVED lab eval fraction original/candidate:',
              f'{local_eval["original_false_alert_fraction"]:.1%}', '/',f'{local_eval["candidate_false_alert_fraction"]:.1%}',
              '(NOT independent)')
    print('Report:',output/'report.json')
    print('WARNING: No adoption decision. New independent BENIGN + ATTACK sessions required.')
    print('NO MODEL REPLACEMENT, NO ENGINE/FIREWALL CHANGES. DRY_RUN ONLY.')

if __name__=='__main__':
    main()
