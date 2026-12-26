"""Research-only candidate v2: anchor adaptation to the original teacher on CICIoT2023 training rows.

No deployed checkpoint, dashboard, capture, firewall, threshold, or dataset changes.
Only TRAIN split is used for gradient updates. Previously examined TEST and local
sessions are retrospective diagnostics, never an independent acceptance test.
Run from NIDPS project root using its .venv Python.
"""
from __future__ import annotations
import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

ROOT = Path.cwd()
SEED = 20261224
EPOCHS = 3
LR = 8e-6
ORIGINAL_BENIGN = 12000
ORIGINAL_ATTACK = 24000
LOCAL_PER_EPOCH = 1800
BATCH_SIZE = 256
TEACHER_WEIGHT = 1.0


def fail(msg):
    raise SystemExit('ERROR: ' + msg)


def filehash(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for data in iter(lambda: f.read(1024 * 1024), b''):
            h.update(data)
    return h.hexdigest()


def calculate(model, X, threshold):
    model.eval()
    pieces = []
    with torch.inference_mode():
        for i in range(0, len(X), 8192):
            p = torch.sigmoid(model(torch.from_numpy(np.asarray(X[i:i+8192], dtype=np.float32))))
            pieces.append(p.cpu().numpy().reshape(-1))
    p = np.concatenate(pieces)
    return p, p >= threshold


def main():
    if not (ROOT / 'src/ciciot2023_inference.py').is_file():
        fail('Run inside D:\\AI INTRUSION SYSTEM')
    sys.path.insert(0, str(ROOT / 'src'))
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(4, torch.get_num_threads()))
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    inf = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    cols = list(inf.feature_columns)
    if len(cols) != 39: fail('Expected exactly 39 model features')
    threshold = float(inf.threshold)
    teacher = inf.model.cpu().eval()
    for p in teacher.parameters(): p.requires_grad_(False)
    candidate = copy.deepcopy(teacher).train()
    # deepcopy preserves the frozen teacher parameters; explicitly unfreeze the student.
    for parameter in candidate.parameters():
        parameter.requires_grad_(True)
    if not any(parameter.requires_grad for parameter in candidate.parameters()):
        fail("Candidate has no trainable parameters")

    root = ROOT / 'outputs/local_benign_development'
    batches = sorted(p for p in root.glob('batch_*') if (p/'sessions.json').is_file() and (p/'benign_windows_development_candidate.csv').is_file())
    if not batches: fail('Development-only session batch missing')
    batch = batches[-1]
    dev = pd.read_csv(batch/'benign_windows_development_candidate.csv')
    manifests = json.loads((batch/'sessions.json').read_text(encoding='utf-8'))
    if len(manifests) < 4 or len(dev) == 0: fail('Insufficient development sessions')
    if not dev['split'].eq('development_candidate').all() or not dev['label'].eq('BENIGN').all():
        fail('Development labels or split invalid')
    if set(dev.session_id.astype(str)) != {str(m['session_id']) for m in manifests}:
        fail('Manifest/session mismatch')
    for m in manifests:
        p = Path(m['pcap'])
        if not p.is_file() or filehash(p) != m['pcap_sha256']:
            fail('PCAP missing or hash mismatch: '+str(p))
        rows = dev[dev.session_id.astype(str) == str(m['session_id'])]
        if len(rows) != int(m['windows_of_10']) or rows['pcap_sha256'].nunique() != 1 or rows['pcap_sha256'].iloc[0] != m['pcap_sha256']:
            fail('Development row integrity mismatch')
    if not set(cols).issubset(dev.columns): fail('Feature columns missing')
    xlocal_raw = dev[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(xlocal_raw).all(): fail('Non-finite local features')
    Xlocal = inf.scaler.transform(xlocal_raw).astype(np.float32)
    if not np.isfinite(Xlocal).all(): fail('Non-finite transformed development features')

    processed = ROOT/'data/CICIoT2023/processed'
    Xtr = np.load(processed/'X_train.npy', mmap_mode='r', allow_pickle=False)
    ytr = np.load(processed/'y_train.npy', mmap_mode='r', allow_pickle=False).reshape(-1)
    Xte = np.load(processed/'X_test.npy', mmap_mode='r', allow_pickle=False)
    yte = np.load(processed/'y_test.npy', mmap_mode='r', allow_pickle=False).reshape(-1)
    if Xtr.ndim != 2 or Xtr.shape[1] != 39 or Xte.ndim != 2 or Xte.shape[1] != 39 or len(Xtr) != len(ytr) or len(Xte) != len(yte):
        fail('Train/test dimensions invalid')
    if not set(np.unique(ytr)).issubset({0,1}) or not set(np.unique(yte)).issubset({0,1}):
        fail('Expected 0/1 labels')
    bidx = np.flatnonzero(ytr == 0)
    aidx = np.flatnonzero(ytr == 1)
    if len(bidx) < ORIGINAL_BENIGN or len(aidx) < ORIGINAL_ATTACK:
        fail('Not enough original TRAIN samples')
    idx = np.concatenate((rng.choice(bidx, ORIGINAL_BENIGN, replace=False), rng.choice(aidx, ORIGINAL_ATTACK, replace=False)))
    Xbase = np.asarray(Xtr[idx], dtype=np.float32)
    ybase = ytr[idx].astype(np.float32)
    if not np.isfinite(Xbase).all(): fail('Non-finite original TRAIN samples')

    optimizer = torch.optim.AdamW(candidate.parameters(), lr=LR, weight_decay=1e-4)
    print('NIDPS CANDIDATE V2 — TRAIN ONLY + TEACHER REPLAY; RESEARCH ONLY', flush=True)
    print('Teacher anchor uses original TRAIN data only. Previous TEST/domain evaluations remain retrospective.', flush=True)
    history = []
    for epoch in range(1, EPOCHS+1):
        choice = rng.choice(len(Xlocal), LOCAL_PER_EPOCH, replace=True)
        X = np.concatenate((Xbase, Xlocal[choice]))
        y = np.concatenate((ybase, np.zeros(len(choice), dtype=np.float32)))
        is_original = np.concatenate((np.ones(len(Xbase), dtype=np.float32), np.zeros(len(choice), dtype=np.float32)))
        order = rng.permutation(len(X))
        candidate.train()
        total = 0.0
        for ix in np.array_split(order, max(1, int(np.ceil(len(order)/BATCH_SIZE)))):
            xb = torch.from_numpy(X[ix]); yb = torch.from_numpy(y[ix]); original_mask = torch.from_numpy(is_original[ix])
            with torch.no_grad():
                teacher_prob = torch.sigmoid(teacher(xb)).reshape(-1)
            logits = candidate(xb).reshape(-1)
            classification_loss = F.binary_cross_entropy_with_logits(logits, yb)
            # Soft teacher labels on original TRAIN distribution; limits forgetting without test leakage.
            anchor_per_example = F.binary_cross_entropy_with_logits(logits, teacher_prob, reduction='none')
            anchor_loss = (anchor_per_example*original_mask).sum() / original_mask.sum().clamp_min(1)
            loss = classification_loss + TEACHER_WEIGHT*anchor_loss
            optimizer.zero_grad(set_to_none=True)
            if not loss.requires_grad:
                fail("Loss is detached: candidate gradient graph missing")
            loss.backward()
            torch.nn.utils.clip_grad_norm_(candidate.parameters(), 2.0)
            optimizer.step()
            total += float(loss.item())*len(ix)
        print(f'Epoch {epoch}/{EPOCHS} | weighted loss={total/len(order):.6f}', flush=True)
        history.append({'epoch':epoch, 'loss':total/len(order)})

    def subset(scores, labels):
        return {'n':int(len(labels)), 'positive_fraction':float(np.mean(scores))}
    oldlocal, flag_old_local = calculate(teacher, Xlocal, threshold)
    newlocal, flag_new_local = calculate(candidate, Xlocal, threshold)
    # Retrospective old-domain comparison; no gradient or checkpoint selection based on these rows.
    retro = {}
    for k, label in [('benign',0),('attack',1)]:
        indices = np.flatnonzero(yte == label)
        chosen = rng.choice(indices, min(len(indices),20000), replace=False)
        Xt = np.asarray(Xte[chosen],dtype=np.float32)
        if not np.isfinite(Xt).all(): fail('Nonfinite retrospective TEST values')
        _, o = calculate(teacher,Xt,threshold)
        _, n = calculate(candidate,Xt,threshold)
        retro[k]={'n':len(Xt),'original_positive_fraction':float(o.mean()),'candidate_positive_fraction':float(n.mean())}

    output = ROOT/'results/local_generalization/research_candidates'/('candidate_v2_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    output.mkdir(parents=True, exist_ok=False)
    ckpt = output/'candidate_v2_research_only.pt'
    torch.save({'model_state_dict':candidate.state_dict(),'feature_columns':cols,'base_model_sha256':filehash(ROOT/'results/CICIoT2023/MLP/best_mlp.pt'), 'research_only':True,'DO_NOT_DEPLOY':True,'development_batch':batch.name},ckpt)
    report={'candidate':str(ckpt),'threshold_unchanged':threshold,'seed':SEED,'epochs':EPOCHS,'lr':LR,'original_train_benign':ORIGINAL_BENIGN,'original_train_attack':ORIGINAL_ATTACK,'local_draws_per_epoch':LOCAL_PER_EPOCH,'teacher_anchor_weight':TEACHER_WEIGHT,'development_batch':str(batch), 'training_history':history,'development_fpr':{'original':float(flag_old_local.mean()),'candidate_v2':float(flag_new_local.mean()),'NOT_INDEPENDENT':True},'retrospective_test':retro,'limitations':['No attack subtype in binary train labels; PortScan and DNS Spoofing still need class-specific regression checks.','No independent test acceptance decision can be made from previously examined splits.', 'Local development covers only one host pair/port.', 'Not deployed; live engine remains in lab isolation.']}
    (output/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('\n========== CANDIDATE V2 (NOT DEPLOYED) ==========')
    print('Development BENIGN false alert original -> v2:',f'{flag_old_local.mean():.2%}', '->',f'{flag_new_local.mean():.2%}','(TRAINING DATA)')
    for k,v in retro.items():
        print('Retrospective',k, 'positive fraction original -> v2:',f'{v["original_positive_fraction"]:.2%}', '->',f'{v["candidate_positive_fraction"]:.2%}')
    print('Checkpoint:',ckpt)
    print('Report:',output/'report.json')
    print('NEXT: run PortScan/DNS subtype regression on v2 before considering any further research.')
    print('NO DEPLOYMENT, LIVE MODEL, ENGINE OR FIREWALL CHANGES. DRY_RUN ONLY.')

if __name__ == '__main__':
    main()
