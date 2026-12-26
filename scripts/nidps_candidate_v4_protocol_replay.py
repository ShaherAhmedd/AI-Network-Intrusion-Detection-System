"""Research-only V4: HTTPS=0 benign replay with session-separated development selection.

Never changes deployed model, scaler, threshold, dashboard, engine, firewall or dataset.
All local sessions have already influenced research; holdout here is DEVELOPMENT
validation, NOT an untouched independent test. Research artifact only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

ROOT = Path.cwd()
SEED = 20261225
EPOCHS = 4
LR = 1.2e-5
BATCH = 256
TRAIN_BENIGN = 16000
TRAIN_ATTACK = 20000
GUARD_BENIGN = 4000
GUARD_ATTACK = 4000
LOCAL_DRAWS = 4500
TEACHER_WEIGHTS = [0.65, 0.55, 0.45, 0.35]
MAX_TRAIN_GUARD_RECALL_DROP_PP = 0.5
MAX_TRAIN_GUARD_FPR_INCREASE_PP = 0.5


def fail(msg: str) -> None:
    raise SystemExit('ERROR: ' + msg)


def checksum(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def scores(model, arr: np.ndarray, threshold: float) -> dict:
    model.eval()
    chunks = []
    with torch.inference_mode():
        for start in range(0, len(arr), 4096):
            t = torch.as_tensor(np.asarray(arr[start:start+4096], dtype=np.float32))
            chunks.append(torch.sigmoid(model(t)).flatten().numpy())
    probs = np.concatenate(chunks)
    return {'positive_fraction': float(np.mean(probs >= threshold)),
            'median_probability': float(np.median(probs)), 'count': int(len(probs))}


def main() -> None:
    if not (ROOT/'src/ciciot2023_inference.py').is_file():
        fail('Run from the project root: D:\\AI INTRUSION SYSTEM')
    sys.path.insert(0, str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(4, torch.get_num_threads()))
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    inf = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    cols = list(inf.feature_columns)
    if len(cols) != 39:
        fail('Expected 39 feature columns')
    threshold = float(inf.threshold)
    source_model = ROOT/'results/CICIoT2023/MLP/best_mlp.pt'
    source_hash_before = checksum(source_model)

    teacher = inf.model.cpu().eval()
    for p in teacher.parameters():
        p.requires_grad_(False)
    student = copy.deepcopy(teacher)
    for p in student.parameters():
        p.requires_grad_(True)
    if not any(p.requires_grad for p in student.parameters()):
        fail('Student has no trainable parameters')

    dev_root = ROOT/'outputs/local_benign_development'
    batches = sorted(p for p in dev_root.glob('batch_*') if
                     (p/'sessions.json').is_file() and
                     (p/'benign_windows_development_candidate.csv').is_file())
    if not batches:
        fail('Missing development candidate batch')
    batch = batches[-1]
    manifests = json.loads((batch/'sessions.json').read_text(encoding='utf-8'))
    df = pd.read_csv(batch/'benign_windows_development_candidate.csv')
    if len(manifests) < 5 or df.empty:
        fail('Need at least five development sessions')
    if not df['split'].eq('development_candidate').all() or not df['label'].eq('BENIGN').all():
        fail('Invalid local split/labels')
    identifiers = sorted(str(m['session_id']) for m in manifests)
    if len(set(identifiers)) != len(identifiers) or set(df.session_id.astype(str)) != set(identifiers):
        fail('Session IDs disagree')
    for entry in manifests:
        p = Path(entry['pcap'])
        if not p.is_file() or checksum(p) != entry['pcap_sha256']:
            fail('PCAP missing or changed: '+str(p))
        subset = df[df.session_id.astype(str) == str(entry['session_id'])]
        if len(subset) != int(entry['windows_of_10']):
            fail('Window count mismatch: '+str(p))
        if subset['pcap_sha256'].nunique() != 1 or subset['pcap_sha256'].iloc[0] != entry['pcap_sha256']:
            fail('Feature/PCAP checksum mismatch: '+str(p))
    if not set(cols).issubset(df.columns):
        fail('Missing columns in development CSV')
    # Deterministic session-level separation; never split windows from one session.
    shuffled = rng.permutation(identifiers)
    guard_ids = set(str(x) for x in shuffled[-2:])
    fit_ids = set(identifiers) - guard_ids
    local_raw = df[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64, copy=True)
    if not np.isfinite(local_raw).all():
        fail('Non-finite local features')
    local_scaled = inf.scaler.transform(local_raw).astype(np.float32)
    local_fit = local_scaled[df.session_id.astype(str).isin(fit_ids).to_numpy()]
    local_guard = local_scaled[df.session_id.astype(str).isin(guard_ids).to_numpy()]
    if not len(local_fit) or not len(local_guard) or not np.isfinite(local_scaled).all():
        fail('Empty or invalid local split')

    processed = ROOT/'data/CICIoT2023/processed'
    Xtr = np.load(processed/'X_train.npy', mmap_mode='r', allow_pickle=False)
    ytr = np.load(processed/'y_train.npy', mmap_mode='r', allow_pickle=False).reshape(-1)
    if Xtr.ndim != 2 or Xtr.shape[1] != len(cols) or len(Xtr) != len(ytr):
        fail('Invalid original TRAIN arrays')
    if not set(np.unique(ytr)).issubset({0, 1}):
        fail('Invalid original TRAIN labels')
    bi = np.flatnonzero(ytr == 0)
    ai = np.flatnonzero(ytr == 1)
    if len(bi) < TRAIN_BENIGN + GUARD_BENIGN or len(ai) < TRAIN_ATTACK + GUARD_ATTACK:
        fail('Insufficient TRAIN rows for disjoint train/guard')
    # Use only original TRAIN features to oversample underrepresented HTTPS=0 benign
    # without touching an evaluation or external raw CSV sample.
    https_ix = cols.index('HTTPS')
    # Scaler was trained on raw features; inverse HTTPS scaling reconstructs 0/1.
    raw_https = np.asarray(Xtr[bi, https_ix], dtype=np.float64) * float(inf.scaler.scale_[https_ix]) + float(inf.scaler.mean_[https_ix])
    if not np.isfinite(raw_https).all():
        fail('Nonfinite reconstructed HTTPS from original train data')
    zero_ix = bi[np.isclose(raw_https, 0.0, atol=1e-4)]
    if len(zero_ix) < 1000:
        fail(f'Insufficient HTTPS=0 original train benign samples: {len(zero_ix)}')
    # Reserve the guard *first* and draw both regular and targeted replay from
    # remaining TRAIN rows; guard must not overlap fit/replay.
    sb_guard = rng.choice(bi, GUARD_BENIGN, replace=False)
    fit_bi = np.setdiff1d(bi, sb_guard, assume_unique=True)
    if len(fit_bi) < TRAIN_BENIGN:
        fail('Not enough original TRAIN benign after guard separation')
    sb_fit = rng.choice(fit_bi, TRAIN_BENIGN, replace=False)
    fit_zero = np.intersect1d(zero_ix, fit_bi, assume_unique=True)
    # Targeted replay 4,000 HTTPS=0 samples per epoch, independent of held-out guard.
    if len(fit_zero) < 100:
        fail('Not enough train-only HTTPS=0 benign examples')
    targeted_zero = np.asarray(Xtr[fit_zero], dtype=np.float32)
    if not np.isfinite(targeted_zero).all():
        fail('Nonfinite targeted HTTPS=0 benign replay')
    sb = np.concatenate([sb_fit, sb_guard])
    sa = rng.choice(ai, TRAIN_ATTACK + GUARD_ATTACK, replace=False)
    tridx = np.concatenate([sb[:TRAIN_BENIGN], sa[:TRAIN_ATTACK]])
    gbidx = sb[TRAIN_BENIGN:]
    gaidx = sa[TRAIN_ATTACK:]
    Xbase = np.asarray(Xtr[tridx], dtype=np.float32)
    ybase = np.asarray(ytr[tridx], dtype=np.float32)
    Xguard_b = np.asarray(Xtr[gbidx], dtype=np.float32)
    Xguard_a = np.asarray(Xtr[gaidx], dtype=np.float32)
    for arr in (Xbase, Xguard_b, Xguard_a):
        if not np.isfinite(arr).all():
            fail('Non-finite original TRAIN arrays')

    guard_https_raw = Xguard_b[:,https_ix].astype(np.float64) * float(inf.scaler.scale_[https_ix]) + float(inf.scaler.mean_[https_ix])
    guard_zero = Xguard_b[np.isclose(guard_https_raw,0.0,atol=1e-4)]
    guard_nonzero = Xguard_b[~np.isclose(guard_https_raw,0.0,atol=1e-4)]
    if len(guard_zero) < 100 or len(guard_nonzero) < 100:
        fail('HTTPS-stratified benign train guard too small')
    base_guard = {'https0_benign':scores(teacher,guard_zero,threshold),
                  'https_nonzero_benign':scores(teacher,guard_nonzero,threshold),
                  'benign': scores(teacher,Xguard_b,threshold),
                  'attack': scores(teacher,Xguard_a,threshold),
                  'local': scores(teacher,local_guard,threshold)}
    optimizer = torch.optim.AdamW(student.parameters(), lr=LR, weight_decay=1e-4)
    history = []
    best = None
    print('NIDPS CANDIDATE V4 — TRAIN-ONLY HTTPS=0 BENIGN REPLAY')
    print('NO deployment or independent test claims. DRY_RUN ONLY.')
    print('Local fit sessions:',sorted(fit_ids))
    print('Local development-guard sessions:',sorted(guard_ids))
    print('Local fit windows:',len(local_fit),'local guard windows:',len(local_guard))
    for epoch in range(EPOCHS):
        targeted_ix = rng.choice(len(targeted_zero), 4000, replace=(len(targeted_zero) < 4000))
        targeted = targeted_zero[targeted_ix]
        local_idx = rng.choice(len(local_fit), LOCAL_DRAWS, replace=True)
        X = np.concatenate([Xbase,targeted,local_fit[local_idx]],axis=0)
        y = np.concatenate([ybase,np.zeros(len(targeted)+len(local_idx),dtype=np.float32)])
        original_mask = np.concatenate([np.ones(len(Xbase),dtype=np.float32),
                                        np.ones(len(targeted),dtype=np.float32),
                                        np.zeros(len(local_idx),dtype=np.float32)])
        permutation = rng.permutation(len(y))
        student.train()
        total_loss = 0.0
        for ix in np.array_split(permutation, math.ceil(len(y)/BATCH)):
            xb = torch.from_numpy(X[ix]); yb = torch.from_numpy(y[ix])
            mask = torch.from_numpy(original_mask[ix])
            with torch.no_grad():
                teacher_prob = torch.sigmoid(teacher(xb)).reshape(-1)
            logits = student(xb).reshape(-1)
            cls = F.binary_cross_entropy_with_logits(logits, yb)
            distill = F.binary_cross_entropy_with_logits(logits, teacher_prob, reduction='none')
            anchor = (distill*mask).sum()/mask.sum().clamp_min(1)
            loss = cls + TEACHER_WEIGHTS[epoch]*anchor
            optimizer.zero_grad(set_to_none=True)
            if not loss.requires_grad:
                fail('Student loss has no gradient')
            loss.backward()
            torch.nn.utils.clip_grad_norm_(student.parameters(),2.0)
            optimizer.step()
            total_loss += float(loss.item())*len(ix)
        checked = {'local': scores(student,local_guard,threshold),
                   'https0_benign':scores(student,guard_zero,threshold),
                   'https_nonzero_benign':scores(student,guard_nonzero,threshold),
                   'benign': scores(student,Xguard_b,threshold),
                   'attack': scores(student,Xguard_a,threshold)}
        fpr = checked['benign']['positive_fraction']
        recall = checked['attack']['positive_fraction']
        recall_drop = (base_guard['attack']['positive_fraction']-recall)*100
        fpr_increase = (fpr-base_guard['benign']['positive_fraction'])*100
        https0_fpr_increase = (checked['https0_benign']['positive_fraction'] - base_guard['https0_benign']['positive_fraction'])*100
        https_nonzero_fpr_increase = (checked['https_nonzero_benign']['positive_fraction'] - base_guard['https_nonzero_benign']['positive_fraction'])*100
        local_improvement = checked['local']['positive_fraction'] < base_guard['local']['positive_fraction']
        eligible = (local_improvement and recall_drop <= MAX_TRAIN_GUARD_RECALL_DROP_PP and
                    fpr_increase <= MAX_TRAIN_GUARD_FPR_INCREASE_PP and
                    https0_fpr_increase <= MAX_TRAIN_GUARD_FPR_INCREASE_PP and
                    https_nonzero_fpr_increase <= MAX_TRAIN_GUARD_FPR_INCREASE_PP)
        row = {'epoch': epoch+1,'loss':total_loss/len(y),
               'teacher_weight':TEACHER_WEIGHTS[epoch],
               'local_guard_false_alert_fraction':checked['local']['positive_fraction'],
               'train_guard_benign_fpr':fpr,'train_guard_attack_recall':recall,
               'attack_recall_drop_pp':recall_drop,'benign_fpr_increase_pp':fpr_increase,
               'https0_fpr_increase_pp':https0_fpr_increase,
               'https_nonzero_fpr_increase_pp':https_nonzero_fpr_increase,
               'meets_research_guards':eligible}
        history.append(row)
        print(f'Epoch {epoch+1}/{EPOCHS} loss={row["loss"]:.5f} '
              f'local_dev_FPR={row["local_guard_false_alert_fraction"]:.1%} '
              f'train_guard_attack_recall={recall:.1%} guard_eligible={eligible}',flush=True)
        # Development-only selection, never evaluate previously inspected TEST during fitting.
        if eligible and (best is None or
                         row['local_guard_false_alert_fraction'] < best['metrics']['local_guard_false_alert_fraction']):
            best = {'epoch':epoch+1,'metrics':row,'state':copy.deepcopy(student.state_dict())}

    output = ROOT/'results/local_generalization/research_candidates'/(
        'candidate_v4_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    output.mkdir(parents=True,exist_ok=False)
    report = {'research_only':True,'do_not_deploy':True,'seed':SEED,
              'original_model_sha256':source_hash_before,
              'development_batch':str(batch),
              'local_fit_sessions':sorted(fit_ids),'local_dev_guard_sessions':sorted(guard_ids),
              'local_fit_windows':len(local_fit),'local_guard_windows':len(local_guard),
              'original_train_fit_rows':len(Xbase),
              'original_train_https0_replay_rows_per_epoch':4000,
              'original_train_https0_available_rows':len(fit_zero),
              'original_train_guard_benign_rows':len(Xguard_b),
              'original_train_guard_attack_rows':len(Xguard_a),
              'baseline_guard':base_guard,'epoch_history':history,
              'selected_epoch':None if best is None else best['epoch'],
              'threshold_unchanged':threshold,
              'limitations':['Local six-session development batch has influenced previous research; not independent.',
                             'Original TRAIN guard is not an independent dataset; no subtype labels.',
                             'HTTPS=0 benign replay from TRAIN only may not generalize to other protocols.',
                             'Previous TEST and prior local evaluation were not used in fitting or model selection.',
                             'The lab shares one host pair and port; no full-network generalization evidence.',
                             'Research-only; DRY_RUN; lab HTTP isolation remains in live engine.']}
    if best is not None:
        path = output/'candidate_v4_research_only.pt'
        torch.save({'model_state_dict':best['state'],'feature_columns':cols,
                    'base_model_sha256':source_hash_before,'development_batch':batch.name,
                    'selected_epoch':best['epoch'],'research_only':True,'DO_NOT_DEPLOY':True},path)
        report['candidate_checkpoint'] = str(path)
        print('RESEARCH CANDIDATE SAVED:',path)
        print('Selected development epoch:',best['epoch'])
    else:
        report['candidate_checkpoint']=None
        print('NO CANDIDATE PASSED TRAIN-GUARD LIMITS. None saved.')
    if checksum(source_model) != source_hash_before:
        fail('Original model hash changed unexpectedly')
    (output/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',output/'report.json')
    print('No TEST set read. Original checkpoint, live system and firewall unchanged.')
    print('NO DEPLOYMENT. DRY_RUN ONLY.')

if __name__ == '__main__':
    main()
