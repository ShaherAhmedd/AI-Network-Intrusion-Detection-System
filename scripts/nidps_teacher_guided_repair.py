"""Research-only NIDPS teacher-guided HGB experiment.

Uses fixed original MLP attack probabilities as a 40th input to a new tabular
student trained on original TRAIN and development-only benign lab sessions.
Does NOT touch live model, threshold, firewall, dashboard or production files.
Previously inspected TEST/raw subsets are retrospective only; NEVER select
hyperparameters on them or call this deployment-approved.
"""
from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import pandas as pd

from nidps_model_repair_challenger import (
    SEED, sha, die, metrics, original_scores, local_records, get_raw,
    SUBTYPES, norm,
)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--normal-pid', default='26620')
    ap.add_argument('--train-per-class', type=int, default=50000)
    ap.add_argument('--retrospective-test-per-class', type=int, default=10000)
    ap.add_argument('--raw-subtype-rows', type=int, default=3500)
    args = ap.parse_args()
    if min(args.train_per_class, args.retrospective_test_per_class, args.raw_subtype_rows) < 500:
        die('Requested rows below minimum 500')
    root = Path.cwd()
    if not (root / 'src/ciciot2023_inference.py').is_file():
        die('Run from the NIDPS project root')
    sys.path.insert(0, str(root / 'src'))
    import torch
    from sklearn.ensemble import HistGradientBoostingClassifier
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(4, torch.get_num_threads()))
    rng = np.random.default_rng(SEED + 71)
    inf = CICIoT2023Inference(project_dir=root, device='cpu')
    cols = list(inf.feature_columns)
    if len(cols) != 39:
        die('Expected exactly 39 features')
    t_old = float(inf.threshold)
    model_path = root / 'results/CICIoT2023/MLP/best_mlp.pt'
    before_hash = sha(model_path)
    proc = next((p for p in (root/'data/CICIoT2023/processed', root/'DATA/CICIoT2023/processed')
                 if (p/'X_train.npy').is_file()), None)
    if proc is None:
        die('Missing original processed CICIoT2023 train arrays')
    tr_x = np.load(proc/'X_train.npy', mmap_mode='r', allow_pickle=False)
    tr_y = np.load(proc/'y_train.npy', mmap_mode='r', allow_pickle=False).reshape(-1)
    te_x = np.load(proc/'X_test.npy', mmap_mode='r', allow_pickle=False)
    te_y = np.load(proc/'y_test.npy', mmap_mode='r', allow_pickle=False).reshape(-1)
    for x, y in ((tr_x, tr_y), (te_x, te_y)):
        if x.ndim != 2 or x.shape[1] != 39 or len(x) != len(y) or not set(np.unique(y)).issubset({0,1}):
            die('Invalid train/test feature-label contract')
    local_fit, local_guard, local_meta = local_records(root, cols, inf.scaler)

    fit_ids, guard_ids = [], []
    for c in (0, 1):
        ids = np.flatnonzero(tr_y == c)
        needed = args.train_per_class + 3000
        if len(ids) < needed:
            die(f'Not enough original train rows for class {c}: {len(ids)} < {needed}')
        draw = rng.choice(ids, size=needed, replace=False)
        fit_ids.append(draw[:args.train_per_class]); guard_ids.append(draw[args.train_per_class:])
    fit_ids = np.concatenate(fit_ids); guard_ids = np.concatenate(guard_ids)
    x_train = np.asarray(tr_x[fit_ids], dtype=np.float32)
    y_train = np.asarray(tr_y[fit_ids], dtype=np.int32)
    x_guard = np.asarray(tr_x[guard_ids], dtype=np.float32)
    y_guard = np.asarray(tr_y[guard_ids], dtype=np.int32)
    if not np.isfinite(x_train).all() or not np.isfinite(x_guard).all():
        die('Nonfinite original training data')

    print('NIDPS TEACHER-GUIDED TABULAR REPAIR | RESEARCH ONLY', flush=True)
    print('Architecture: 39 standardized features + FROZEN original MLP score -> HGB student', flush=True)
    print('Calculating teacher scores for train and session-disjoint local development...', flush=True)
    s_train = original_scores(inf.model, x_train)
    s_guard = original_scores(inf.model, x_guard)
    s_local_fit = original_scores(inf.model, local_fit)
    s_local_guard = original_scores(inf.model, local_guard)
    stack = lambda x, s: np.column_stack((x, np.asarray(s, dtype=np.float32))).astype(np.float32)
    x_fit = np.concatenate((stack(x_train, s_train), stack(local_fit, s_local_fit)))
    y_fit = np.concatenate((y_train, np.zeros(len(local_fit), dtype=np.int32)))
    weights = np.concatenate((np.ones(len(x_train)), np.full(len(local_fit), 30.0)))
    student = HistGradientBoostingClassifier(
        loss='log_loss', learning_rate=0.06, max_iter=160,
        max_leaf_nodes=15, min_samples_leaf=35,
        l2_regularization=15.0, early_stopping=False, random_state=SEED)
    student.fit(x_fit, y_fit, sample_weight=weights)
    guard_pred = student.predict_proba(stack(x_guard, s_guard))[:, 1]
    local_pred = student.predict_proba(stack(local_guard, s_local_guard))[:, 1]
    baseline_guard = metrics(y_guard, s_guard, t_old)
    eligible = []
    for t in np.arange(.05, .951, .01):
        gm = metrics(y_guard, guard_pred, float(t))
        local_fpr = float(np.mean(local_pred >= t))
        if (gm['attack_recall'] >= baseline_guard['attack_recall'] - .01
            and gm['benign_fpr'] <= baseline_guard['benign_fpr'] + .005):
            eligible.append((local_fpr, gm['benign_fpr'], -gm['attack_recall'], float(t)))
    if eligible:
        eligible.sort()
        _, _, _, threshold = eligible[0]
        status = 'PASS'
    else:
        # Reporting-only threshold; it is NOT a valid research candidate.
        threshold = .5
        status = 'FAIL'
    student_guard = metrics(y_guard, guard_pred, threshold)
    dev_fpr = float(np.mean(local_pred >= threshold))
    print(f'DEV GUARD: original_recall={baseline_guard["attack_recall"]:.2%} original_FPR={baseline_guard["benign_fpr"]:.2%}')
    print(f'STUDENT GUARD: recall={student_guard["attack_recall"]:.2%} FPR={student_guard["benign_fpr"]:.2%} local_dev_FPR={dev_fpr:.2%} threshold={threshold:.3f} guard={status}')

    # Now perform ONLY ONE retrospective report, with fixed model/threshold.
    ix = []
    for c in (0, 1):
        ids = np.flatnonzero(te_y == c)
        ix.append(rng.choice(ids, size=min(len(ids), args.retrospective_test_per_class), replace=False))
    ix = np.concatenate(ix)
    x_test = np.asarray(te_x[ix], dtype=np.float32)
    y_test = np.asarray(te_y[ix], dtype=np.int32)
    s_test = original_scores(inf.model, x_test)
    old_test = metrics(y_test, s_test, t_old)
    new_test = metrics(y_test, student.predict_proba(stack(x_test, s_test))[:,1], threshold)
    print(f'RETROSPECTIVE TEST: original FPR={old_test["benign_fpr"]:.2%} recall={old_test["attack_recall"]:.2%} | teacher-student FPR={new_test["benign_fpr"]:.2%} recall={new_test["attack_recall"]:.2%}')

    raw_dir = next((r for r in (root/'DATA/CICIoT2023/raw', root/'data/CICIoT2023/raw') if r.is_dir()), None)
    raw_results = {}
    if raw_dir is not None:
        raw_files = list(raw_dir.rglob('*.csv'))
        for typ, aliases in SUBTYPES.items():
            files = [f for f in raw_files if any(alias in norm(f.stem + ' ' + f.parent.name) for alias in aliases)]
            if not files:
                raw_results[typ] = {'status':'missing'}
                print(f'{typ}: raw file missing')
                continue
            f = sorted(files)[0]
            try:
                d = pd.read_csv(f, usecols=cols, nrows=args.raw_subtype_rows, low_memory=False)
                z_raw = d[cols].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64)
                z_raw = z_raw[np.isfinite(z_raw).all(axis=1)]
                if len(z_raw) == 0: raise ValueError('no finite rows')
                z = inf.scaler.transform(z_raw).astype(np.float32)
                so = original_scores(inf.model, z)
                sn = student.predict_proba(stack(z, so))[:,1]
                old_flag = so >= t_old
                new_flag = sn >= threshold
                old_recall = float(old_flag.mean())
                new_recall = float(new_flag.mean())
                raw_results[typ] = {
                    'status':'RETROSPECTIVE_NOT_UNTOUCHED', 'source':str(f), 'n':len(z),
                    'original_recall':old_recall, 'student_recall':new_recall,
                    'original_only_hits':int(np.sum(old_flag & ~new_flag)),
                    'student_only_hits':int(np.sum(new_flag & ~old_flag)),
                    'both_detected':int(np.sum(old_flag & new_flag)),
                    'both_missed':int(np.sum(~old_flag & ~new_flag)),
                }
                print(f'{typ}: Original={old_recall:.2%} Student={new_recall:.2%} original_only={raw_results[typ]["original_only_hits"]} student_only={raw_results[typ]["student_only_hits"]}')
            except (ValueError, KeyError, OSError) as exc:
                raw_results[typ] = {'status':'read_error', 'error':str(exc)[:200]}
                print(f'{typ}: unavailable ({exc})')

    source = root/f'outputs/ciciot_live_diagnostics/live_features_{args.normal_pid}.jsonl'
    observed_http = None
    if source.is_file():
        samples = []
        for line in source.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip(): continue
            item = json.loads(line)
            if isinstance(item.get('features'), dict): samples.append(item['features'])
        if samples:
            x_http = get_raw(pd.DataFrame(samples), cols, inf.scaler)
            s_http = original_scores(inf.model, x_http)
            p_http = student.predict_proba(stack(x_http, s_http))[:,1]
            observed_http = {
                'windows':len(samples), 'original_alerts':int(np.sum(s_http>=t_old)),
                'student_alerts':int(np.sum(p_http>=threshold)),
                'note':'previously_seen_HTTP; not fresh validation',
            }
            print(f'PREVIOUSLY SEEN HTTP: original={observed_http["original_alerts"]}/{len(samples)} student={observed_http["student_alerts"]}/{len(samples)} alerts')

    subtype_safe = all((v.get('status') == 'RETROSPECTIVE_NOT_UNTOUCHED'
        and v['student_recall'] >= v['original_recall'] - .02) for v in raw_results.values()) and len(raw_results)==len(SUBTYPES)
    retrospective_gate = bool(status=='PASS' and dev_fpr <= .20 and
        new_test['attack_recall'] >= old_test['attack_recall']-.01 and
        new_test['benign_fpr'] <= old_test['benign_fpr']+.005 and subtype_safe)
    out = root/'results/local_generalization/teacher_guided_repair'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True, exist_ok=False)
    report = {
        'approach':'frozen MLP teacher score + 39 original features -> HGB',
        'guard_status':status, 'train_guard_original':baseline_guard,
        'train_guard_student':student_guard, 'local_guard_fpr':dev_fpr,
        'selected_threshold_train_only':threshold,
        'retrospective_original':old_test, 'retrospective_student':new_test,
        'retrospective_subtypes':raw_results,
        'previously_seen_http':observed_http, 'retrospective_gate_passed':retrospective_gate,
        'deployment_approved':False, 'research_only':True,
        'feature_columns_39':cols, 'original_model_sha256':before_hash,
        'local_dev_meta':local_meta,
        'limitations':[
            'Teacher has already seen original TRAIN; its train/guard probabilities are not out-of-fold.',
            'Raw attack subtype CSV may overlap original TRAIN and TEST.',
            'Saved TEST, lab dev and local HTTP have been examined in earlier research; not independent.',
            'No proof of generalization on new live sessions or a full network.',
            'This is NOT a safe basis for automatic real firewall blocking.',
        ],
    }
    (out/'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    if sha(model_path) != before_hash:
        die('ORIGINAL CHECKPOINT HASH CHANGED; inspect project immediately')
    print('RETROSPECTIVE_GUARD_PASSED:', retrospective_gate)
    print('DEPLOYMENT_APPROVED: False | NO production modifications | DRY_RUN ONLY')
    print('REPORT:', out/'report.json')

if __name__=='__main__':
    main()
