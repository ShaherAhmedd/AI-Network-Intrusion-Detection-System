"""One-shot research experiment: recover attacks missed by original MLP WITHOUT teacher-score stacking.

Original teacher scores weight hard ATTACK training examples only. Student sees 39
features, never the teacher score. Fits on saved original TRAIN and lab BENIGN
DEVELOPMENT sessions. Selects threshold on TRAIN-only holdout and lab development
holdout. Previously inspected TEST/raw subtype files are retrospective checks only.
Never deploys, changes no production model/threshold/capture/firewall code.
"""
from __future__ import annotations
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--normal-pid', default='26620')
    parser.add_argument('--train-per-class', type=int, default=60000)
    parser.add_argument('--test-per-class', type=int, default=12000)
    parser.add_argument('--subtype-rows', type=int, default=4000)
    args = parser.parse_args()
    root = Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file():
        raise SystemExit('ERROR: Run from NIDPS project root')
    sys.path.insert(0, str(root/'src'))
    sys.path.insert(0, str(root/'scripts'))
    try:
        from nidps_model_repair_challenger import (SEED, die, sha, metrics, original_scores,
              local_records, raw_subtypes, get_raw)
    except ImportError as exc:
        raise SystemExit('ERROR: The existing scripts/nidps_model_repair_challenger.py is required: '+str(exc))
    from ciciot2023_inference import CICIoT2023Inference
    from sklearn.ensemble import HistGradientBoostingClassifier
    import pandas as pd
    import torch

    if min(args.train_per_class,args.test_per_class,args.subtype_rows)<500:
        die('Minimum sample size 500')
    torch.set_num_threads(min(torch.get_num_threads(),4))
    rng = np.random.default_rng(SEED + 804)
    inf = CICIoT2023Inference(project_dir=root,device='cpu')
    cols = list(inf.feature_columns)
    if len(cols)!=39: die('Unexpected features; need exactly 39')
    original_file = root/'results/CICIoT2023/MLP/best_mlp.pt'
    before = sha(original_file)
    t_original=float(inf.threshold)
    proc=next((p for p in (root/'DATA/CICIoT2023/processed',root/'data/CICIoT2023/processed')
               if (p/'X_train.npy').is_file()),None)
    if proc is None: die('Missing original processed dataset')
    tr_x=np.load(proc/'X_train.npy',mmap_mode='r',allow_pickle=False)
    tr_y=np.load(proc/'y_train.npy',mmap_mode='r',allow_pickle=False).reshape(-1)
    te_x=np.load(proc/'X_test.npy',mmap_mode='r',allow_pickle=False)
    te_y=np.load(proc/'y_test.npy',mmap_mode='r',allow_pickle=False).reshape(-1)
    for X,y in ((tr_x,tr_y),(te_x,te_y)):
        if X.ndim!=2 or X.shape[1]!=39 or len(X)!=len(y) or set(np.unique(y))!={0,1}:
            die('Invalid 39-feature binary dataset arrays')
    lab_fit,lab_dev,lab_info=local_records(root,cols,inf.scaler)
    fit_i,guard_i=[],[]
    for label in (0,1):
        choices=np.flatnonzero(tr_y==label)
        if len(choices)<args.train_per_class+3000:
            die('Insufficient original TRAIN samples for '+str(label))
        sampled=rng.choice(choices,args.train_per_class+3000,replace=False)
        fit_i.append(sampled[:args.train_per_class]);guard_i.append(sampled[args.train_per_class:])
    fit_i=np.concatenate(fit_i);guard_i=np.concatenate(guard_i)
    X=np.asarray(tr_x[fit_i],dtype=np.float32)
    y=np.asarray(tr_y[fit_i],dtype=np.int32)
    Xg=np.asarray(tr_x[guard_i],dtype=np.float32)
    yg=np.asarray(tr_y[guard_i],dtype=np.int32)
    if not (np.isfinite(X).all() and np.isfinite(Xg).all()):die('Non-finite features')

    print('HARD-ATTACK RECOVERY | ONE PRESET | RESEARCH ONLY',flush=True)
    print('Student inputs=39 FEATURES ONLY; teacher score is training WEIGHT, not an input feature.',flush=True)
    # Fixed rule, specified before looking at any TEST or subtype evaluation.
    # For hard attack samples (teacher predicted < threshold), smoothly upweight.
    # Max attack weight=4; all non-hard attacks get weight=1.
    teacher_train=original_scores(inf.model,X)
    miss_strength=np.clip((t_original-teacher_train)/max(t_original,1e-6),0,1)
    sample_weight=np.where(y==1, 1.0+3.0*miss_strength,1.0).astype(np.float64)
    train_X=np.concatenate([X,lab_fit])
    train_y=np.concatenate([y,np.zeros(len(lab_fit),dtype=np.int32)])
    train_w=np.concatenate([sample_weight,np.full(len(lab_fit),30.,dtype=np.float64)])
    print('Hard original-TRAIN attacks:',int(((y==1)&(teacher_train<t_original)).sum()),
          '| mean attack weight:',round(float(sample_weight[y==1].mean()),3),flush=True)
    student=HistGradientBoostingClassifier(loss='log_loss',learning_rate=.06,max_iter=160,
        max_leaf_nodes=15,min_samples_leaf=35,l2_regularization=15.,
        early_stopping=False,random_state=SEED+804)
    student.fit(train_X,train_y,sample_weight=train_w)
    original_guard=original_scores(inf.model,Xg)
    candidate_guard=student.predict_proba(Xg)[:,1]
    candidate_local=student.predict_proba(lab_dev)[:,1]
    orig_guard_metric=metrics(yg,original_guard,t_original)
    candidates=[]
    for t in np.arange(.05,.951,.01):
        gm=metrics(yg,candidate_guard,float(t))
        local_fpr=float(np.mean(candidate_local>=t))
        if (gm['attack_recall'] >= orig_guard_metric['attack_recall']-.01 and
             gm['benign_fpr'] <= orig_guard_metric['benign_fpr']+.005):
            candidates.append((local_fpr,gm['benign_fpr'],-gm['attack_recall'],float(t)))
    if candidates:
        candidates.sort()
        selected=candidates[0][3]
        guard='PASS'
    else:
        selected=.5
        guard='FAIL'
    candidate_guard_metrics=metrics(yg,candidate_guard,selected)
    local_fpr=float(np.mean(candidate_local>=selected))
    print('TRAIN-ONLY GUARD:',guard,'selected_threshold=',round(selected,3),
          'original_recall=',f'{orig_guard_metric["attack_recall"]:.2%}',
          'student_recall=',f'{candidate_guard_metrics["attack_recall"]:.2%}',
          'local_dev_FPR=',f'{local_fpr:.2%}',flush=True)

    # No training, weighting or threshold changes below this line. TEST is retrospective.
    test_i=[]
    for label in (0,1):
        choices=np.flatnonzero(te_y==label)
        test_i.append(rng.choice(choices,min(args.test_per_class,len(choices)),replace=False))
    test_i=np.concatenate(test_i)
    Xt=np.asarray(te_x[test_i],dtype=np.float32)
    yt=np.asarray(te_y[test_i],dtype=np.int32)
    original_test=metrics(yt,original_scores(inf.model,Xt),t_original)
    student_test=metrics(yt,student.predict_proba(Xt)[:,1],selected)
    print('RETROSPECTIVE TEST: Original FPR={:.2%} Recall={:.2%} | Student FPR={:.2%} Recall={:.2%}'.format(
         original_test['benign_fpr'],original_test['attack_recall'],
         student_test['benign_fpr'],student_test['attack_recall']),flush=True)
    subtypes=raw_subtypes(root,cols,inf.scaler,inf.model,student,t_original,selected,args.subtype_rows)
    for name,result in subtypes.items():
        if 'original_recall' in result:
            print(f'{name} [RETRO] original={result["original_recall"]:.2%} student={result["challenger_recall"]:.2%}',flush=True)
        else:print(name,result.get('status'),flush=True)

    live_file=root/f'outputs/ciciot_live_diagnostics/live_features_{args.normal_pid}.jsonl'
    http=None
    if live_file.is_file():
        records=[]
        for line in live_file.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip():continue
            obj=json.loads(line)
            if isinstance(obj.get('features'),dict):records.append(obj['features'])
        if records:
            Z=get_raw(pd.DataFrame(records),cols,inf.scaler)
            http={'windows':len(Z),'original_alerts':int(np.sum(original_scores(inf.model,Z)>=t_original)),
                  'student_alerts':int(np.sum(student.predict_proba(Z)[:,1]>=selected)),
                  'status':'PREVIOUSLY_INSPECTED_NOT_INDEPENDENT'}
            print('PREVIOUSLY SEEN HTTP: original={}/{} student={}/{} alerts'.format(
               http['original_alerts'],len(Z),http['student_alerts'],len(Z)),flush=True)

    subtype_gate=(len(subtypes)==4 and all(
       v.get('status')=='retrospective_raw_not_untouched' and
       v['challenger_recall'] >= v['original_recall']-.02 for v in subtypes.values()))
    retrospective_gate=bool(guard=='PASS' and local_fpr<=.20 and
       student_test['attack_recall'] >= original_test['attack_recall']-.01 and
       student_test['benign_fpr']<=original_test['benign_fpr']+.005 and subtype_gate)
    out=root/'results/local_generalization/hard_attack_recovery'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    report={'approach':'Hard-attack weighted HGB, 39 features only; fixed weighting',
        'original_checkpoint_sha256':before,'original_threshold':t_original,
        'student_threshold_train_guard_selected':selected,'train_rows':int(len(X)),
        'local_fit_and_guard':lab_info,'original_guard':orig_guard_metric,
        'student_guard':candidate_guard_metrics,'train_guard_status':guard,
        'local_dev_FPR':local_fpr,'original_test_RETROSPECTIVE':original_test,
        'student_test_RETROSPECTIVE':student_test,'subtype_RETROSPECTIVE':subtypes,
        'previously_observed_HTTP':http,'retrospective_gate_passed':retrospective_gate,
        'deployment_approved':False,'saved_student_model':False,
        'warnings':['Original TEST and raw subtype rows were previously inspected; no clean final test.',
                    'Local benign development sessions are closely related and previously studied.',
                    'Original teacher was trained on original TRAIN, therefore hard-sample weights are in-sample; this is research only.',
                    'No clean subtype-labeled TRAIN split available in these binary arrays.',
                    'No model deployment or automatic firewall blocking permitted.']}
    (out/'metrics.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    if sha(original_file)!=before:die('Original checkpoint hash changed unexpectedly!')
    print('RETROSPECTIVE_GUARD_PASSED:',retrospective_gate,
          '| DEPLOYMENT_APPROVED: False | model NOT saved',flush=True)
    print('REPORT:',out/'metrics.json',flush=True)
    print('ORIGINAL MODEL, SCALER, LIVE ENGINE, DASHBOARD, FIREWALL: UNCHANGED. DRY_RUN ONLY.',flush=True)

if __name__=='__main__':main()
