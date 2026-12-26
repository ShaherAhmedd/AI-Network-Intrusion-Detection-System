"""Leakage-aware subtype recovery experiment for CICIoT2023 (research only).

Maps RAW subtype rows back to ORIGINAL processed TRAIN by stable fingerprints of
39 standardized features. NEVER trains on raw rows not demonstrably in TRAIN.
Original TEST is used only for a clearly labelled retrospective comparison.
No live changes or real prevention.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import pandas as pd

SEED = 20261225
TARGETS = {
    'Recon_PortScan': ('reconportscan', 'portscan'),
    'DNS_Spoofing': ('dnsspoofing',),
}

def fail(message): raise SystemExit('ERROR: '+message)
def norm(s): return ''.join(x for x in s.lower() if x.isalnum())
def fingerprint(x, decimals):
    """Two 64-bit mixing streams from quantized standardized features.
    This is a candidate identifier, NOT cryptographic proof; matched rows are
    validated with all 39 quantized features before assigning subtype labels.
    """
    a=np.round(np.asarray(x, dtype=np.float32), decimals=decimals)
    a=np.ascontiguousarray(a).view(np.uint32).reshape(-1, 39)
    h=np.full(len(a), np.uint64(14695981039346656037), dtype=np.uint64)
    k=np.full(len(a), np.uint64(7809847782465536322), dtype=np.uint64)
    with np.errstate(over='ignore'):
        for i in range(39):
            h=(h ^ a[:,i].astype(np.uint64)) * np.uint64(1099511628211)
            k=(k ^ (a[:,i].astype(np.uint64)+np.uint64(i+1))) * np.uint64(14029467366897019727)
    return list(zip(h.tolist(),k.tolist()))

def collect_indexes(x, targets, decimals, step=150000):
    """Scan one original split without materializing another large full matrix."""
    found={key: [] for key in targets}
    wanted=set(targets)
    for start in range(0,len(x),step):
        chunk=np.asarray(x[start:start+step],dtype=np.float32)
        keys=fingerprint(chunk,decimals)
        for j,key in enumerate(keys):
            if key in wanted:
                # Verify the full 39-feature quantized vector, rather than hash alone.
                candidate=np.round(chunk[j],decimals=decimals)
                if np.array_equal(candidate,targets[key]):
                    found[key].append(start+j)
    return found

def score(model, x):
    import torch
    output=[]
    model.eval()
    with torch.inference_mode():
        for start in range(0,len(x),2048):
            value=model(torch.from_numpy(np.asarray(x[start:start+2048],dtype=np.float32)))
            output.append(torch.sigmoid(value.reshape(-1)).cpu().numpy())
    return np.concatenate(output)

def rates(y,p,t):
    pred=np.asarray(p)>=t
    benign=np.asarray(y)==0
    attack=~benign
    return {'fpr':float(pred[benign].mean()) if benign.any() else None,
            'recall':float(pred[attack].mean()) if attack.any() else None,
            'n':int(len(pred))}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--raw-rows',type=int,default=18000)
    ap.add_argument('--train-per-class',type=int,default=65000)
    ap.add_argument('--test-per-class',type=int,default=12000)
    ap.add_argument('--decimals',type=int,default=4)
    ap.add_argument('--min-matches',type=int,default=100)
    args=ap.parse_args()
    if not 2 <= args.decimals <= 6: fail('decimals should be 2..6')
    if args.raw_rows<1000 or args.train_per_class<1000 or args.test_per_class<1000: fail('sample limit too low')
    root=Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file():fail('Run from project root')
    sys.path.insert(0,str(root/'src'))
    sys.path.insert(0,str(root/'scripts'))
    from ciciot2023_inference import CICIoT2023Inference
    from sklearn.ensemble import HistGradientBoostingClassifier
    from nidps_model_repair_challenger import local_records
    import torch
    torch.set_num_threads(min(torch.get_num_threads(),4))
    inf=CICIoT2023Inference(project_dir=root,device='cpu')
    cols=list(inf.feature_columns)
    if len(cols)!=39:fail('Expected exactly 39 features')
    processed=next((p for p in (root/'data/CICIoT2023/processed',root/'DATA/CICIoT2023/processed') if (p/'X_train.npy').is_file()),None)
    rawdir=next((p for p in (root/'data/CICIoT2023/raw',root/'DATA/CICIoT2023/raw') if p.is_dir()),None)
    if processed is None or rawdir is None:fail('Missing processed arrays or raw CSV directory')
    tr=np.load(processed/'X_train.npy',mmap_mode='r',allow_pickle=False)
    yr=np.load(processed/'y_train.npy',mmap_mode='r',allow_pickle=False).reshape(-1)
    te=np.load(processed/'X_test.npy',mmap_mode='r',allow_pickle=False)
    ye=np.load(processed/'y_test.npy',mmap_mode='r',allow_pickle=False).reshape(-1)
    if tr.ndim!=2 or te.ndim!=2 or tr.shape[1]!=39 or te.shape[1]!=39 or len(tr)!=len(yr) or len(te)!=len(ye): fail('Array contract mismatch')
    rng=np.random.default_rng(SEED+192)
    print('SUBTYPE-AWARE REPAIR: ORIGINAL TRAIN MEMBERSHIP REQUIRED | NO DEPLOYMENT',flush=True)
    rawfiles=list(rawdir.rglob('*.csv'))
    # Match sampled raw rows to processed array indices by fingerprint, with full vector verification.
    # A raw row may overlap multiple original splits due to duplicate feature rows: reject ambiguous.
    targets={}; key_to_type={}; status={}
    for subtype,aliases in TARGETS.items():
        files=sorted(f for f in rawfiles if any(a in norm(f.stem+' '+f.parent.name) for a in aliases))
        if not files:
            status[subtype]={'status':'raw_csv_not_found'};continue
        f=files[0]
        try:
            raw=pd.read_csv(f,usecols=cols,nrows=args.raw_rows,low_memory=False)
            z=inf.scaler.transform(raw[cols].apply(pd.to_numeric,errors='coerce').to_numpy(dtype=np.float64)).astype(np.float32)
        except Exception as exc:
            status[subtype]={'status':'read_error','message':str(exc)[:150]};continue
        z=z[np.isfinite(z).all(axis=1)]
        for row,k in zip(z,fingerprint(z,args.decimals)):
            if k in key_to_type and key_to_type[k]!=subtype:
                key_to_type[k]='AMBIGUOUS_SUBTYPE'
            else:key_to_type.setdefault(k,subtype)
            targets[k]=np.round(row,decimals=args.decimals)
        status[subtype]={'source':str(f),'raw_rows':int(len(z)),'unique_rows':int(len(set(fingerprint(z,args.decimals))))}
    if not targets:fail('No usable subtype raw rows')
    print('Scanning original TRAIN and original TEST for exact-feature lineage (may take time)...',flush=True)
    trainmatch=collect_indexes(tr,targets,args.decimals)
    testmatch=collect_indexes(te,targets,args.decimals)
    subtype_train={t:set() for t in TARGETS}
    for key,indices in trainmatch.items():
        typ=key_to_type.get(key)
        if typ not in subtype_train:continue
        # Duplicate raw patterns in TRAIN and TEST are NOT independent; exclude them from supervised subtype mapping.
        if testmatch[key]:continue
        for i in indices:
            if int(yr[i])==1:subtype_train[typ].add(int(i))
    for typ in TARGETS:
        status.setdefault(typ,{})['verified_train_attack_rows_no_test_overlap']=len(subtype_train[typ])
        status[typ]['matched_test_patterns_excluded']=sum(1 for k in trainmatch if key_to_type.get(k)==typ and testmatch[k])
        print(typ,'unique verified TRAIN attack rows:',len(subtype_train[typ]),'| overlapping patterns excluded:',status[typ]['matched_test_patterns_excluded'],flush=True)
    # Build subtype-specific TEST cohorts from demonstrably matched original TEST rows.
    # Exclude patterns appearing in original TRAIN, as they are not independent.
    subtype_test={t:set() for t in TARGETS}
    for key, indices in testmatch.items():
        typ=key_to_type.get(key)
        if typ not in subtype_test or trainmatch[key]:
            continue
        for i in indices:
            if int(ye[i])==1:
                subtype_test[typ].add(int(i))
    print('NON-OVERLAPPING TEST SUBTYPE COHORT SIZES:',
          {t:len(v) for t,v in subtype_test.items()},flush=True)
    # Sample only original TRAIN for fit/guard. No raw sample enters training as a new row.
    fit=[];guard=[]
    for cls in (0,1):
        ix=np.flatnonzero(yr==cls)
        if len(ix)<args.train_per_class+3000:fail('Not enough original TRAIN in class '+str(cls))
        choice=rng.choice(ix,args.train_per_class+3000,replace=False)
        fit.extend(choice[:args.train_per_class].tolist());guard.extend(choice[args.train_per_class:].tolist())
    fit=np.asarray(fit,dtype=int);guard=np.asarray(guard,dtype=int)
    X=np.asarray(tr[fit],dtype=np.float32);y=np.asarray(yr[fit],dtype=int)
    G=np.asarray(tr[guard],dtype=np.float32);gy=np.asarray(yr[guard],dtype=int)
    if not np.isfinite(X).all() or not np.isfinite(G).all():fail('Nonfinite train data')
    # Add separately recorded, session-disjoint local benign development traffic.
    # This is the same already-researched local data, NOT independent live validation.
    local_fit, local_guard, local_meta=local_records(root,cols,inf.scaler)
    # Provenance-gated boosts for training-only Recon and DNS rows.
    weights=np.ones(len(fit),dtype=np.float64)
    subtype_weight={'Recon_PortScan':3.0,'DNS_Spoofing':1.5}
    for typ,inds in subtype_train.items():
        if len(inds)>=args.min_matches:
            weights[np.isin(fit,np.fromiter(inds,dtype=np.int64))]=subtype_weight[typ]
    effective={t:int(np.isin(fit,np.fromiter(v,dtype=np.int64)).sum()) for t,v in subtype_train.items()}
    print('WEIGHTED ORIGINAL TRAIN FIT ROWS:',effective,flush=True)
    train_allowed=all(effective[t]>=args.min_matches for t in TARGETS)
    output=root/'results/local_generalization/subtype_aware_repair'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output.mkdir(parents=True,exist_ok=False)
    results={'status':'RESEARCH_ONLY_NO_DEPLOYMENT','raw_lineage':status,
        'weighted_train_rows':effective,'subtype_train_gate_passed':train_allowed,
        'test_not_used_for_fit_or_selection':True,'original_test_previously_inspected':True,
        'deployment_approved':False,'saved_model':False,
        'warnings':['Matching approximate numeric feature vectors does not recover original packet/session identity.',
                    'Original processed split can have overlapping duplicate feature patterns. Such matches were excluded.',
                    'Original TEST and raw data were previously analyzed and are not untouched final evaluation.',
                    'Even training-only weights cannot establish generalization to a new network.']}
    if train_allowed:
        student=HistGradientBoostingClassifier(loss='log_loss',max_iter=160,learning_rate=.06,
                max_leaf_nodes=15,min_samples_leaf=35,l2_regularization=15.,early_stopping=False,random_state=SEED+192)
        merged_X=np.concatenate((X,local_fit))
        merged_y=np.concatenate((y,np.zeros(len(local_fit),dtype=int)))
        merged_w=np.concatenate((weights,np.full(len(local_fit),30.,dtype=np.float64)))
        student.fit(merged_X,merged_y,sample_weight=merged_w)
        oldguard=score(inf.model,G);newguard=student.predict_proba(G)[:,1]
        baseline=rates(gy,oldguard,float(inf.threshold))
        local_scores=student.predict_proba(local_guard)[:,1]
        results['local_development_split']=local_meta
        trials=[]
        for threshold in np.arange(.05,.951,.01):
            r=rates(gy,newguard,float(threshold))
            if r['recall']>=baseline['recall']-.01 and r['fpr']<=baseline['fpr']+.005:
                local_fpr=float((local_scores>=threshold).mean())
                trials.append((local_fpr,r['fpr'],-r['recall'],float(threshold)))
        if trials:
            threshold=sorted(trials)[0][-1]
            results['train_guard_passed']=True
        else:
            threshold=.5
            results['train_guard_passed']=False
        results['train_guard_original']=baseline
        results['train_guard_student']=rates(gy,newguard,threshold)
        results['student_threshold_train_guard_only']=threshold
        results['local_dev_fpr']=float((local_scores>=threshold).mean())
        print('TRAIN GUARD:',results['train_guard_passed'],'threshold',round(threshold,3),
              'original',baseline,'candidate',results['train_guard_student'],flush=True)
        testids=[]
        for cls in (0,1):
            ix=np.flatnonzero(ye==cls)
            testids.extend(rng.choice(ix,min(len(ix),args.test_per_class),replace=False).tolist())
        TX=np.asarray(te[testids],dtype=np.float32);ty=np.asarray(ye[testids],dtype=int)
        results['retrospective_test_original']=rates(ty,score(inf.model,TX),float(inf.threshold))
        results['retrospective_test_student']=rates(ty,student.predict_proba(TX)[:,1],threshold)
        print('RETROSPECTIVE TEST original:',results['retrospective_test_original'],flush=True)
        print('RETROSPECTIVE TEST student:',results['retrospective_test_student'],flush=True)
        # Category-specific retrospective comparisons, distinct from overall binary recall.
        # A single failed category vetoes acceptance. These cohorts are previously inspected
        # and do not establish fresh independent test performance.
        subtype_report={}
        category_gate=True
        for typ, indexes in subtype_test.items():
            ids=np.asarray(sorted(indexes),dtype=np.int64)
            if len(ids)>5000:
                ids=rng.choice(ids,5000,replace=False)
            if len(ids)<100:
                category_gate=False
                subtype_report[typ]={'n':int(len(ids)),'status':'INSUFFICIENT_NONOVERLAPPING_SAMPLES'}
                print(typ,'not evaluated: insufficient non-overlapping labeled TEST samples',len(ids),flush=True)
                continue
            cohort=np.asarray(te[ids],dtype=np.float32)
            orig=float((score(inf.model,cohort)>=float(inf.threshold)).mean())
            cand=float((student.predict_proba(cohort)[:,1]>=threshold).mean())
            drop=orig-cand
            passed=drop<=.01
            category_gate=category_gate and passed
            subtype_report[typ]={'n':int(len(ids)),'original_recall':orig,
                                  'candidate_recall':cand,'recall_drop_pp':drop*100,
                                  'max_allowed_drop_pp':1.,'passed':passed,
                                  'status':'RETROSPECTIVE_NOT_INDEPENDENT'}
            print(f'{typ} [RETRO non-overlap] n={len(ids)} '
                  f'original={orig:.2%} candidate={cand:.2%} '
                  f'drop={drop*100:.2f}pp gate={passed}',flush=True)
        results['retrospective_subtype_cohorts']=subtype_report
        results['retrospective_subtype_gate_passed']=bool(category_gate)
        results['retrospective_guard_passed']=bool(
            results['train_guard_passed'] and category_gate and
            results['retrospective_test_student']['recall'] >=
                results['retrospective_test_original']['recall']-.01 and
            results['retrospective_test_student']['fpr'] <=
                results['retrospective_test_original']['fpr'])
        print('RETROSPECTIVE_GUARD_PASSED:',results['retrospective_guard_passed'],flush=True)
        print('LOCAL DEVELOPMENT FPR:',f"{results['local_dev_fpr']:.2%}",flush=True)
        print('NOTE: Local development data were previously inspected. No deployment or independent claim.',flush=True)
    else:
        print('NO TRAINING: not enough verified subtype-labeled original TRAIN examples.',flush=True)
        print('This prevents raw-versus-processed split leakage and fake subtype performance.',flush=True)
    (output/'report.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    print('REPORT:',output/'report.json',flush=True)
    print('ORIGINAL MODEL / LIVE ENGINE / DASHBOARD / FIREWALL UNCHANGED. DRY_RUN ONLY.',flush=True)

if __name__=='__main__':main()
