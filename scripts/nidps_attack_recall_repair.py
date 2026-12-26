"""One-shot, research-only attack-recall repair for NIDPS HGB challenger.

Attack weighting is selected using original TRAIN-only development guard.
Never changes any production model, pipeline, firewall, threshold, or dashboard.
The already-inspected TEST/raw subtype samples are retrospective checks only.
"""
from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
import numpy as np

# Helper module delivered with prior challenger and copied to scripts by user.
from nidps_model_repair_challenger import (
    SEED, die, sha, metrics, original_scores, local_records,
    raw_subtypes, get_raw,
)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--normal-pid',default='26620')
    p.add_argument('--fit-per-class',type=int,default=50000)
    p.add_argument('--test-per-class',type=int,default=12000)
    p.add_argument('--subtype-rows',type=int,default=4000)
    a=p.parse_args()
    root=Path.cwd()
    if not (root/'src/ciciot2023_inference.py').is_file():
        die('Run from D:\\AI INTRUSION SYSTEM')
    sys.path.insert(0,str(root/'src'))
    import torch, joblib, pandas as pd
    from sklearn.ensemble import HistGradientBoostingClassifier
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(torch.get_num_threads(),4))
    rng=np.random.default_rng(SEED)
    inf=CICIoT2023Inference(project_dir=root,device='cpu')
    cols=list(inf.feature_columns)
    if len(cols)!=39:die('Feature contract not 39')
    t_old=float(inf.threshold)
    original=root/'results/CICIoT2023/MLP/best_mlp.pt'
    orig_hash=sha(original)
    proc=next((x for x in [root/'data/CICIoT2023/processed',root/'DATA/CICIoT2023/processed'] if (x/'X_train.npy').is_file()),None)
    if proc is None:die('Original training data not found')
    Xtr=np.load(proc/'X_train.npy',mmap_mode='r');ytr=np.load(proc/'y_train.npy',mmap_mode='r').reshape(-1)
    Xte=np.load(proc/'X_test.npy',mmap_mode='r');yte=np.load(proc/'y_test.npy',mmap_mode='r').reshape(-1)
    if Xtr.shape[1]!=39 or Xte.shape[1]!=39:die('Invalid array shape')
    Xloc,Xlg,local_meta=local_records(root,cols,inf.scaler)
    fit=[];guard=[]
    for c in (0,1):
        ids=np.flatnonzero(ytr==c)
        if len(ids)<a.fit_per_class+3000:die('Not enough train rows')
        selected=rng.choice(ids,a.fit_per_class+3000,replace=False)
        fit.append(selected[:a.fit_per_class]);guard.append(selected[a.fit_per_class:])
    fit=np.concatenate(fit);guard=np.concatenate(guard)
    xx=np.asarray(Xtr[fit],dtype=np.float32); yy=np.asarray(ytr[fit],dtype=np.int32)
    gx=np.asarray(Xtr[guard],dtype=np.float32);gy=np.asarray(ytr[guard],dtype=np.int32)
    if not np.isfinite(xx).all() or not np.isfinite(gx).all():die('Non-finite train features')
    xfit=np.concatenate([xx,Xloc]); yfit=np.concatenate([yy,np.zeros(len(Xloc),dtype=np.int32)])
    oldgp=original_scores(inf.model,gx)
    oldguard=metrics(gy,oldgp,t_old)
    oldlocal=original_scores(inf.model,Xlg)
    print('RESEARCH ONLY: Attack-aware HGB weight sweep; no production modifications.',flush=True)
    print('Original TRAIN guard recall={:.2%} FPR={:.2%}'.format(oldguard['attack_recall'],oldguard['benign_fpr']),flush=True)
    configs=[(1.0,30.0),(1.4,30.0),(2.0,30.0),(2.7,30.0),(2.0,18.0)]
    records=[];best=None
    for attack_weight,local_weight in configs:
        w=np.concatenate([np.where(yy==1,attack_weight,1.0),np.full(len(Xloc),local_weight)])
        model=HistGradientBoostingClassifier(loss='log_loss',learning_rate=0.06,max_iter=150,
          max_leaf_nodes=15,min_samples_leaf=30,l2_regularization=10.0,
          early_stopping=False,random_state=SEED)
        model.fit(xfit,yfit,sample_weight=w)
        gp=model.predict_proba(gx)[:,1];lp=model.predict_proba(Xlg)[:,1]
        # Candidate selection confined to original TRAIN guard + lab development guard.
        feasible=[]
        for t in np.arange(0.05,0.951,0.025):
            gm=metrics(gy,gp,float(t));lf=float(np.mean(lp>=t))
            if (gm['attack_recall']>=oldguard['attack_recall']-0.01 and
                gm['benign_fpr']<=oldguard['benign_fpr']+0.005):
                feasible.append((lf,gm['benign_fpr'],-gm['attack_recall'],float(t),gm))
        if feasible:
            feasible.sort(key=lambda q:q[:4]); lf,_,_,th,gm=feasible[0]
            rec={'attack_weight':attack_weight,'local_weight':local_weight,'threshold':th,
                 'guard_recall':gm['attack_recall'],'guard_fpr':gm['benign_fpr'],
                 'local_dev_fpr':lf,'eligible_on_train_guard':True}
            score=(lf,gm['benign_fpr'],-gm['attack_recall'])
            if best is None or score<best[0]:best=(score,model,rec)
            print('attack_weight={:.1f} local_weight={:.1f} PASS dev_FPR={:.2%} guard_recall={:.2%} guard_FPR={:.2%} t={:.3f}'.format(attack_weight,local_weight,lf,gm['attack_recall'],gm['benign_fpr'],th),flush=True)
        else:
            # Never select a non-eligible model using test feedback.
            nearest=min((metrics(gy,gp,float(t)) for t in np.arange(.05,.951,.025)),key=lambda m:abs(m['attack_recall']-oldguard['attack_recall']))
            rec={'attack_weight':attack_weight,'local_weight':local_weight,'eligible_on_train_guard':False,
                 'nearest_recall':nearest['attack_recall'],'nearest_fpr':nearest['benign_fpr']}
            print('attack_weight={:.1f} local_weight={:.1f} FAIL guard conditions'.format(attack_weight,local_weight),flush=True)
        records.append(rec)
    out=root/'results/local_generalization/model_repair_recall_guard'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'original_sha256':orig_hash,'original_train_guard':oldguard,
            'local_dev_metadata':local_meta,'sweep':records,
            'limitations':['Original TEST and raw subtype CSV are retrospective, already inspected.',
                           'Development lab sessions were previously used during research.',
                           'No full-network generalization or accuracy guaranteed.']}
    if best:
        _,model,choice=best;th=choice['threshold'];report['best_on_dev']=choice
        # Test is for a single RETROSPECTIVE report, never used to choose configuration.
        sample=[]
        for c in (0,1):
            ids=np.flatnonzero(yte==c)
            sample.append(rng.choice(ids,min(len(ids),a.test_per_class),replace=False))
        ids=np.concatenate(sample);xt=np.asarray(Xte[ids],dtype=np.float32);yt=np.asarray(yte[ids],dtype=np.int32)
        if not np.isfinite(xt).all():die('Nonfinite retrospective test')
        old=metrics(yt,original_scores(inf.model,xt),t_old)
        new=metrics(yt,model.predict_proba(xt)[:,1],th)
        st=raw_subtypes(root,cols,inf.scaler,inf.model,model,t_old,th,a.subtype_rows)
        source=root/f'outputs/ciciot_live_diagnostics/live_features_{a.normal_pid}.jsonl'
        old_live=None
        if source.is_file():
            items=[]
            for ln in source.read_text(encoding='utf-8-sig').splitlines():
                if ln.strip():
                    v=json.loads(ln)
                    if isinstance(v.get('features'),dict):items.append(v['features'])
            if items:
                z=get_raw(pd.DataFrame(items),cols,inf.scaler)
                old_live={'n':len(z),'original_alerts':int((original_scores(inf.model,z)>=t_old).sum()),
                          'challenger_alerts':int((model.predict_proba(z)[:,1]>=th).sum()),'status':'already_inspected'}
        subtype_ok=all(v.get('status')=='retrospective_raw_not_untouched' and v['challenger_recall']>=v['original_recall']-0.02 for v in st.values())
        retrospective_pass=bool(subtype_ok and new['attack_recall']>=old['attack_recall']-.01 and
            new['benign_fpr']<=old['benign_fpr']+.005 and choice['local_dev_fpr']<=.2)
        report.update({'retrospective_original':old,'retrospective_challenger':new,
                       'retrospective_subtypes':st,'already_seen_http':old_live,
                       'retrospective_guard_passed':retrospective_pass})
        print('RETROSPECTIVE TEST Original FPR={:.2%} Recall={:.2%} | Candidate FPR={:.2%} Recall={:.2%}'.format(
            old['benign_fpr'],old['attack_recall'],new['benign_fpr'],new['attack_recall']))
        for name,val in st.items():
            if 'original_recall' in val:print('{} Original={:.2%} Candidate={:.2%}'.format(name,val['original_recall'],val['challenger_recall']))
            else:print(name,val.get('status','missing'))
        if old_live:print('PREVIOUSLY SEEN HTTP: Original={}/{} Candidate={}/{} alerts'.format(
          old_live['original_alerts'],old_live['n'],old_live['challenger_alerts'],old_live['n']))
        print('RETROSPECTIVE_GUARD_PASSED:',retrospective_pass,'| DEPLOYMENT_APPROVED: False')
        # Save research model only when both guard levels pass; never overwrite production.
        if retrospective_pass:
            file=out/'challenger_RESEARCH_ONLY_DO_NOT_DEPLOY.joblib'
            joblib.dump({'model':model,'feature_columns':cols,'selected_threshold':th,
               'research_only':True,'DO_NOT_DEPLOY':True,'original_sha256':orig_hash},file)
            report['saved_research_challenger']=str(file)
    else:print('NO TRAIN-GUARD ELIGIBLE CONFIGURATION. None saved.')
    if sha(original)!=orig_hash:die('Original model changed unexpectedly')
    report_file=out/'metrics.json';report_file.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',report_file)
    print('Model/threshold/live engine/dashboard/firewall UNCHANGED. DRY_RUN ONLY.')

if __name__=='__main__':main()
