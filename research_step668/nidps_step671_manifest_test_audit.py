"""STEP 671: frozen-model manifest-defined original test audit; excludes previously inspected contiguous rows."""
import argparse
import copy
import hashlib
import json
import math
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HOST, VM, IFACE, UDP_PORT = '192.168.56.1', '192.168.56.101', 'Ethernet 2', 8798
STAGE2_SHA = '4135e2e1db857e6b6e23b99c97a542064b6fd7c4ba134fd9e0d5320af6a05677'
PARENT_SHA = 'f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
CANDIDATE_SHA = 'e257a064608b7205da32c746e42bf08a983ab23333208baddbbd3aace814daf9'
SCALER_SHA = 'adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit('ERROR: ' + message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    parser.add_argument('--checkpoint', required=True)
    parser.add_argument('--parent', required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    candidate = Path(args.checkpoint).resolve()
    parent_path = Path(args.parent).resolve()
    stage2 = root / 'results/local_generalization/pytorch_icmp_repair_stage2/20261225T024256033213Z/mlp_icmp_candidate_research_only.pt'
    scaler = root / 'DATA/CICIoT2023/processed/standard_scaler_train_only.joblib'
    key = Path.home() / '.ssh/nidps_lab_ed25519'
    for path, expected in ((stage2, STAGE2_SHA), (parent_path, PARENT_SHA), (candidate, CANDIDATE_SHA), (scaler, SCALER_SHA)):
        require(path.is_file() and sha(path) == expected, 'Missing or hash mismatch: ' + str(path))
    sys.path.insert(0, str(root / 'src'))
    import numpy as np
    import torch
    import pandas as pd
    from ciciot2023_inference import CICIoT2023Inference
    torch.set_num_threads(min(4, torch.get_num_threads()))
    infer = CICIoT2023Inference(project_dir=root, device='cpu')
    require(len(infer.feature_columns) == 39, 'Feature contract mismatch.')
    threshold = float(infer.threshold)
    require(math.isclose(threshold, .4549960792064667, abs_tol=1e-10, rel_tol=0), 'Threshold mismatch.')
    models = {'Original': infer.model.eval()}
    for name, path in (('Stage2', stage2), ('Step659', parent_path)):
        ck = torch.load(path, map_location='cpu', weights_only=True)
        require(ck.get('research_only') is True and ck.get('deployment_approved') is False, 'Safety flags missing: ' + name)
        require(ck.get('feature_columns') == infer.feature_columns, 'Schema mismatch: ' + name)
        require(math.isclose(float(ck.get('threshold', float('nan'))), threshold, abs_tol=1e-10, rel_tol=0), 'Threshold mismatch: ' + name)
        if name == 'Step659':
            require(ck.get('input_checkpoint_sha256') == STAGE2_SHA, 'Candidate parent mismatch.')
        m = copy.deepcopy(infer.model)
        m.load_state_dict(ck['model_state_dict'], strict=True)
        models[name] = m.eval()
    ck = torch.load(candidate, map_location='cpu', weights_only=True)
    require(ck.get('research_only') is True and ck.get('deployment_approved') is False, 'Adapter safety flags missing.')
    require(ck.get('input_checkpoint_sha256') == PARENT_SHA and ck.get('original_scaler_sha256') == SCALER_SHA, 'Adapter ancestry/scaler mismatch.')
    require(ck.get('architecture') == 'FrozenParentLogTimingResidualAdapter_105_64_32_1' and ck.get('residual_max_logit_shift') == 8.0, 'Unsupported adapter architecture.')
    require(ck.get('feature_columns') == infer.feature_columns and math.isclose(ck['threshold'],threshold,rel_tol=0,abs_tol=1e-10), 'Adapter feature/threshold mismatch.')
    ti = [infer.feature_columns.index('Rate'),infer.feature_columns.index('IAT')]
    require(ck['timing_indices']==ti and np.allclose(ck['timing_mean'],infer.scaler.mean_[ti]) and np.allclose(ck['timing_scale'],infer.scaler.scale_[ti]), 'Timing reconstruction mismatch.')
    require(ck['timing_multiplier']==[1.,1000.] and np.isfinite(ck['log_mean']).all() and np.isfinite(ck['log_std']).all() and np.all(np.array(ck['log_std'])>0), 'Invalid timing statistics.')
    class Adapter(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.parent=copy.deepcopy(models['Step659']).eval()
            self.parent.load_state_dict(ck['parent_state_dict'],strict=True)
            require(all(torch.equal(a,self.parent.state_dict()[k]) for k,a in models['Step659'].state_dict().items()),'Embedded parent changed.')
            for k in ['timing_mean','timing_scale','timing_multiplier','log_mean','log_std']:
                self.register_buffer(k,torch.tensor(ck[k],dtype=torch.float64))
            self.adapter=torch.nn.Sequential(torch.nn.Linear(105,64),torch.nn.SiLU(),torch.nn.Linear(64,32),torch.nn.SiLU(),torch.nn.Linear(32,1))
            self.adapter.load_state_dict(ck['adapter_state_dict'],strict=True)
        def forward(self,x):
            h=self.parent.network[:-1](x); logits=self.parent.network[-1](h).squeeze(1)
            rt=x[:,ti].double()*self.timing_scale+self.timing_mean
            tr=torch.sign(rt)*torch.log1p(torch.abs(rt)*self.timing_multiplier)
            lf=((tr-self.log_mean)/self.log_std).clamp(-10.,10.).float()
            features=torch.cat([x.clamp(-10.,10.),h.clamp(0.,10.),lf],dim=1)
            return logits+8.*torch.tanh(self.adapter(features).squeeze(1))
    models['Step668']=Adapter().eval()
    processed=root/'DATA/CICIoT2023/processed'
    manifest=pd.read_csv(processed/'split_manifest_v2.csv',usecols=['file_id','row_index','class_id','binary_label','split'])
    test=manifest[manifest.split==2].reset_index(drop=True)
    X=np.load(processed/'X_test.npy',mmap_mode='r'); y=np.load(processed/'y_test.npy',mmap_mode='r')
    require(len(test)==len(X)==len(y) and X.shape[1]==39 and np.array_equal(test.binary_label.to_numpy(),y),'Test arrays/manifest mismatch.')
    # Remove first 8000 rows in every source file: earlier contiguous audits/replay crossed partitions.
    ids=np.flatnonzero(test.row_index.to_numpy()>=8000); labels=test.binary_label.to_numpy()[ids]; classes=test.class_id.to_numpy()[ids]
    require(set(np.unique(classes))==set(range(5)),'Missing test class.')
    print('=== STEP 671: FROZEN PYTORCH MANIFEST TEST AUDIT ===',flush=True)
    print('Test partition only, rows >=8000 per source. Retained',len(ids),'of',len(test),'rows; no training/threshold selection.',flush=True)
    print('Note: original historical test split previously evaluated; excludes known contiguous diagnostic ranges, NOT external or pristine independent validation.',flush=True)
    report={'research_only':True,'deployment_approved':False,'candidate_sha256':CANDIDATE_SHA,'parent_sha256':PARENT_SHA,'threshold':threshold,'test_count':len(ids),'total_test_count':len(test),'models':{},'limitations':['Historical feature-hash grouped test partition, not an external network or independent capture test.','Known earlier contiguous ranges excluded; other historical evaluation overlap possible.','No epoch, threshold or architecture selection based on these results.']}
    class_names=['Benign','DDoS-SYN','DoS-SYN','Recon-PortScan','DNS-Spoofing']
    for name,model in models.items():
        values=[]
        with torch.inference_mode():
            for pos in range(0,len(ids),8192):
                z=torch.from_numpy(np.asarray(X[ids[pos:pos+8192]],dtype=np.float32))
                require(torch.isfinite(z).all().item(),'Nonfinite test features.')
                values.append(torch.sigmoid(model(z)).numpy())
        score=np.concatenate(values);flag=score>=threshold; true=labels==1
        tp=int((flag&true).sum()); tn=int((~flag&~true).sum()); fp=int((flag&~true).sum());fn=int((~flag&true).sum());precision=tp/max(tp+fp,1);recall=tp/max(tp+fn,1);f1=2*precision*recall/max(precision+recall,1e-12)
        detail={'accuracy':(tp+tn)/len(ids),'precision':precision,'recall':recall,'f1':f1,'tp':tp,'tn':tn,'fp':fp,'fn':fn,'classes':{}}
        for k,label in enumerate(class_names):
            mask=classes==k;n=int(mask.sum());f=int(flag[mask].sum());detail['classes'][label]={'n':n,'flagged':f,'rate':f/n}
        report['models'][name]=detail
        print(f'{name:9s} accuracy={100*detail["accuracy"]:.3f}% precision={100*precision:.3f}% recall={100*recall:.3f}% F1={100*f1:.3f}% | TP={tp}, TN={tn}, FP={fp}, FN={fn}',flush=True)
    print('\nClass                  n      Original     Stage2    Step659    Step668    Delta vs parent (pp)')
    for label in class_names:
        rates=[report['models'][name]['classes'][label]['rate'] for name in models];n=report['models']['Step668']['classes'][label]['n']
        print(f'{label:18s} {n:8,d} '+ ' '.join(f'{100*r:10.3f}%' for r in rates)+f'    {100*(rates[-1]-rates[-2]):+.3f}')
    parent=report['models']['Step659']['classes'];new=report['models']['Step668']['classes']
    # Same research diagnostic criteria, applied once on this historical partition; no selection or retraining.
    checks={'benign_fpr_le_1pct':new['Benign']['rate']<=.01,'recon_retention_within_0p5pp':new['Recon-PortScan']['rate']>=parent['Recon-PortScan']['rate']-.005,'dns_retention_within_0p5pp':new['DNS-Spoofing']['rate']>=parent['DNS-Spoofing']['rate']-.005,'syn_flood_recall_ge_99p5pct':min(new['DDoS-SYN']['rate'],new['DoS-SYN']['rate'])>=.995}
    report['diagnostic_checks']=checks
    for name,ok in checks.items():print(name, 'PASS' if ok else 'FAIL',flush=True)
    report['diagnostic_pass']=all(checks.values())
    out=root/'results/local_generalization/step668_manifest_test_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    path=out/'report.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('TEST DIAGNOSTIC:', 'PASS' if report['diagnostic_pass'] else 'FAIL',flush=True)
    print('REPORT:',path,flush=True)
    print('Research only. No production changes, training or threshold changes.',flush=True)


if __name__ == '__main__':
    main()
