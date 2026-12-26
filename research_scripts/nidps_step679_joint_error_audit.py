"""Step 679: aggregate train/validation error transitions; no test or training."""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    args = ap.parse_args()
    root = Path(args.root).resolve()
    bundle = root / 'research_step668'
    sys.path.insert(0, str(bundle))
    from nidps_step673_step668_inference import Step668ResearchInference, sha
    from nidps_step673_step668_inference import require
    manifest = json.loads((bundle / 'bundle_manifest.json').read_text(encoding='utf-8'))
    require(manifest['research_only'] is True and manifest['deployment_approved'] is False, 'Unsafe bundle flags')
    for name in ['nidps_step673_step668_inference.py', 'checkpoints/nidps_step659_manifest_fpr_candidate_research_only.pt', 'checkpoints/mlp_log_timing_residual_candidate_research_only.pt']:
        expected = next(x['sha256'] for x in manifest['files'] if x['file'] == name)
        require(sha(bundle / name) == expected, 'Bundle hash mismatch: ' + name)
    torch.set_num_threads(2)
    adapter = Step668ResearchInference(root, bundle/'checkpoints/mlp_log_timing_residual_candidate_research_only.pt', bundle/'checkpoints/nidps_step659_manifest_fpr_candidate_research_only.pt')
    from ciciot2023_inference import CICIoT2023Inference
    original = CICIoT2023Inference(project_dir=root, device='cpu')
    require(original.feature_columns == adapter.feature_columns and original.threshold == adapter.threshold, 'Model contract mismatch')
    th = adapter.threshold
    proc = root/'DATA/CICIoT2023/processed'
    mf = pd.read_csv(proc/'split_manifest_v2.csv', usecols=['row_index','class_id','binary_label','split'])
    classes = ('Benign','DDoS-SYN','DoS-SYN','Recon-PortScan','DNS-Spoofing')
    print('=== STEP 679: JOINT FALSE POSITIVE / FALSE NEGATIVE AUDIT ===', flush=True)
    print('Frozen Original vs Step668; manifest train/validation only, rows >=8000. No test, training, threshold change or file writes.', flush=True)
    print(f'Fixed threshold: {th:.9f}', flush=True)
    result = {}
    for split, tag in ((0,'train'),(1,'val')):
        part = mf[mf.split == split].reset_index(drop=True)
        x = np.load(proc/f'X_{tag}.npy', mmap_mode='r')
        y = np.load(proc/f'y_{tag}.npy', mmap_mode='r')
        require(x.ndim == 2 and x.shape[1] == 39 and len(part) == len(x) == len(y), 'Manifest size mismatch: '+tag)
        require(np.array_equal(part.binary_label.to_numpy(), y), 'Manifest label mismatch: '+tag)
        ids = np.flatnonzero(part.row_index.to_numpy() >= 8000)
        c = part.class_id.to_numpy()[ids]
        require(set(np.unique(c)) == set(range(5)), 'Missing class: '+tag)
        require(np.array_equal(y[ids], (c != 0).astype(y.dtype)), 'Class/binary label mismatch')
        # Count only correctness transitions; no packet data, feature values or row identifiers emitted.
        counts = np.zeros((5,4), dtype=np.int64)
        for start in range(0,len(ids),8192):
            ix = ids[start:start+8192]
            z = torch.from_numpy(np.asarray(x[ix],dtype=np.float32))
            require(torch.isfinite(z).all().item(), 'Invalid input')
            truth = y[ix].astype(bool)
            with torch.inference_mode():
                p0 = torch.sigmoid(original.model(z)).numpy()
                p1 = torch.sigmoid(adapter.model(z)).numpy()
            require(np.isfinite(p0).all() and np.isfinite(p1).all(), 'Nonfinite probability')
            a = (p0 >= th) == truth
            b = (p1 >= th) == truth
            # 0 both wrong, 1 repaired, 2 regressed, 3 both correct.
            transition = 2*a.astype(np.int64) + b.astype(np.int64)
            np.add.at(counts, (c[start:start+len(ix)], transition), 1)
        result[tag] = counts
        print(f'\n{tag.upper()} | {len(ids):,} windows',flush=True)
        print('Class              Original err   Step668 err   Fixed   Regressed   Both wrong   N',flush=True)
        for k, name in enumerate(classes):
            wrong, fixed, regressed, correct = counts[k]
            print(f'{name:17s} {wrong+fixed:12,d} {wrong+regressed:13,d} {fixed:7,d} {regressed:11,d} {wrong:12,d} {counts[k].sum():9,d}',flush=True)
        print('Original / Step668 class rates (Benign=FPR; attacks=Recall):',flush=True)
        for k, name in enumerate(classes):
            wrong,fixed,regressed,correct = counts[k]
            old_err = (wrong+fixed)/counts[k].sum()
            new_err = (wrong+regressed)/counts[k].sum()
            old,new = (old_err,new_err) if k == 0 else (1-old_err,1-new_err)
            print(f'  {name:17s} {100*old:7.3f}% -> {100*new:7.3f}%',flush=True)
    print('\nTraining-only hard-example pool sizes (not selected or saved):',flush=True)
    for k in (0,3,4):
        wrong,fixed,regressed,correct = result['train'][k]
        print(f'  {classes[k]}: Step668 errors={wrong+regressed:,}; shared errors={wrong:,}; new errors={regressed:,}',flush=True)
    print('NEXT TARGET: validation FPR <=1%; improve both Recon and DNS recall while retaining SYN and local benign/PortScan gates.',flush=True)
    print('AUDIT COMPLETE. Historical validation is repeatedly inspected, not an independent holdout. No model changes.',flush=True)


if __name__ == '__main__':
    main()
