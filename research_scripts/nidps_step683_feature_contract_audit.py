"""Read-only audit of available features and aggregate cross-label overlap."""
import argparse
import csv
from pathlib import Path

import numpy as np
import pandas as pd


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def overlap(x, c, decimals):
    """Group equal byte representations; rounded results are diagnostic only."""
    a = np.ascontiguousarray(x, dtype=np.float32).copy()
    if decimals is not None:
        np.round(a, decimals=decimals, out=a)
    a[a == 0] = 0.0  # canonicalize negative zero
    keys = a.view(np.dtype((np.void, a.shape[1] * a.dtype.itemsize))).ravel()
    _, inv = np.unique(keys, return_inverse=True)
    inv = inv.reshape(-1)
    counts = np.zeros((int(inv.max())+1, 3), dtype=np.int64)
    # c has already been mapped to Benign, Recon, DNS in this audit.
    np.add.at(counts, (inv, c), 1)
    present = counts > 0
    mixed = present[:, 0] & (present[:, 1] | present[:, 2])
    binary_min = np.minimum(counts[:, 0], counts[:, 1] + counts[:, 2]).sum()
    return {
        'groups': len(counts),
        'mixed': int(mixed.sum()),
        'rows': counts[mixed].sum(axis=0),
        'binary_min': int(binary_min),
        'total': counts.sum(axis=0),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    root = Path(ap.parse_args().root).resolve()
    data = root/'DATA/CICIoT2023'
    proc = data/'processed'
    print('=== STEP 683: FEATURE CONTRACT / LABEL OVERLAP AUDIT ===', flush=True)
    print('Research only: train/validation rows >=8000, aggregate counts; no test arrays, training, threshold changes or files written.', flush=True)
    print('\nAVAILABLE ORIGINAL SOURCE DATA', flush=True)
    sources = sorted((data/'raw').rglob('*.csv'))
    require(len(sources) > 0, 'No source CSV files found')
    headers = []
    for path in sources:
        with path.open('r', encoding='utf-8-sig', newline='') as stream:
            fields = next(csv.reader(stream))
        headers.append(fields)
        print(f'{path.parent.name:12s} {path.name:36s} columns={len(fields)}', flush=True)
    require(all(h == headers[0] for h in headers), 'CSV schemas differ')
    names = headers[0]
    pcap_count = sum(p.suffix.lower() in ('.pcap', '.pcapng') for p in data.rglob('*') if p.is_file())
    print('Same source CSV schema:', len(names), 'columns; original dataset PCAP files under CICIoT2023:', pcap_count, flush=True)
    print('Note: .pcap.csv is an aggregated CSV, not raw packets.', flush=True)
    mf = pd.read_csv(proc/'split_manifest_v2.csv', usecols=['file_id','row_index','class_id','binary_label','split'])
    class_names = ['Benign','DDoS-SYN','DoS-SYN','Recon-PortScan','DNS-Spoofing']
    eligible = mf[(mf.split.isin([0,1])) & (mf.row_index >= 8000)]
    print('\nSOURCE FILE COVERAGE (historical train/validation)', flush=True)
    for k, name in enumerate(class_names):
        tr = set(eligible[(eligible.split==0)&(eligible.class_id==k)].file_id)
        va = set(eligible[(eligible.split==1)&(eligible.class_id==k)].file_id)
        print(f'{name:17s} train_sources={len(tr)} val_sources={len(va)} shared_sources={len(tr&va)}', flush=True)
    print('Adjacent windows cannot be assumed independent; source overlap constrains temporal-model validation.', flush=True)
    train_constant = None
    for split, tag in ((0,'train'),(1,'val')):
        part = mf[mf.split==split].reset_index(drop=True)
        x = np.load(proc/f'X_{tag}.npy', mmap_mode='r')
        y = np.load(proc/f'y_{tag}.npy', mmap_mode='r')
        require(x.ndim == 2 and x.shape[1] == len(names) and len(x) == len(y) == len(part), 'Array/manifest mismatch')
        require(np.array_equal(y, part.binary_label.to_numpy()), 'Label mismatch')
        require(np.array_equal(y, (part.class_id.to_numpy()!=0).astype(y.dtype)), 'Binary/class mapping mismatch')
        ids = np.flatnonzero((part.row_index.to_numpy()>=8000)&np.isin(part.class_id.to_numpy(),[0,3,4]))
        raw_classes = part.class_id.to_numpy()[ids]
        c = np.searchsorted([0,3,4], raw_classes)
        z = np.asarray(x[ids], dtype=np.float32)
        require(np.isfinite(z).all(), 'Nonfinite dataset features')
        constant = np.ptp(z,axis=0)==0
        if tag=='train': train_constant=constant
        print(f'\n{tag.upper()} | weak classes + benign only: {len(z):,} rows | constant columns in this subset: {int(constant.sum())}/{z.shape[1]}',flush=True)
        print('Representation       mixed groups  benign rows  recon rows    DNS rows  min binary errors (empirical cells)',flush=True)
        for d in (None,4,3,2):
            res = overlap(z,c,d)
            label='exact float32' if d is None else f'rounded {d} decimals'
            b,r,dns=res['rows']
            print(f'{label:20s} {res["mixed"]:12,d} {b:12,d} {r:11,d} {dns:11,d} {res["binary_min"]:12,d}',flush=True)
            print('  fraction in mixed groups B/R/DNS:', ' / '.join(f'{100*a/n:.3f}%' for a,n in zip(res['rows'],res['total'])),flush=True)
        del z
    print('\nINTERPRETATION:',flush=True)
    print('- Exact equal standardized inputs with opposing binary labels cannot be distinguished deterministically from those inputs alone.',flush=True)
    print('- Rounded groups measure representation sensitivity only; they are NOT proof that the unrounded features are inseparable.',flush=True)
    print('- Counts are empirical within each historical split, not a population or irreducible external error bound.',flush=True)
    print('- No temporal or richer packet model should be validated by merely reshuffling adjacent rows from these same capture files.',flush=True)
    print('AUDIT COMPLETE | No model selected, trained or deployed.',flush=True)


if __name__=='__main__':
    main()
