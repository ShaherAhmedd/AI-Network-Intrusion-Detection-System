"""Research-only side-by-side comparison of original CICIoT2023 MLP and V1/V2/V3.

Replays saved fresh benign PCAPs and reads existing raw attack-class CSVs.
No network, training, model writes, threshold changes, or deployment.
Raw attack-class CSVs may overlap training and are RETROSPECTIVE, not independent.
Run from project root with its virtualenv Python.
"""
from __future__ import annotations
import copy
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path.cwd()
RESEARCH = ROOT / 'results/local_generalization/research_candidates'
CLASSES = {
    'Benign': ('Benign', 'BenignTraffic'),
    'DDoS_SYN_Flood': ('DDoS-SYN_Flood', 'DDoS_SYN_Flood'),
    'DoS_SYN_Flood': ('DoS-SYN_Flood', 'DoS_SYN_Flood'),
    'Recon_PortScan': ('Recon-PortScan', 'Recon_PortScan', 'PortScan'),
    'DNS_Spoofing': ('DNS_Spoofing', 'DNS-Spoofing'),
}


def fail(message):
    raise SystemExit('ERROR: ' + message)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def score(model, x, threshold):
    model.eval()
    parts = []
    with torch.inference_mode():
        for start in range(0, len(x), 2048):
            v = torch.from_numpy(np.asarray(x[start:start+2048], dtype=np.float32))
            parts.append(torch.sigmoid(model(v).reshape(-1)).cpu().numpy())
    return np.concatenate(parts) >= threshold


def newest(pattern):
    found = sorted(RESEARCH.glob(pattern))
    if not found:
        fail('Candidate checkpoint not found: ' + pattern)
    return found[-1]


def norm(s):
    return str(s).lower().replace('-', '').replace('_', '')


def raw_file(root, aliases):
    all_csv = sorted(root.rglob('*.csv'))
    for alias in aliases:
        for path in all_csv:
            if norm(path.parent.name) == norm(alias) or norm(path.stem).startswith(norm(alias)):
                return path
    return None


def main():
    print('NIDPS V1/V2/V3 SIDE-BY-SIDE — READ ONLY / RESEARCH ONLY')
    print('DRY_RUN; NO TRAINING, NETWORK, MODEL, ENGINE OR FIREWALL CHANGES')
    if not (ROOT/'src/ciciot2023_inference.py').is_file():
        fail('Run from D:\\AI INTRUSION SYSTEM')
    torch.set_num_threads(min(4, torch.get_num_threads()))
    sys.path.insert(0, str(ROOT/'src'))
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    from scapy.all import rdpcap
    inference = CICIoT2023Inference(project_dir=ROOT, device='cpu')
    features = list(inference.feature_columns)
    threshold = float(inference.threshold)
    if len(features) != 39:
        fail('Model does not have 39 features')
    origfile = ROOT/'results/CICIoT2023/MLP/best_mlp.pt'
    original_hash = sha(origfile)
    base = inference.model.cpu().eval()
    files = {
        'V1': newest('*/candidate_mlp_research_only.pt'),
        'V2': newest('candidate_v2_*/candidate_v2_research_only.pt'),
        'V3': newest('candidate_v3_*/candidate_v3_research_only.pt'),
    }
    models = {'Original': base}
    for label, path in files.items():
        data = torch.load(path, map_location='cpu', weights_only=True)
        if data.get('research_only') is not True or data.get('DO_NOT_DEPLOY') is not True:
            fail(label+' is missing research safety markers')
        if data.get('base_model_sha256') != original_hash:
            fail(label+' checkpoint does not match original model SHA256')
        if list(data.get('feature_columns',[])) != features:
            fail(label+' feature order mismatch')
        model = copy.deepcopy(base)
        model.load_state_dict(data['model_state_dict'], strict=True)
        models[label] = model.eval()
        print(label, 'checkpoint:', path)

    rows = []
    raw_roots = [ROOT/'data/CICIoT2023/raw', ROOT/'DATA/CICIoT2023/raw']
    root = next((p for p in raw_roots if p.is_dir()), None)
    if root is None:
        fail('CICIoT2023 raw CSV directory missing')
    for name, aliases in CLASSES.items():
        file = raw_file(root, aliases)
        if file is None:
            print('SKIPPED',name,': missing CSV')
            continue
        raw = pd.read_csv(file, usecols=features, nrows=5000, low_memory=False)
        x = raw[features].apply(pd.to_numeric, errors='coerce').to_numpy(dtype=np.float64,copy=True)
        x = x[np.isfinite(x).all(axis=1)]
        if not len(x):
            print('SKIPPED',name,': zero finite rows')
            continue
        xs = inference.scaler.transform(x).astype(np.float32)
        if not np.isfinite(xs).all():
            fail('Nonfinite scaled features for '+name)
        flags = {label: score(model,xs,threshold) for label,model in models.items()}
        rows.append({'source':'RETROSPECTIVE_RAW_CSV', 'profile':name,'windows':len(xs),
                     **{label:float(f.mean()) for label,f in flags.items()}})

    # Reuse saved evaluation sessions; no fresh traffic and no re-labeling.
    validation_root = ROOT/'results/local_generalization/fresh_validation'
    saved = sorted(p for p in validation_root.glob('*/sessions.json') if p.is_file())
    if not saved:
        fail('No saved fresh-validation sessions.json; no capture will be started')
    latest = saved[-1]
    sessions = json.loads(latest.read_text(encoding='utf-8'))
    if len(sessions) != 3:
        fail('Expected three previously captured fresh benign sessions')
    for entry in sessions:
        if entry.get('label') != 'BENIGN' or entry.get('split') != 'evaluation_only':
            fail('Bad fresh session label/split')
        pcap = Path(entry['pcap'])
        if not pcap.is_file() or sha(pcap) != entry['pcap_sha256']:
            fail('PCAP missing or checksum mismatch: '+str(pcap))
        pkts = rdpcap(str(pcap))
        n = len(pkts)//10
        if n != int(entry['windows_of_10']):
            fail('Session window count mismatch: '+str(pcap))
        records=[]
        for j in range(n):
            prev = None if j == 0 else float(pkts[j*10-1].time)
            records.append(extract_ciciot2023_live_features(pkts[j*10:(j+1)*10], previous_packet_timestamp=prev))
        raw = pd.DataFrame(records)[features].to_numpy(dtype=np.float64,copy=True)
        if not np.isfinite(raw).all():
            fail('Nonfinite fresh session features')
        x = inference.scaler.transform(raw).astype(np.float32)
        flags = {label: score(model,x,threshold) for label,model in models.items()}
        profile = entry.get('profile',{})
        pname = profile.get('name','unknown') if isinstance(profile,dict) else str(profile)
        rows.append({'source':'PREVIOUSLY_OBSERVED_FRESH_LAB','profile':pname, 'windows':n,
                     **{label:float(f.mean()) for label,f in flags.items()}})

    table = pd.DataFrame(rows)
    print('\nATTACK-FLAGGED FRACTION (Benign=FPR; attack classes=recall)')
    print(table[['source','profile','windows','Original','V1','V2','V3']].to_string(index=False,
          formatters={name:lambda value:f'{value*100:.2f}%' for name in models}))
    local = table[table.source=='PREVIOUSLY_OBSERVED_FRESH_LAB']
    print('\nFRESH LAB BENIGN FALSE-ALERT FRACTION (window weighted):')
    for name in models:
        print(name, f"{(local[name]*local.windows).sum()/local.windows.sum():.2%}")
    print('\nNOTE: All rows have been previously observed; raw CSVs may overlap training.')
    print('No independent model-adoption claim can be made from this comparison.')
    print('No files changed. The original and all candidates remain research only. DRY_RUN.')


if __name__=='__main__':
    main()
