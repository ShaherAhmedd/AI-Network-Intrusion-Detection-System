"""STEP 662: read-only comparison of stored, labeled normal UDP captures."""
import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

STAGE2_SHA = '4135e2e1db857e6b6e23b99c97a542064b6fd7c4ba134fd9e0d5320af6a05677'
NEW_SHA = 'f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
SCALER_SHA = 'adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit('ERROR: ' + message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='.')
    ap.add_argument('--checkpoint', required=True)
    args = ap.parse_args()
    root = Path(args.root).resolve()
    new = Path(args.checkpoint).resolve()
    stage2 = root / 'results/local_generalization/pytorch_icmp_repair_stage2/20261225T024256033213Z/mlp_icmp_candidate_research_only.pt'
    scaler = root / 'DATA/CICIoT2023/processed/standard_scaler_train_only.joblib'
    old_report = root / 'results/local_generalization/pytorch_stage2_fresh_benign/20261225T155109008351Z/report.json'
    new_report = root / 'results/local_generalization/step659_fresh_benign_gate/20261225T163656056792Z/report.json'
    for path, expected in [(stage2, STAGE2_SHA), (new, NEW_SHA), (scaler, SCALER_SHA)]:
        require(path.is_file() and sha(path) == expected, 'Hash mismatch: ' + str(path))
    sys.path.insert(0, str(root / 'src'))
    import numpy as np
    import torch
    from scapy.all import PcapReader, IP, UDP
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    torch.set_num_threads(2)
    inf = CICIoT2023Inference(project_dir=root, device='cpu')
    columns = inf.feature_columns
    require(len(columns) == 39, 'Feature schema mismatch')
    models = {'Original': inf.model.eval()}
    for name, path in [('Stage2', stage2), ('Step659', new)]:
        ck = torch.load(path, map_location='cpu', weights_only=True)
        require(ck.get('research_only') is True and ck.get('deployment_approved') is False, 'Checkpoint safety flags missing')
        require(ck.get('feature_columns') == columns and abs(ck['threshold'] - inf.threshold) < 1e-10, 'Checkpoint contract mismatch')
        model = copy.deepcopy(inf.model)
        model.load_state_dict(ck['model_state_dict'], strict=True)
        models[name] = model.eval()
    old = next(x for x in json.loads(old_report.read_text())['tests'] if x['name'] == 'NORMAL_UDP_5PPS')
    fresh = [x for x in json.loads(new_report.read_text())['tests'] if x['name'].startswith('UDP_')]
    require(len(fresh) == 3, 'Missing STEP 661 UDP profiles')
    profiles = [('OLD_UDP_5PPS', Path(old['pcap']), old['scored_windows'], '41f4b7bb6213efde290ef74b1b773c4268ad5ab2eff7537779be08ebcabcc586')]
    profiles += [(x['name'], Path(x['pcap']), x['windows'], x['pcap_sha256']) for x in fresh]

    @torch.inference_mode()
    def score(z):
        x = torch.from_numpy(z.astype(np.float32))
        return {k: torch.sigmoid(m(x)).numpy() for k, m in models.items()}

    print('=== STEP 662: NORMAL UDP FEATURE DRIFT AUDIT (READ ONLY) ===')
    print('Original threshold:', inf.threshold, '| No traffic generation, training, deployment or file changes.')
    ref = None
    for name, path, n, digest in profiles:
        require(sha(path) == digest, 'PCAP hash mismatch: ' + str(path))
        with PcapReader(str(path)) as rd:
            packets = list(rd)
        require(len(packets) == 10*n, f'Unexpected capture size: {name}')
        require(all(IP in x and UDP in x and str(x[IP].src) == '192.168.56.101' and str(x[IP].dst) == '192.168.56.1' and int(x[UDP].dport) == 8798 for x in packets), 'Unexpected packet scope')
        rows, prev = [], None
        for k in range(n):
            q = packets[k*10:(k+1)*10]
            fv = extract_ciciot2023_live_features(q, previous_packet_timestamp=prev)
            rows.append([fv[col] for col in columns]); prev = float(q[-1].time)
        raw = np.asarray(rows, dtype=np.float64)
        z = inf.scaler.transform(raw)
        require(np.isfinite(z).all(), 'Nonfinite features')
        probs = score(z)
        payload = np.asarray([len(bytes(x[UDP].payload)) for x in packets])
        gaps = np.diff([float(x.time) for x in packets])
        print(f'\n{name} | windows={n} | median payload={np.median(payload):.1f} bytes | median IAT={np.median(gaps):.5f}s')
        for k, v in probs.items():
            print(f'  {k:9s}: {int((v >= inf.threshold).sum())}/{n} flagged | p median={np.median(v):.5f}, max={v.max():.5f}')
        if ref is None:
            ref = (raw, z)
        else:
            r0, z0 = ref
            delta = np.median(z, axis=0) - np.median(z0, axis=0)
            print('  Top standardized median shifts vs previous benign 5PPS:')
            for j in np.argsort(np.abs(delta))[::-1][:10]:
                print(f'    {columns[j]:20s} raw old={np.median(r0[:,j]):.6g}, new={np.median(raw[:,j]):.6g}, scaled delta={delta[j]:+.5f}')
            # Strictly diagnostic synthetic hybrid inputs; not traffic or deployable predictions.
            print('  Feature-family sensitivity (old medians substituted, diagnostic nonphysical hybrids):')
            for family, names in [('SIZE', ['Tot sum','Min','Max','AVG','Std','Tot size','Variance']), ('TIMING', ['Rate','IAT']), ('SIZE+TIMING', ['Tot sum','Min','Max','AVG','Std','Tot size','Variance','Rate','IAT'])]:
                ids = [columns.index(x) for x in names]
                hybrid = z.copy(); hybrid[:,ids] = np.median(z0[:,ids],axis=0)
                s = score(hybrid)
                print(f'    {family:12s} Stage2 median={np.median(s["Stage2"]):.5f} | Step659 median={np.median(s["Step659"]):.5f}')
    print('\nCaveat: small correlated captures; shifts and synthetic substitutions do not establish causality or independent validation.')
    print('No files modified. No new model selected.')


if __name__ == '__main__':
    main()
