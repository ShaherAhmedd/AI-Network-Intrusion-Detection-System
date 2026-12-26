"""STEP 669: fresh benign ICMP/UDP gate for the log-timing residual adapter."""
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
    require(key.is_file(), 'Lab SSH key missing.')
    sys.path.insert(0, str(root / 'src'))
    import numpy as np
    import torch
    from scapy.all import AsyncSniffer, IP, ICMP, UDP, wrpcap, get_if_addr
    from ciciot2023_inference import CICIoT2023Inference
    from ciciot2023_live_features import extract_ciciot2023_live_features
    require(get_if_addr(IFACE) == HOST, 'Ethernet 2 is not the expected host-only IP.')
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
    ssh = ['ssh', '-T', '-i', str(key), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8', f'idsuser@{VM}']
    check = subprocess.run(ssh + ['true'], capture_output=True, text=True, timeout=15)
    require(check.returncode == 0, 'Ubuntu VM/SSH not ready: ' + check.stderr[-350:])
    out = root / 'results/local_generalization/step668_fresh_benign_gate' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True, exist_ok=False)
    profiles = [('ICMP_1P2S', 'icmp', 30, 1.2, []), ('UDP_1P25PPS_40B', 'udp', 30, .8, [40]), ('UDP_3PPS_160B', 'udp', 30, 1/3, [160]), ('UDP_7PPS_512B', 'udp', 30, 1/7, [512]), ('UDP_8PPS_MIXED', 'udp', 40, .125, [44,88,176,352,704])]
    report = {'research_only': True, 'deployment_approved': False, 'candidate_sha256': CANDIDATE_SHA, 'parent_sha256': PARENT_SHA, 'stage2_sha256': STAGE2_SHA, 'scaler_sha256': SCALER_SHA, 'threshold': threshold, 'tests': [], 'limitations': ['Same host-only lab; no external generalization.', 'Only labeled normal ICMP echo requests and UDP datagrams; no flood coverage inferred.', 'Offline 10-packet windows rather than current restricted live inference stream.']}
    print('=== STEP 669: LOG-TIMING ADAPTER FRESH BENIGN GATE ===', flush=True)
    print('Fixed isolated host-only pair; no training, deployment, firewall or live changes.', flush=True)
    for name, proto, count, interval, payload_size in profiles:
        if proto == 'icmp':
            source = f"import subprocess\np=subprocess.run(['ping','-n','-c','{count}','-i','{interval}','-W','1','{HOST}'],capture_output=True,text=True,timeout=90)\nprint('GENERATED:{count}',flush=True)"
            bpf = f'icmp and src host {VM} and dst host {HOST}'
        else:
            source = f"import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nsizes={payload_size!r}\nfor k in range({count}):\n s.sendto(bytes([65+k%26])*sizes[k%len(sizes)],('{HOST}',{UDP_PORT}))\n time.sleep({interval})\ns.close()\nprint('GENERATED:{count}',flush=True)"
            bpf = f'udp and src host {VM} and dst host {HOST} and dst port {UDP_PORT}'
        print('START:', name, flush=True)
        sniffer = AsyncSniffer(iface=IFACE, filter=bpf, store=True)
        sniffer.start()
        try:
            time.sleep(1)
            require(sniffer.running, 'Npcap capture did not start.')
            proc = subprocess.run(ssh + ['python3 -'], input=source, capture_output=True, text=True, timeout=100)
            require(proc.returncode == 0 and f'GENERATED:{count}' in proc.stdout, 'Lab traffic command failed: ' + proc.stderr[-350:])
            time.sleep(1)
        finally:
            captured = list(sniffer.stop()) if sniffer.running else list(getattr(sniffer, 'results', []) or [])
        packets = [x for x in captured if IP in x and str(x[IP].src) == VM and str(x[IP].dst) == HOST and ((proto == 'icmp' and ICMP in x and int(x[ICMP].type) == 8) or (proto == 'udp' and UDP in x and int(x[UDP].dport) == UDP_PORT))]
        require(len(packets) == count, f'{name}: expected exactly {count} matching packets, got {len(packets)}; no valid gate result.')
        if proto=='udp':
            require([len(bytes(x[UDP].payload)) for x in packets]==[payload_size[k%len(payload_size)] for k in range(count)],'Unexpected captured payload sizes.')
        pcap = out / (name.lower() + '.pcap')
        wrpcap(str(pcap), packets)
        rows, prev = [], None
        for k in range(count // 10):
            group = packets[k*10:(k+1)*10]
            feat = extract_ciciot2023_live_features(group, previous_packet_timestamp=prev)
            rows.append([feat[col] for col in infer.feature_columns])
            prev = float(group[-1].time)
        x = torch.from_numpy(infer.scaler.transform(np.asarray(rows, dtype=np.float64)).astype(np.float32))
        require(torch.isfinite(x).all().item(), 'Nonfinite features.')
        result = {'name': name, 'windows': len(x), 'pcap': str(pcap), 'pcap_sha256': sha(pcap), 'models': {}}
        with torch.inference_mode():
            for model_name, model in models.items():
                probs = torch.sigmoid(model(x)).numpy()
                result['models'][model_name] = {'flagged': int((probs >= threshold).sum()), 'max_probability': float(probs.max()), 'probabilities': probs.tolist()}
        report['tests'].append(result)
        print(name, '|', ' | '.join(f'{k}: {v["flagged"]}/{len(x)} flagged, max={v["max_probability"]:.5f}' for k, v in result['models'].items()), flush=True)
    report['pass'] = all(x['models']['Step668']['flagged'] == 0 for x in report['tests'])
    report['stage2_pass'] = all(x['models']['Stage2']['flagged'] == 0 for x in report['tests'])
    path = out / 'report.json'
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('STEP668 FRESH BENIGN GATE:', 'PASS' if report['pass'] else 'FAIL', flush=True)
    print('REPORT:', path, flush=True)
    print('Research only. No production model replacement.', flush=True)


if __name__ == '__main__':
    main()
