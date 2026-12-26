"""STEP 670: fresh bounded PortScan regression for the log-timing residual adapter."""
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
    from scapy.all import AsyncSniffer, IP, TCP, wrpcap, get_if_addr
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
    out = root / 'results/local_generalization/step668_fresh_portscan_gate' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True, exist_ok=False)
    # Only the pre-authorized existing host-only lab TCP port range; no configurable scan targets.
    profiles = [('SPARSE_50', list(range(8800,8900,2)), .12), ('REVERSE_80', list(range(8899,8819,-1)), .06)]
    report = {'research_only':True,'deployment_approved':False,'candidate_sha256':CANDIDATE_SHA,'parent_sha256':PARENT_SHA,'scaler_sha256':SCALER_SHA,'threshold':threshold,'tests':[], 'limitations':['Same host-only test environment; not external generalization.', 'Fresh bounded TCP connect probes, scored as offline windows of outbound SYN packets only.', 'Correlated windows from two sessions; no DNS or flood validation.']}
    print('=== STEP 670: LOG-TIMING ADAPTER FRESH PORTSCAN GATE ===',flush=True)
    print('Fixed isolated host-only pair and pre-existing lab range; no live model or firewall modifications.',flush=True)
    for name, ports, delay in profiles:
        require(len(ports)==len(set(ports)) and all(8800<=port<=8899 for port in ports),'Unexpected lab test scope.')
        source = f"import socket,time\nports={ports!r}\nfor port in ports:\n s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n s.settimeout(.25)\n s.connect_ex(('{HOST}',port))\n s.close()\n time.sleep({delay})\nprint('COMPLETED:{len(ports)}',flush=True)"
        print('START:', name,flush=True)
        sniffer=AsyncSniffer(iface=IFACE,filter=f'tcp and src host {VM} and dst host {HOST} and dst portrange 8800-8899',store=True)
        sniffer.start()
        try:
            time.sleep(1);require(sniffer.running,'Npcap capture did not start.')
            proc=subprocess.run(ssh+['python3 -'],input=source,text=True,capture_output=True,timeout=90)
            require(proc.returncode==0 and f'COMPLETED:{len(ports)}' in proc.stdout,'Authorized local probe test failed: '+proc.stderr[-350:])
            time.sleep(1)
        finally:
            captured=list(sniffer.stop()) if sniffer.running else list(getattr(sniffer,'results',[]) or [])
        # Count exactly one initial SYN per expected destination port. Duplicates are excluded.
        first={}
        for packet in captured:
            if IP in packet and TCP in packet and str(packet[IP].src)==VM and str(packet[IP].dst)==HOST and int(packet[TCP].flags)&0x12==0x02 and int(packet[TCP].dport) in ports:
                first.setdefault(int(packet[TCP].dport),packet)
        require(set(first)==set(ports), f'{name}: captured {len(first)}/{len(ports)} unique initial SYN packets; no valid result.')
        packets=sorted(first.values(),key=lambda q:float(q.time));pcap=out/(name.lower()+'.pcap');wrpcap(str(pcap),packets)
        rows=[];prev=None
        for k in range(len(packets)//10):
            q=packets[k*10:(k+1)*10];f=extract_ciciot2023_live_features(q,previous_packet_timestamp=prev);rows.append([f[col] for col in infer.feature_columns]);prev=float(q[-1].time)
        x=torch.from_numpy(infer.scaler.transform(np.asarray(rows,dtype=np.float64)).astype(np.float32));require(torch.isfinite(x).all().item(),'Nonfinite features.')
        result={'name':name,'windows':len(x),'label':'TCP_PORTSCAN','pcap':str(pcap),'pcap_sha256':sha(pcap),'models':{}}
        with torch.inference_mode():
            for model_name,model in models.items():
                probs=torch.sigmoid(model(x)).numpy();result['models'][model_name]={'flagged':int((probs>=threshold).sum()),'min_probability':float(probs.min()),'probabilities':probs.tolist()}
        report['tests'].append(result)
        print(name,'|',' | '.join(f'{k}: {v["flagged"]}/{len(x)} detected, min={v["min_probability"]:.5f}' for k,v in result['models'].items()),flush=True)
    report['pass']=all(x['models']['Step668']['flagged']==x['windows'] for x in report['tests'])
    path=out/'report.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('STEP668 FRESH PORTSCAN GATE:', 'PASS' if report['pass'] else 'FAIL',flush=True)
    print('REPORT:',path,flush=True)
    print('Research only. No production model replacement.',flush=True)


if __name__ == '__main__':
    main()
