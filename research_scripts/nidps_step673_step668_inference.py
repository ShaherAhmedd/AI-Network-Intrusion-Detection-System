"""STEP 673: standalone research-only Step668 inference wrapper and parity audit.

Not installed in the live engine. No capture, deployment, firewall or threshold changes.
"""
import argparse
import copy
import hashlib
import json
import math
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

PARENT_SHA='f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
CANDIDATE_SHA='e257a064608b7205da32c746e42bf08a983ab23333208baddbbd3aace814daf9'
SCALER_SHA='adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(ok, msg):
    if not ok: raise ValueError(msg)


class Step668ResearchInference:
    """Frozen 39-feature contract, research-only input and output; no firewall access."""
    def __init__(self, root, checkpoint, parent_checkpoint):
        self.root=Path(root).resolve(); cp=Path(checkpoint).resolve(); pp=Path(parent_checkpoint).resolve()
        require(sha(cp)==CANDIDATE_SHA and sha(pp)==PARENT_SHA,'Checkpoint hash mismatch.')
        scaler=self.root/'DATA/CICIoT2023/processed/standard_scaler_train_only.joblib'
        require(sha(scaler)==SCALER_SHA,'Scaler hash mismatch.')
        sys.path.insert(0,str(self.root/'src'))
        from ciciot2023_inference import CICIoT2023Inference
        base=CICIoT2023Inference(project_dir=self.root,device='cpu')
        self.feature_columns=list(base.feature_columns); self.scaler=base.scaler; self.threshold=float(base.threshold)
        require(len(self.feature_columns)==39,'Expected 39 feature columns.')
        parent_data=torch.load(pp,map_location='cpu',weights_only=True); ck=torch.load(cp,map_location='cpu',weights_only=True)
        for name,data in [('Parent',parent_data),('Adapter',ck)]:
            require(data.get('research_only') is True and data.get('deployment_approved') is False,name+' not research-only.')
            require(data.get('feature_columns')==self.feature_columns and math.isclose(data['threshold'],self.threshold,rel_tol=0,abs_tol=1e-10),name+' input contract mismatch.')
        require(ck.get('input_checkpoint_sha256')==PARENT_SHA and ck.get('original_scaler_sha256')==SCALER_SHA,'Candidate ancestry mismatch.')
        require(ck.get('architecture')=='FrozenParentLogTimingResidualAdapter_105_64_32_1' and ck.get('residual_max_logit_shift')==8.,'Unexpected adapter architecture.')
        ti=[self.feature_columns.index('Rate'),self.feature_columns.index('IAT')]
        require(ck['timing_indices']==ti and np.allclose(ck['timing_mean'],self.scaler.mean_[ti]) and np.allclose(ck['timing_scale'],self.scaler.scale_[ti]),'Timing reconstruction mismatch.')
        require(ck['timing_multiplier']==[1.,1000.] and np.isfinite(ck['log_mean']).all() and np.isfinite(ck['log_std']).all() and np.all(np.array(ck['log_std'])>0),'Invalid log timing normalization.')
        parent=copy.deepcopy(base.model); parent.load_state_dict(parent_data['model_state_dict'],strict=True); parent.eval()
        class Model(torch.nn.Module):
            def __init__(m):
                super().__init__();m.parent=copy.deepcopy(parent)
                m.parent.load_state_dict(ck['parent_state_dict'],strict=True)
                require(all(torch.equal(v,m.parent.state_dict()[k]) for k,v in parent.state_dict().items()),'Embedded parent mismatch.')
                for k in ['timing_mean','timing_scale','timing_multiplier','log_mean','log_std']:
                    m.register_buffer(k,torch.tensor(ck[k],dtype=torch.float64))
                m.adapter=torch.nn.Sequential(torch.nn.Linear(105,64),torch.nn.SiLU(),torch.nn.Linear(64,32),torch.nn.SiLU(),torch.nn.Linear(32,1))
                m.adapter.load_state_dict(ck['adapter_state_dict'],strict=True)
            def forward(m,x):
                h=m.parent.network[:-1](x);logits=m.parent.network[-1](h).squeeze(1)
                rt=x[:,ti].double()*m.timing_scale+m.timing_mean
                tr=torch.sign(rt)*torch.log1p(torch.abs(rt)*m.timing_multiplier)
                lf=((tr-m.log_mean)/m.log_std).clamp(-10.,10.).float()
                f=torch.cat([x.clamp(-10.,10.),h.clamp(0.,10.),lf],dim=1)
                return logits+8.*torch.tanh(m.adapter(f).squeeze(1))
        self.model=Model().eval()

    @torch.inference_mode()
    def predict(self, frame):
        require(isinstance(frame,pd.DataFrame),'Input must be a DataFrame.')
        require(not frame.columns.duplicated().any(),'Duplicate feature columns.')
        require(all(k in frame.columns for k in self.feature_columns),'Missing input features.')
        raw=frame[self.feature_columns].to_numpy(dtype=np.float64,copy=True)
        require(len(raw)>0 and np.isfinite(raw).all(),'Empty or nonfinite inputs are rejected by research wrapper.')
        x=torch.from_numpy(self.scaler.transform(raw).astype(np.float32))
        require(torch.isfinite(x).all().item(),'Nonfinite transformed inputs.')
        p=torch.sigmoid(self.model(x)).cpu().numpy()
        require(np.isfinite(p).all(),'Nonfinite model scores.')
        pred=(p>=self.threshold).astype(np.uint8)
        return pd.DataFrame({'attack_probability':p,'prediction':pred,'label':np.where(pred==1,'Attack','Benign')},index=frame.index)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');ap.add_argument('--checkpoint',required=True);ap.add_argument('--parent',required=True);args=ap.parse_args()
    root=Path(args.root).resolve();torch.set_num_threads(2)
    model=Step668ResearchInference(root,args.checkpoint,args.parent)
    from scapy.all import PcapReader,IP
    from ciciot2023_live_features import extract_ciciot2023_live_features
    paths=[root/'results/local_generalization/step668_fresh_benign_gate/20261225T170344917167Z/report.json',root/'results/local_generalization/step668_fresh_portscan_gate/20261225T170808743370Z/report.json']
    records=[];checks=[]
    print('=== STEP 673: STANDALONE STEP668 INFERENCE PARITY AUDIT ===',flush=True)
    print('Verified adapter, parent and scaler hashes. Research only; no production changes.',flush=True)
    for report in paths:
        data=json.loads(report.read_text());require(data['candidate_sha256']==CANDIDATE_SHA and data['pass'] is True,'Gate report mismatch.')
        for item in data['tests']:
            pcap=Path(item['pcap']);require(sha(pcap)==item['pcap_sha256'],'PCAP hash mismatch.')
            with PcapReader(str(pcap)) as rd: pk=list(rd)
            require(len(pk)==10*item['windows'] and all(IP in p for p in pk),'PCAP size/scope mismatch.')
            rows=[];prev=None
            for k in range(item['windows']):
                q=pk[k*10:(k+1)*10];rows.append(extract_ciciot2023_live_features(q,previous_packet_timestamp=prev));prev=float(q[-1].time)
            actual=model.predict(pd.DataFrame(rows)).attack_probability.to_numpy();expected=np.asarray(item['models']['Step668']['probabilities'])
            delta=float(np.max(np.abs(actual-expected)));ok=delta<=1e-5 and np.array_equal(actual>=model.threshold,expected>=model.threshold)
            checks.append({'name':item['name'],'windows':len(rows),'maximum_probability_difference':delta,'pass':bool(ok)})
            records.extend(rows);print(f'{item["name"]}: {len(rows)} windows | max absolute difference={delta:.8g} | {"PASS" if ok else "FAIL"}',flush=True)
    # Match existing shadow journal entries to original feature diagnostic records by timestamp.
    shadow=root/'results/local_generalization/step668_live_shadow/20261225T171219442071Z/predictions.jsonl'
    entries=[json.loads(line) for line in shadow.read_text().splitlines() if line.strip()]
    require(len(entries)==8,'Unexpected shadow window count.')
    cache={};deltas=[];pred_ok=True
    for e in entries:
        source=Path(e['source_file']).resolve(); require(source.parent==(root/'outputs/ciciot_live_diagnostics').resolve() and source.name.startswith('live_features_'),'Unexpected shadow source location.')
        if source not in cache:cache[source]={r['timestamp']:r for r in (json.loads(line) for line in source.read_text(encoding='utf-8-sig').splitlines() if line.strip())}
        raw=cache[source][e['source_timestamp']]['features'];actual=float(model.predict(pd.DataFrame([raw])).attack_probability.iloc[0]);expected=float(e['scores']['Step668']['p'])
        deltas.append(abs(actual-expected));pred_ok &= (actual>=model.threshold)==(expected>=model.threshold);records.append(raw)
    delta=float(max(deltas));ok=delta<=1e-5 and pred_ok;checks.append({'name':'live_shadow','windows':len(entries),'maximum_probability_difference':delta,'pass':bool(ok)})
    print(f'LIVE SHADOW: {len(entries)} windows | max absolute difference={delta:.8g} | {"PASS" if ok else "FAIL"}',flush=True)
    # Measure single-window latency on existing inputs, not on the capture engine.
    for _ in range(5):model.predict(pd.DataFrame([records[0]]))
    times=[]
    for r in records:
        t=time.perf_counter();model.predict(pd.DataFrame([r]));times.append((time.perf_counter()-t)*1000)
    # An invalid input must fail explicitly, not be silently treated as benign.
    invalid_rejected=False
    try:model.predict(pd.DataFrame([{}]))
    except ValueError:invalid_rejected=True
    result=all(x['pass'] for x in checks) and invalid_rejected
    data={'research_only':True,'deployment_approved':False,'candidate_sha256':CANDIDATE_SHA,'parent_sha256':PARENT_SHA,'scaler_sha256':SCALER_SHA,'threshold':model.threshold,'checks':checks,'invalid_input_rejected':invalid_rejected,'windows':len(records),'median_cpu_ms_per_window':float(np.median(times)),'p95_cpu_ms_per_window':float(np.percentile(times,95)),'pass':result,'limitations':['Parity on existing recorded evidence only; not new network or external validation.','Latency measured for standalone CPU DataFrame inference, not full live pipeline.','Wrapper rejects malformed/nonfinite inputs; production engine integration not performed.']}
    out=root/'results/local_generalization/step668_inference_parity'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False);rp=out/'report.json';rp.write_text(json.dumps(data,indent=2),encoding='utf-8')
    print('TOTAL WINDOWS:',len(records),'INVALID INPUT REJECTED:',invalid_rejected,flush=True)
    print(f'CPU median={np.median(times):.3f} ms/window | p95={np.percentile(times,95):.3f} ms/window',flush=True)
    print('PARITY GATE:', 'PASS' if result else 'FAIL',flush=True);print('REPORT:',rp,flush=True)
    print('Research-only wrapper. No model, engine, dashboard or firewall modifications.',flush=True)


if __name__=='__main__':main()
