"""STEP 672: read-only live diagnostic shadow scoring for the Step668 log-timing residual adapter."""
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
    parser.add_argument('--seconds', type=int, default=180)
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
    require(30<=args.seconds<=600,'Shadow duration must be 30..600 seconds.')
    folder=root/'outputs/ciciot_live_diagnostics';require(folder.is_dir(),'Live diagnostics folder missing.')
    offsets={str(x.resolve()):x.stat().st_size for x in folder.glob('live_features_*.jsonl')}
    out=root/'results/local_generalization/step668_live_shadow'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    journal=out/'predictions.jsonl';summary=out/'summary.json';started=datetime.now(timezone.utc).isoformat();deadline=time.monotonic()+args.seconds
    counts={k:0 for k in models};windows=0;errors=[];disagreements=0;logged_attack=0;logged_unknown=0;original_mismatch=0;sources=set();elapsed=[]
    def save():
        data={'mode':'SHADOW_ONLY_NOT_DEPLOYED','research_only':True,'deployment_approved':False,'candidate_sha256':CANDIDATE_SHA,'threshold':threshold,'started_at_utc':started,'updated_at_utc':datetime.now(timezone.utc).isoformat(),'windows':windows,'attack_counts':counts,'logged_attack':logged_attack,'logged_unknown':logged_unknown,'recomputed_original_disagreements_with_logged':original_mismatch,'step668_vs_step659_disagreements':disagreements,'errors':len(errors),'recent_errors':errors[-10:],'source_files':sorted(sources),'mean_step668_inference_ms':float(np.mean(elapsed)) if elapsed else None,'coverage':'Existing live ML filter only includes host-only TCP port 8765. Diagnostic writer limits records per process. No fresh UDP/ICMP/PortScan live inference claims.','limitations':['Unlabeled shadow windows: no FPR or recall inferred.','No capture, model, threshold, live engine, dashboard or firewall modifications.']}
        tmp=summary.with_suffix('.tmp');tmp.write_text(json.dumps(data,indent=2),encoding='utf-8');tmp.replace(summary)
    print('=== STEP 672: LOG-TIMING ADAPTER LIVE SHADOW ===',flush=True)
    print('Start dashboard monitoring in DRY_RUN and generate normal lab HTTP/TCP traffic. No model replacement.',flush=True)
    print('Watching NEW diagnostics only for',args.seconds,'seconds; existing live ML filter is TCP port 8765.',flush=True)
    print('REPORT:',summary,flush=True)
    last=time.monotonic()
    try:
        while time.monotonic()<deadline:
            for path in sorted(folder.glob('live_features_*.jsonl')):
                key=str(path.resolve())
                try:
                    size=path.stat().st_size;offset=offsets.get(key,0)
                    if size<offset: offsets[key]=size;continue
                    if size<=offset:continue
                    with path.open('rb') as f:
                        f.seek(offset);data=f.read(min(size-offset,4194304))
                    end=data.rfind(b'\n')
                    if end<0:continue
                    for line in data[:end+1].splitlines():
                        if not line.strip():continue
                        try:
                            record=json.loads(line.decode('utf-8-sig'));features=record['features'];row=np.asarray([[float(features[k]) for k in infer.feature_columns]],dtype=np.float64)
                            if not np.isfinite(row).all():raise ValueError('Nonfinite live feature vector.')
                            x=torch.from_numpy(infer.scaler.transform(row).astype(np.float32));scores={}
                            with torch.inference_mode():
                                for name,model in models.items():
                                    t0=time.perf_counter();p=float(torch.sigmoid(model(x)).reshape(-1)[0]);ms=(time.perf_counter()-t0)*1000
                                    if not math.isfinite(p):raise ValueError('Nonfinite score: '+name)
                                    scores[name]={'p':p,'flag':bool(p>=threshold)}
                                    if name=='Step668':elapsed.append(ms)
                            logged=str(record.get('classification','UNKNOWN')).upper();logged_attack+=int(logged=='ATTACK');logged_unknown+=int(logged not in ('ATTACK','BENIGN'))
                            if logged in ('ATTACK','BENIGN'):original_mismatch+=int(scores['Original']['flag']!=(logged=='ATTACK'))
                            disagreements+=int(scores['Step668']['flag']!=scores['Step659']['flag'])
                            for name,value in scores.items():counts[name]+=int(value['flag'])
                            windows+=1;sources.add(key)
                            with journal.open('a',encoding='utf-8') as writer:writer.write(json.dumps({'source_file':key,'source_timestamp':record.get('timestamp'),'logged_class':logged,'scores':scores,'research_only':True})+'\n')
                            print(f'WINDOW {windows} logged={logged} | '+' | '.join(f'{k}={"ATTACK" if v["flag"] else "BENIGN"} ({v["p"]:.5f})' for k,v in scores.items()),flush=True)
                        except Exception as exc:
                            errors.append(f'{path.name}: {type(exc).__name__}: {exc}');print('WINDOW ERROR:',errors[-1],flush=True)
                    offsets[key]=offset+end+1
                except OSError as exc:errors.append(f'{path.name}: {exc}')
            if time.monotonic()-last>=5:
                save();print('STATUS windows=',windows,'Step668 attacks=',counts['Step668'],'errors=',len(errors),flush=True);last=time.monotonic()
            time.sleep(.5)
    except KeyboardInterrupt:
        print('Shadow stopped by user.',flush=True)
    finally:
        save();print('FINAL WINDOWS:',windows,'ATTACK COUNTS:',counts,'ERRORS:',len(errors),flush=True)
        print('Diagnostic consistency:', 'PASS' if windows>0 and not errors and original_mismatch==0 and logged_unknown==0 else 'INCONCLUSIVE or mismatch',flush=True)
        print('REPORT:',summary,flush=True);print('Unlabeled shadow traffic: do not infer recall or FPR. NOT DEPLOYED.',flush=True)


if __name__ == '__main__':
    main()
