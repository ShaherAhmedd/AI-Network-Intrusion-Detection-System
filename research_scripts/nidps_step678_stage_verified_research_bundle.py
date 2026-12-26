"""STEP 678: build a separate verified Step668 research bundle in the NIDPS project."""
import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime,timezone
from pathlib import Path

PARENT_SHA='f1a3c2fc4de0eac19364b323135077e97263302ffd4c7a281b5030b57cb6f84a'
CANDIDATE_SHA='e257a064608b7205da32c746e42bf08a983ab23333208baddbbd3aace814daf9'
SCALER_SHA='adfe3062efb336185d81a1fa5a0b750b05b3b9b1266fd25c2bf475487b5b0392'


def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def require(ok,msg):
    if not ok:raise RuntimeError(msg)


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--root',default='.');a.add_argument('--parent',required=True);a.add_argument('--checkpoint',required=True);args=a.parse_args()
    root=Path(args.root).resolve();source=Path(__file__).resolve().parent;parent=Path(args.parent).resolve();candidate=Path(args.checkpoint).resolve()
    require(sha(parent)==PARENT_SHA and sha(candidate)==CANDIDATE_SHA,'Checkpoint hash mismatch.')
    require(sha(root/'DATA/CICIoT2023/processed/standard_scaler_train_only.joblib')==SCALER_SHA,'Scaler hash mismatch.')
    target=root/'research_step668';require(not target.exists(),'research_step668 already exists; refusing to overwrite.')
    engine=root/'src/live_detection.py';engine_hash=sha(engine)
    files=['nidps_step673_step668_inference.py','nidps_step675_protocol_window_adapter.py','nidps_step676_live_benign_sidecar_gate.py','nidps_step677_live_mixed_sidecar_gate.py','nidps_step669_log_timing_fresh_benign_gate.py','nidps_step670_log_timing_fresh_portscan_gate.py','nidps_step671_manifest_test_audit.py','nidps_step672_log_timing_live_shadow.py','nidps_step674_engine_contract_preflight.py']
    for name in files:require((source/name).is_file(),'Missing validated script: '+name)
    results=root/'results/local_generalization'
    reports={
        'step668_training.json':'pytorch_log_timing_residual_adapter_step668/20261225T170115741509Z/report.json',
        'step669_fresh_benign.json':'step668_fresh_benign_gate/20261225T170344917167Z/report.json',
        'step670_fresh_portscan.json':'step668_fresh_portscan_gate/20261225T170808743370Z/report.json',
        'step671_manifest_test.json':'step668_manifest_test_audit/20261225T171041523258Z/report.json',
        'step672_live_shadow.json':'step668_live_shadow/20261225T171219442071Z/summary.json',
        'step673_inference_parity.json':'step668_inference_parity/20261225T172003954675Z/report.json',
        'step674_engine_preflight.json':'step668_engine_contract_preflight/20261225T172738421717Z/report.json',
        'step675_offline_router.json':'step668_protocol_window_adapter/20261225T172948300585Z/report.json',
        'step676_live_benign.json':'step668_live_benign_sidecar/20261225T173148427159Z/report.json',
        'step677_live_mixed.json':'step668_live_mixed_sidecar/20261225T173357995271Z/report.json',
    }
    evidence={name:json.loads((results/rel).read_text()) for name,rel in reports.items()}
    for name in ['step669_fresh_benign.json','step670_fresh_portscan.json','step673_inference_parity.json','step675_offline_router.json','step676_live_benign.json','step677_live_mixed.json']:
        require(evidence[name].get('pass') is True,'Evidence gate failed: '+name)
    require(evidence['step668_training.json']['saved_sha256']==CANDIDATE_SHA and evidence['step671_manifest_test.json']['diagnostic_pass'] is True,'Training/test result mismatch.')
    require(evidence['step672_live_shadow.json']['windows']==8 and evidence['step672_live_shadow.json']['errors']==0,'Shadow mismatch.')
    require(evidence['step674_engine_preflight.json']['status']=='CONTRACT PASS WITH INTEGRATION BLOCKERS','Engine preflight mismatch.')
    # Fresh separate directory; original project paths never replaced.
    target.mkdir();(target/'checkpoints').mkdir();(target/'evidence').mkdir()
    copied=[]
    def copy(src,dest):
        require(not dest.exists(),'Refusing to overwrite '+str(dest));shutil.copy2(src,dest);require(sha(src)==sha(dest),'Copy hash mismatch: '+str(dest));copied.append({'file':str(dest.relative_to(target)).replace('\\','/'),'sha256':sha(dest)})
    parent_dest=target/'checkpoints'/parent.name;candidate_dest=target/'checkpoints'/candidate.name
    copy(parent,parent_dest);copy(candidate,candidate_dest)
    for name in files:copy(source/name,target/name)
    for name,rel in reports.items():copy(results/rel,target/'evidence'/name)
    # Reload the packaged modules (not workspace originals) and check the saved mixed live capture.
    sys.path.insert(0,str(target))
    import numpy as np
    import torch
    from scapy.all import PcapReader
    from nidps_step673_step668_inference import Step668ResearchInference
    from nidps_step675_protocol_window_adapter import ProtocolWindowAdapter
    require(Path(sys.modules['nidps_step673_step668_inference'].__file__).resolve().parent==target,'Wrong inference module imported.')
    require(Path(sys.modules['nidps_step675_protocol_window_adapter'].__file__).resolve().parent==target,'Wrong router module imported.')
    torch.set_num_threads(2);infer=Step668ResearchInference(root,candidate_dest,parent_dest);router=ProtocolWindowAdapter(infer)
    mixed=evidence['step677_live_mixed.json'];pcap=Path(mixed['pcap']);require(sha(pcap)==mixed['pcap_sha256'],'Mixed evidence PCAP hash mismatch.')
    events=[]
    with PcapReader(str(pcap)) as rd:
        for packet in rd:
            item=router.add(packet)
            if item:events.append(item)
    old=mixed['events'];require(len(events)==len(old)==12,'Mixed package replay count mismatch.')
    maxdiff=max(abs(e['attack_probability']-o['attack_probability']) for e,o in zip(events,old))
    require(maxdiff<=1e-5 and all(e['classification']==o['classification'] and e['protocol']==o['protocol'] and e['prevention_eligible'] is False for e,o in zip(events,old)),'Package replay mismatch.')
    require(sha(engine)==engine_hash,'Original engine changed unexpectedly.')
    readme=target/'README.md';readme.write_text('''# NIDPS Step668 — verified research sidecar

Research-only, deployment_approved=False. Parent is frozen Step659 plus a learned log-timing neural residual adapter. Original live engine and dashboard remain unchanged. No prevention or real firewall action is connected to this sidecar.

## Run from the original NIDPS root (PowerShell, .venv activated)

```powershell
$b = Join-Path (Get-Location) 'research_step668'
python "$b\\nidps_step676_live_benign_sidecar_gate.py" --parent "$b\\checkpoints\\nidps_step659_manifest_fpr_candidate_research_only.pt" --checkpoint "$b\\checkpoints\\mlp_log_timing_residual_candidate_research_only.pt"
```

For the authorized isolated mixed lab gate, substitute `nidps_step677_live_mixed_sidecar_gate.py` for the benign-gate script. The two gate scripts are independent, bounded demonstrations; stop existing dashboard monitoring first.

## Recorded evidence

- Fresh offline benign gate: 0/16 flagged; fresh offline PortScan: 13/13 detected.
- Historical manifest test (286,921 rows): 94.963% accuracy, 99.565% precision, 92.827% recall, 96.078% F1; benign FPR 0.803%.
- Live shadow: 8 windows, zero errors (unlabeled, TCP 8765 only).
- Inference parity: 37/37, standalone CPU median 1.197 ms/window and p95 1.522 ms/window.
- Isolated protocol router: 29/29 replay windows, including ICMP.
- Live benign sidecar: 14/14 benign, zero drops/errors.
- Live mixed sidecar: 6/6 TCP PortScan windows flagged; 0/3 benign UDP and 0/3 benign ICMP windows flagged, zero drops/errors.

## Limitations

This bundle depends on the original project source feature extractor, original scaler, Python environment, Npcap, existing lab script and host-only VM setup. Evidence JSONs refer to existing PCAPs that remain in the original project. It is not a portable standalone application. The same host-only sessions contain correlated windows, and the historical manifest split is not external validation. Live evidence is limited to selected lab channels. Recon and DNS-Spoofing historical recall remain limited (42.876% and 71.773%). No broad flood, DNS, or real prevention claims are justified by these lab gates. Multi-flow windows are not reliable attacker attribution.
''',encoding='utf-8');copied.append({'file':'README.md','sha256':sha(readme)})
    manifest={'research_only':True,'deployment_approved':False,'created_utc':datetime.now(timezone.utc).isoformat(),'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA,'original_scaler_sha256':SCALER_SHA,'original_engine_sha256_unchanged':engine_hash,'packaged_mixed_replay_windows':len(events),'packaged_mixed_replay_max_probability_difference':maxdiff,'files':copied,'source_project_required':True,'pass':True}
    dest=target/'bundle_manifest.json';dest.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print('=== STEP 678: VERIFIED STEP668 RESEARCH BUNDLE ===',flush=True)
    print('BUNDLE:',target,flush=True);print('HASH-VERIFIED FILES:',len(copied),flush=True)
    print('PACKAGED MIXED REPLAY:',len(events),'windows; max probability difference=',maxdiff,flush=True)
    print('ENGINE SHA256 UNCHANGED:',engine_hash,flush=True);print('MANIFEST:',dest,flush=True)
    print('RESEARCH BUNDLE GATE: PASS | NOT DEPLOYED.',flush=True)


if __name__=='__main__':main()
