"""Step709: frozen paired cross-capture diagnostic on historical CICIoT2023 validation."""
import argparse,json
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step697_cross_capture_scenario_diagnostic import TARGET,CLASSES,eligible
from nidps_step686_packet_feature_preflight import FEATURES
from nidps_step696_flow_consensus_holdout_audit import load_frozen,predict,MANIFEST,EXPECTED_SHA
from nidps_step706_frozen_new_device_gate import load_new,NEW_SHA
from nidps_step688_context_deep_network import require,sha

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2);mp=root/MANIFEST
    old,os,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')));new,ns=load_new(root)
    target=root/TARGET;doc=json.loads(target.read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True
            and doc['label_scope']=='capture_scenario_weak_labels' and doc['classes']==CLASSES
            and doc['feature_names']==list(FEATURES) and doc['window_size']==10 and
            doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),
            'Target dataset contract mismatch')
    print('=== STEP 709: FROZEN PAIRED CICIoT2023 SCENARIO DIAGNOSTIC ===',flush=True)
    print('Historical validation only; common all-IPv4 TCP/UDP window eligibility; no holdout access, training or tuning.',flush=True)
    print('Scenario flag fractions are NOT packet-level FPR/recall. DNS-Spoofing is out of scope.',flush=True)
    aggregate={c:Counter() for c in CLASSES}
    sources=[]
    for item in doc['files']:
        if item['split']!='validation':continue
        c=item['scenario_class'];require(CLASSES[c]==item['class_id'],'Scenario class mismatch')
        path=target.parent/item['file'];require(path.resolve().parent==target.parent.resolve() and sha(path)==item['sha256'],'Artifact integrity failure')
        with np.load(path,allow_pickle=False) as z:
            x=z['X'];y=z['y']
            require(x.shape==(item['windows'],28) and y.shape==(len(x),) and np.all(y==CLASSES[c]) and np.isfinite(x).all() and np.all(x>=0),'Invalid target data')
            base=eligible(x);mask=base & np.isclose(x[:,FEATURES.index('ipv4_fraction')],1,atol=1e-6)
            n=int(mask.sum());a=predict(old,os,x[mask]) if n else np.empty(0,bool);b=predict(new,ns,x[mask]) if n else np.empty(0,bool)
            counts={'total':len(x),'eligible':n,'excluded':len(x)-n,'ipv4_contract_additional_exclusion':int(base.sum())-n,
                    'step695_flags':int(a.sum()),'step705_flags':int(b.sum()),
                    'both_flags':int((a&b).sum()),'only_step695':int((a&~b).sum()),'only_step705':int((~a&b).sum())}
            aggregate[c].update(counts);sources.append({'source_index':item['source_index'],'scenario':c,**counts})
    result={}
    for c,v in aggregate.items():
        require(v['total']==doc['counts']['validation'][c] and v['total']>0 and v['eligible']>0,'Validation count mismatch')
        require(v['both_flags']+v['only_step695']==v['step695_flags'] and v['both_flags']+v['only_step705']==v['step705_flags'],'Paired accounting mismatch')
        n=v['eligible'];r={**dict(v),'coverage':n/v['total'],'step695_flag_fraction':v['step695_flags']/n,'step705_flag_fraction':v['step705_flags']/n}
        result[c]=r
        print(f'{c:17s} eligible {n:,}/{v["total"]:,} | Step695 {v["step695_flags"]:,}/{n:,} ({100*r["step695_flag_fraction"]:.3f}%) | Step705 {v["step705_flags"]:,}/{n:,} ({100*r["step705_flag_fraction"]:.3f}%)',flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step709_paired_ciciot2023_diagnostic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'step695_sha256':EXPECTED_SHA,'step705_sha256':NEW_SHA,
        'threshold':ns['threshold'],'target_manifest_sha256':sha(target),'target_split':'validation','target_holdout_opened':False,
        'results':result,'sources':sources,
        'limitations':['Historical CICIoT2023 validation previously inspected; not pristine external validation.',
         'Capture scenario labels are not verified maliciousness; flag percentages are not FPR or recall.',
         'Consecutive eligible IP windows differ from raw-record training contract; common strict IPv4/TCP/UDP filter only reduces discrepancy.',
         'Strict IPv4 gate additionally excludes IPv6 relative to Step697. DNS-Spoofing is descriptive only.',
         'No tuning, no production deployment.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('DIAGNOSTIC COMPLETE. No model replacement or firewall changes.',flush=True)
if __name__=='__main__':main()
