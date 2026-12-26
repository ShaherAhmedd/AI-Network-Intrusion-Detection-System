"""Step 697: frozen cross-capture scenario diagnostic; no fitting or threshold selection."""
import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step686_packet_feature_preflight import FEATURES
from nidps_step688_context_deep_network import sha, require
from nidps_step696_flow_consensus_holdout_audit import load_frozen, predict, MANIFEST, EXPECTED_SHA

TARGET='results/local_generalization/step687_context_dataset/20261225T193734737108Z/manifest.json'
CLASSES={'Benign':0,'Recon-PortScan':1,'DNS-Spoofing':2}
HOLDOUT_REPORT='results/local_generalization/step696_flow_consensus_holdout_audit/20261226T010449069282Z/report.json'

def eligible(x):
    tcp=x[:,FEATURES.index('tcp_fraction')]
    udp=x[:,FEATURES.index('udp_fraction')]
    icmp=x[:,FEATURES.index('icmp_fraction')]
    decoded=x[:,FEATURES.index('transport_decoded_fraction')]
    return (icmp==0)&np.isclose(tcp+udp,1,atol=1e-6)&np.isclose(decoded,1,atol=1e-6)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve();torch.set_num_threads(2)
    engine=root/'src/live_detection.py';before=sha(engine)
    mp=root/MANIFEST;model,state,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')))
    h=json.loads((root/HOLDOUT_REPORT).read_text(encoding='utf-8'))
    require(h['pass'] is True and h['checkpoint_sha256']==EXPECTED_SHA and h['manifest_sha256']==sha(mp),'Frozen holdout diagnostic mismatch')
    target=root/TARGET;doc=json.loads(target.read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True and doc['label_scope']=='capture_scenario_weak_labels','Target manifest mismatch')
    require(doc['classes']==CLASSES and doc['feature_names']==list(FEATURES) and doc['window_size']==10 and doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step686_packet_feature_preflight.py')),'Target feature contract mismatch')
    print('=== STEP 697: FROZEN CROSS-CAPTURE SCENARIO DIAGNOSTIC ===',flush=True)
    print('Step695 epoch 2, fixed checkpoint/scaler/threshold; CICIoT2023 historical validation only. No target holdout access.',flush=True)
    print('Only windows of ten decoded TCP/UDP packets scored. Scenario labels are NOT verified packet/window labels; rates are flag fractions, NOT detection recall/FPR.',flush=True)
    aggregate={c:Counter() for c in CLASSES};sources=[]
    for item in doc['files']:
        if item['split']!='validation':continue
        c=item['scenario_class'];require(CLASSES[c]==item['class_id'],'Scenario class mismatch')
        path=target.parent/item['file'];require(path.resolve().parent==target.parent.resolve() and sha(path)==item['sha256'],'Target artifact hash mismatch')
        with np.load(path,allow_pickle=False) as z:
            x=z['X'];y=z['y']
            require(x.shape==(item['windows'],28) and y.shape==(len(x),) and np.all(y==CLASSES[c]) and np.isfinite(x).all() and np.all(x>=0),'Invalid target array')
            mask=eligible(x);n=int(mask.sum())
            flags=int(predict(model,state,x[mask]).sum()) if n else 0
            r={'source_index':item['source_index'],'scenario':c,'total':len(x),'eligible':n,'excluded':len(x)-n,'flagged':flags}
            aggregate[c].update(total=len(x),eligible=n,excluded=len(x)-n,flagged=flags)
            sources.append(r)
            print(c,'source',item['source_index'],'eligible',n,'/',len(x),'flagged',flags,flush=True)
    result={}
    for c,a in aggregate.items():
        require(a['total']==doc['counts']['validation'][c],'Target validation count mismatch')
        coverage=a['eligible']/a['total'] if a['total'] else None
        rate=a['flagged']/a['eligible'] if a['eligible'] else None
        result[c]={**dict(a),'coverage':coverage,'scenario_flag_fraction':rate}
        print(f'{c:17s} eligible={a["eligible"]:,}/{a["total"]:,} ({coverage*100:.2f}%) | flagged={a["flagged"]:,}/{a["eligible"]:,} | flag fraction={100*rate:.3f}%' if rate is not None else f'{c}: NO ELIGIBLE WINDOWS',flush=True)
    require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step697_cross_capture_scenario_diagnostic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'checkpoint_sha256':EXPECTED_SHA,'source_manifest_sha256':sha(mp),'target_manifest_sha256':sha(target),'threshold':state['threshold'],'target_split':'validation','target_holdout_opened':False,'scenario_flag_fractions':result,'sources':sources,'limitations':['CICIoT2023 scenario labels are weak; flag fractions are not packet/window recall or FPR.','Target source data examined historically, not pristine external validation.','Target windows use consecutive eligible IP records, unlike source consecutive raw records; TCP/UDP-only filter reduces but does not remove discrepancy.','DNS-Spoofing is out of scope; its flag fraction is descriptive only.','No threshold tuning, training, or production changes.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True)
    print('DIAGNOSTIC COMPLETE; no deployment or new model selection.',flush=True)
if __name__=='__main__':main()
