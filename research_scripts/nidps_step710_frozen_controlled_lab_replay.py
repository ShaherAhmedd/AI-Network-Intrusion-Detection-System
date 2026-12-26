"""Step710: frozen Step705 comparison on controlled historical lab evaluation captures."""
import argparse,json
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step698_frozen_mixed_lab_replay import CASES,extract_replay
from nidps_step699_fresh_diverse_benign_gate import extract_session,PROFILES
from nidps_step696_flow_consensus_holdout_audit import MANIFEST,load_frozen,predict,EXPECTED_SHA
from nidps_step706_frozen_new_device_gate import load_new,NEW_SHA
from nidps_step688_context_deep_network import require,sha

BENIGN_REPORT='results/local_generalization/step699_fresh_diverse_benign_gate/20261226T011544513954Z/report.json'
def read_json(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2)
    mp=root/MANIFEST;old,os,_=load_frozen(root,mp,read_json(mp));new,ns=load_new(root)
    print('=== STEP 710: FROZEN CONTROLLED LAB REPLAY RETENTION ===',flush=True)
    print('Step676/677/699 controlled historical evaluation captures not used in Step705 training or selection; no transmission.',flush=True)
    print('Paired Step695/705; IPv4 TCP/UDP only; ICMP explicitly unscored.',flush=True)
    results=[]
    for name,rel,expected,target in CASES:
        x,prior,counts,digest=extract_replay(root,rel,expected)
        for proto in ('TCP','UDP'):
            a=predict(old,os,x[proto]);b=predict(new,ns,x[proto])
            n=len(a);require(n==len(b)==expected[proto],'Replay count mismatch')
            exp=target[proto];ok=int(b.sum())==exp
            results.append({'case':name,'protocol':proto,'pcap_sha256':digest,'windows':n,'expected_flags':exp,
                'step695_flags':int(a.sum()),'step705_flags':int(b.sum()),'pass':ok})
            print(f'{name:8s} {proto} | Step695={a.sum()}/{n} Step705={b.sum()}/{n} expected={exp} | {"PASS" if ok else "FAIL"}',flush=True)
        print(f'{name:8s} ICMP: {expected["ICMP"]} unscored windows',flush=True)
    ref=read_json(root/BENIGN_REPORT)
    require(ref['research_only'] is True and ref['deployment_approved'] is False and ref['pass'] is True and
            ref['checkpoint_sha256']==EXPECTED_SHA,'Prior benign report mismatch')
    base=root/'outputs/local_benign_sessions';batch=Path(ref['batch'])
    require(batch.resolve().parent==base.resolve(),'Unexpected batch path')
    recs=read_json(batch/'sessions.json')
    old_rows={r['profile']:r for r in ref['results']}
    require(len(recs)==3 and {r['profile']['name'] for r in recs}==set(PROFILES)==set(old_rows),'Profile coverage mismatch')
    for rec in recs:
        name=rec['profile']['name'];prior=old_rows[name]
        require(rec['pcap_sha256']==prior['pcap_sha256'] and rec['windows_of_10']==prior['windows'],'Capture reference mismatch')
        # Reuse exact Step699 validation/decode. No 39-feature comparator needed here.
        x,_=extract_session(rec,base,lambda *args,**kwargs:{})
        a=predict(old,os,x);b=predict(new,ns,x);n=len(a)
        require(n==len(b)==prior['windows'] and int(a.sum())==prior['step695_fp'],'Prior frozen replay mismatch')
        ok=not bool(b.any())
        results.append({'case':name,'protocol':'TCP','pcap_sha256':prior['pcap_sha256'],'windows':n,'expected_flags':0,
                        'step695_flags':int(a.sum()),'step705_flags':int(b.sum()),'pass':ok})
        print(f'{name:16s} | Step695={a.sum()}/{n} Step705={b.sum()}/{n} expected=0 | {"PASS" if ok else "FAIL"}',flush=True)
    passed=all(r['pass'] for r in results)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step710_frozen_controlled_lab_replay'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'step695_sha256':EXPECTED_SHA,
        'step705_sha256':NEW_SHA,'threshold':ns['threshold'],'results':results,'pass':passed,'icmp_unscored':6,
        'limitations':['Small correlated historical controlled captures, not independent broad generalization.',
        'Mixed replay uses per-protocol windows, not the raw-record training contract.',
        'Only benign and PortScan local TCP/UDP contexts, no DNS/SYN or ICMP coverage.',
        'Frozen evaluation only; do not use captures for tuning. No live integration or deployment.']},indent=2),encoding='utf-8')
    print('CONTROLLED REPLAY GATE:', 'PASS' if passed else 'FAIL',flush=True)
    print('REPORT:',rp,flush=True);print('No traffic, training, threshold, model replacement, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
