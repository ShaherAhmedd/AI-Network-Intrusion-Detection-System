"""Step711: consolidated research evidence and deployment blockers; reports only."""
import argparse,json
from datetime import datetime,timezone
from pathlib import Path
from nidps_step688_context_deep_network import require,sha
from nidps_step706_frozen_new_device_gate import NEW_SHA,REPORT as TRAIN_REPORT,load_new
from nidps_step696_flow_consensus_holdout_audit import EXPECTED_SHA,MANIFEST,load_frozen
import torch

REPORTS={
 'broad_test':'step668_manifest_test_audit/20261225T171041523258Z/report.json',
 'broad_repair':'step682_multitask_joint_repair/20261225T175646884124Z/report.json',
 'holdout695':'step696_flow_consensus_holdout_audit/20261226T010449069282Z/report.json',
 'new_device':'step706_frozen_new_device_gate/20261226T015441062205Z/report.json',
 'coverage':'step707_unsupported_protocol_audit/20261226T015701296433Z/report.json',
 'ipv6':'step708_ipv6_training_coverage/20261226T015906254717Z/report.json',
 'ciciot':'step709_paired_ciciot2023_diagnostic/20261226T020207547412Z/report.json',
 'lab':'step710_frozen_controlled_lab_replay/20261226T020400293509Z/report.json',
}
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();base=root/'results/local_generalization'
    engine=root/'src/live_detection.py';before=sha(engine)
    require(before=='8cf5d7197b0c565e1a2e5823945828e6d067c1466dcdf4872691b83913662d51','Original engine hash differs from Step678')
    torch.set_num_threads(2);mp=root/MANIFEST
    load_frozen(root,mp,read(mp));load_new(root) # checkpoint/hash loading only; no inference
    paths={k:base/v for k,v in REPORTS.items()};paths['train705']=root/TRAIN_REPORT
    docs={k:read(v) for k,v in paths.items()}
    require(all(d['research_only'] is True and d['deployment_approved'] is False for d in docs.values()),'Unexpected report claim')
    for k in ('new_device','ciciot','lab'):
        require(docs[k]['step705_sha256']==NEW_SHA and docs[k]['step695_sha256']==EXPECTED_SHA,'Frozen comparator mismatch')
    require(docs['holdout695']['checkpoint_sha256']==EXPECTED_SHA and docs['holdout695']['pass'] is True,'Step695 holdout reference mismatch')
    require(docs['train705']['saved_sha256']==NEW_SHA and docs['train705']['selected_epoch']==2,'Step705 selected reference mismatch')
    require(docs['new_device']['pass'] is False and docs['lab']['pass'] is True and docs['ipv6']['ipv6_validated'] is False,'Unexpected gate status')
    broad=docs['broad_test']['models']
    def broad_row(name):
        r=broad[name]
        return {'fp':r['fp'],'fn':r['fn'],'accuracy':r['accuracy'],'recall':r['recall'],
                'class_rates':{k:v['rate'] for k,v in r['classes'].items()}}
    dev=docs['new_device']['results'];n=sum(r['eligible'] for r in dev)
    old=sum(r['step695_flags'] for r in dev);new=sum(r['step705_flags'] for r in dev)
    lab=docs['lab']['results'];benign=[r for r in lab if r['expected_flags']==0];attack=[r for r in lab if r['expected_flags']==r['windows']]
    lab_summary={'benign_windows':sum(r['windows'] for r in benign),'step705_benign_flags':sum(r['step705_flags'] for r in benign),
        'portscan_windows':sum(r['windows'] for r in attack),'step705_portscan_flags':sum(r['step705_flags'] for r in attack),
        'icmp_unscored':docs['lab']['icmp_unscored'],'pass':docs['lab']['pass']}
    require(lab_summary=={'benign_windows':50,'step705_benign_flags':0,'portscan_windows':6,'step705_portscan_flags':6,'icmp_unscored':6,'pass':True},'Lab summary mismatch')
    summary={'research_only':True,'deployment_approved':False,'engine_sha256':before,
        'evidence_report_sha256':{k:sha(v) for k,v in paths.items()},
        'broad_original_vs_step668_historical_test':{k:broad_row(k) for k in ('Original','Step668')},
        'step682_historical_validation_only':{'class_order':['Benign','DDoS-SYN','DoS-SYN','Recon-PortScan','DNS-Spoofing'],
            'rates':docs['broad_repair']['selected_rates'],'final_target':docs['broad_repair']['final_target']},
        'step695_historical_holdout_report_only':docs['holdout695']['holdout'],
        'step705_historical_validation':docs['train705']['selected_metrics'],
        'step706_new_device_scenario_diagnostic':{'eligible':n,'step695_flags':old,'step705_flags':new,
            'step695_flag_fraction':old/n,'step705_flag_fraction':new/n,
            'coverage_gate_pass':docs['new_device']['pass'],'failed_sources':[r['source'] for r in dev if not r['gate_pass']]},
        'step709_ciciot_scenario_diagnostic':docs['ciciot']['results'],'step710_controlled_replay':lab_summary,
        'blockers':['No independently verified multi-source DNS-Spoofing packet/transaction ground truth.',
            'Step705 is a benign/PortScan IPv4 TCP/UDP research specialist, not a general replacement.',
            'CICIoT2023 weak Recon scenario flags regressed, not measured recall.',
            'New-device coverage gate failed; IPv6 training/validation absent.',
            'Broad false-negative problem remains unresolved; original production model unchanged.'],
        'next_evidence_needed':['Independent labelled PortScan and DNS-Spoofing captures with verified capture/label provenance.',
            'Source/session-separated train and validation, untouched external test, matching live feature contract.',
            'Preserve all existing frozen research checkpoints; no tuning on prior frozen diagnostics.']}
    print('=== STEP 711: RESEARCH EVIDENCE / RELEASE-BLOCKER CHECKPOINT ===',flush=True)
    for k,r in summary['broad_original_vs_step668_historical_test'].items():
        print(k,'FP',r['fp'],'FN',r['fn'],flush=True)
    print('STEP705 RESEARCH VALIDATION:',summary['step705_historical_validation'],flush=True)
    print('NEW-DEVICE SCENARIO:',summary['step706_new_device_scenario_diagnostic'],flush=True)
    print('CONTROLLED REPLAY:',lab_summary,flush=True)
    print('BROAD FN TARGET: UNRESOLVED | IPV6: UNVALIDATED | DEPLOYMENT: NOT APPROVED',flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=base/'step711_research_evidence_checkpoint'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json';rp.write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No dataset arrays opened, no training, no model, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
