"""Step730: read-only evidence consolidation, report only; no capture or array reads."""
import argparse,json
from pathlib import Path
from datetime import datetime,timezone
from nidps_step688_context_deep_network import require,sha

REPORTS={
 'prior_broad':'step711_research_evidence_checkpoint/20261226T020553696459Z/report.json',
 'dns_train':'step726_three_domain_dns_autoencoder/20261226T032634320813Z/report.json',
 'dns_historical':'step727_frozen_three_domain_dns_diagnostic/20261226T032813659498Z/report.json',
 'dns_new_day':'step728_frozen_new_day_dns_diagnostic/20261226T033042908937Z/report.json',
 'dns_label_audit':'step729_exact_dns_correspondence/20261226T033239434759Z/report.json'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();base=root/'results/local_generalization'
    paths={k:base/v for k,v in REPORTS.items()}
    data={k:json.loads(p.read_text(encoding='utf-8')) for k,p in paths.items()}
    require(all(d['research_only'] is True and d['deployment_approved'] is False for d in data.values()),'Research scope mismatch')
    broad,tr,hist,fr,labels=[data[k] for k in REPORTS]
    engine=sha(root/'src/live_detection.py');require(engine==broad['engine_sha256'],'Original engine hash mismatch')
    ck=Path(tr['saved_checkpoint']);require(ck.resolve().parent==paths['dns_train'].resolve().parent and sha(ck)==tr['saved_sha256']==hist['checkpoint_sha256']['step726']==fr['checkpoint_sha256']['step726'],'Frozen DNS lineage mismatch')
    require(hist['historical_benign_proxy_gate'] is True and fr['gate_pass'] is True
        and labels['packet_labels_assigned'] is False,'Unexpected evidence gates')
    rows={r['source']:r for r in hist['results']}
    def aggregate(rs):
        n=sum(r['windows'] for r in rs);a=sum(r['step722_flags'] for r in rs);b=sum(r['step726_flags'] for r in rs)
        return {'windows':n,'step722_flags':a,'step726_flags':b,'step722_fraction':a/n,'step726_fraction':b/n}
    dns={
        'pops_historical_benign':aggregate([r for k,r in rows.items() if k.startswith('POPS validation ')]),
        'ciciot_historical_benign':aggregate([rows['CICIoT2023 Benign']]),
        'monday_fit_calibration_only':aggregate(hist['monday_fit_calibration_diagnostics']),
        'friday_new_day_benign_proxy':fr['overall'],
        'pops_simulated_scenario_2':aggregate([rows['POPS simulated scenario 2']]),
        'ciciot_dns_spoofing_weak_scenario':aggregate([rows['CICIoT2023 DNS-Spoofing']]),
        'wpa3_unlabelled_mixed':aggregate([rows['WPA3 mixed unlabelled Ethernet']]),
        'wpa3_exact_correspondence':labels['response_correspondence']}
    require(dns['wpa3_exact_correspondence']['robustly_corresponding_responses']==0,'Unexpected label evidence')
    print('=== STEP 730: DNS RESEARCH EVIDENCE / RELEASE BLOCKERS ===',flush=True)
    print('Frozen reports and checkpoint hashes only; no feature arrays, packet records or scoring.',flush=True)
    for k in ('pops_historical_benign','ciciot_historical_benign','monday_fit_calibration_only','friday_new_day_benign_proxy','pops_simulated_scenario_2','ciciot_dns_spoofing_weak_scenario','wpa3_unlabelled_mixed'):
        print(k,dns[k],flush=True)
    print('WPA3 LABEL LINKAGE:',dns['wpa3_exact_correspondence'],flush=True)
    print('BROAD ORIGINAL / STEP668:',{k:{v:d[v] for v in ('fp','fn')} for k,d in broad['broad_original_vs_step668_historical_test'].items()},flush=True)
    print('DNS BENIGN PROXY GENERALIZATION: PASS (historical sources; new day within same family)',flush=True)
    print('VERIFIED DNS SPOOFING RECALL: UNRESOLVED | BROAD FN TARGET: UNRESOLVED | DEPLOYMENT: NOT APPROVED',flush=True)
    out=base/'step730_dns_research_evidence_checkpoint'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'engine_sha256':engine,
        'source_report_sha256':{k:sha(v) for k,v in paths.items()},'dns_research_checkpoint':str(ck),'dns_checkpoint_sha256':sha(ck),
        'dns_evidence':dns,'previous_broad_evidence':broad,'verified_dns_recall_established':False,
        'blockers':['No independently verified labeled malicious and benign DNS response transactions with matching capture records.',
        'Scenario and flow-consensus proxy rates cannot be combined into a verified confusion matrix.',
        'Step726 is an IPv4 UDP DNS response anomaly specialist, not a general classifier; live inference parity not established.',
        'Original broad classifier false-negative target and IPv6 coverage remain unresolved.'],
        'next_evidence_needed':['Trusted capture-linked DNS response labels or transaction event logs, including representative authentic and malicious responses.',
        'Separate capture/session train and validation with untouched test data; preserve every frozen historical model.',
        'No deployment until coverage, verified recall, false positive rates and operational integration are established.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
