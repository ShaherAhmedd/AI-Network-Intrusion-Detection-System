"""STEP 674: isolate the existing live inference function for a research-only contract test.

No live engine import, monitoring, packet transmission, model replacement, or firewall changes.
"""
import argparse
import ast
import hashlib
import json
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from nidps_step673_step668_inference import Step668ResearchInference


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--root',default='.');a.add_argument('--parent',required=True);a.add_argument('--checkpoint',required=True);args=a.parse_args()
    root=Path(args.root).resolve();torch.set_num_threads(2)
    model=Step668ResearchInference(root,args.checkpoint,args.parent)
    from scapy.all import PcapReader,IP,TCP,UDP,ICMP
    from feature_extraction import packet_to_tracker_input_v2
    path=root/'src/live_detection.py'; before=sha(path);source=path.read_text(encoding='utf-8-sig'); tree=ast.parse(source)
    function=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='_detect_ciciot2023_packets')
    # Execute only the existing classification function in a temporary namespace.
    # No other live_detection module statements are imported or executed.
    module=ast.Module(body=[function],type_ignores=[]);ast.fix_missing_locations(module)
    capture_files=[root/'results/local_generalization/step668_fresh_benign_gate/20261225T170344917167Z/report.json',root/'results/local_generalization/step668_fresh_portscan_gate/20261225T170808743370Z/report.json']
    print('=== STEP 674: EXISTING ENGINE CONTRACT PREFLIGHT (ISOLATED) ===',flush=True)
    print('Live engine source SHA256:',before,flush=True)
    print('Using exact existing packet inference function in isolated namespace; live diagnostics and trace writes disabled.',flush=True)
    result=[];eligible_total=0;model_tags=set();statuses=set();failures=0
    with tempfile.TemporaryDirectory(prefix='nidps_contract_') as tmp:
        # The function creates its diagnostic directory unconditionally.
        # Redirect __file__ to a disposable root and disable diagnostic records.
        ns={'_ciciot_detection_model':model,'_ciciot_model_lock':threading.Lock(),'_ciciot_diagnostic_count':100,'_record_ciciot_window_packet_trace':lambda packets:None,'__file__':str(Path(tmp)/'src/live_detection.py'),'Path':Path,'datetime':datetime,'timezone':timezone}
        exec(compile(module,str(path),'exec'),ns)
        detect=ns['_detect_ciciot2023_packets']
        for r in capture_files:
            report=json.loads(r.read_text());assert report['pass'] is True
            for item in report['tests']:
                pcap=Path(item['pcap']);assert sha(pcap)==item['pcap_sha256']
                with PcapReader(str(pcap)) as rd: packets=list(rd)
                assert len(packets)==item['windows']*10
                n_ok=0;n_unsupported=0;n_mismatch=0;n_eligible=0;prev=None;deltas=[]
                # Exact current filter conditions, observed from source above; no widening.
                assert 'CICIOT_LAB_HTTP_8765_ONLY_V1' in source and '== 8765' in source and 'int(_packet_data["protocol"]) == 6' in source
                for pkt in packets:
                    f=packet_to_tracker_input_v2(pkt)
                    if f and {f['src_ip'],f['dst_ip']}=={'192.168.56.1','192.168.56.101'} and 8765 in [f['src_port'],f['dst_port']] and f['protocol']==6:n_eligible+=1
                for j in range(item['windows']):
                    q=packets[j*10:(j+1)*10];expected=float(item['models']['Step668']['probabilities'][j])
                    try:
                        event=detect(q,previous_packet_timestamp=prev)
                        d=abs(float(event['attack_probability'])-expected);deltas.append(d)
                        good=d<=1e-5 and event['prediction']==int(expected>=model.threshold) and event['packets_processed']==10
                        n_ok+=int(good);n_mismatch+=int(not good);model_tags.add(event['model']);statuses.add(event['feature_status'])
                        if len(event['flow_key'])!=5: n_mismatch+=1
                    except ValueError as exc:
                        if all(ICMP in p for p in q) and 'flow requires an IP TCP/UDP packet' in str(exc): n_unsupported+=1
                        else: n_mismatch+=1;print('Unexpected error:',repr(exc),flush=True)
                    prev=float(q[-1].time)
                eligible_total+=n_eligible;failures+=n_mismatch
                detail={'name':item['name'],'windows':item['windows'],'contract_pass':n_ok,'expected_unsupported_icmp':n_unsupported,'mismatches':n_mismatch,'eligible_packets_under_existing_filter':n_eligible,'max_probability_difference':max(deltas) if deltas else None}
                result.append(detail)
                print(f'{item["name"]:22s} contract={n_ok}/{item["windows"]} unsupported_ICMP={n_unsupported} errors={n_mismatch} current_live_eligible_packets={n_eligible}',flush=True)
    assert sha(path)==before
    totals={k:sum(x[k] for x in result) for k in ['windows','contract_pass','expected_unsupported_icmp','mismatches','eligible_packets_under_existing_filter']}
    print('TOTALS:',totals,flush=True)
    print('Existing function model label:',sorted(model_tags),flush=True)
    print('Existing feature status:',sorted(statuses),flush=True)
    print('BLOCKERS: existing filter is TCP port 8765 only; ICMP flow metadata path unsupported; adapter needs its own truthful model label; multi-flow endpoint attribution remains unverified.',flush=True)
    status='CONTRACT PASS WITH INTEGRATION BLOCKERS' if failures==0 and totals['contract_pass']==26 and totals['expected_unsupported_icmp']==3 else 'CONTRACT FAIL'
    report={'research_only':True,'deployment_approved':False,'source_sha256':before,'status':status,'totals':totals,'profiles':result,'existing_model_labels':sorted(model_tags),'existing_feature_status':sorted(statuses),'blockers':['TCP 8765-only live filter','ICMP flow metadata not supported','Existing old-model event label','Window may span multiple flows; endpoint attribution not validated.'],'limitations':['Isolated function test only; no complete live engine, prevention or dashboard integration test.','Existing fresh lab PCAPs reused; not a new network test.']}
    out=root/'results/local_generalization/step668_engine_contract_preflight'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    dest=out/'report.json';dest.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(status,flush=True);print('REPORT:',dest,flush=True);print('Original engine unchanged. NOT DEPLOYED.',flush=True)


if __name__=='__main__':main()
