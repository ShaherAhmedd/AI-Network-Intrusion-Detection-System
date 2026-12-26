"""STEP 675: standalone host-only protocol-window adapter, offline contract tests.

Research telemetry only. Does not import the live engine, transmit packets, or invoke prevention.
"""
import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from scapy.all import IP,TCP,UDP,ICMP,PcapReader
from nidps_step673_step668_inference import Step668ResearchInference

HOSTS={'192.168.56.1','192.168.56.101'}
MODEL_LABEL='STEP668_LOG_TIMING_RESIDUAL_RESEARCH'


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ProtocolWindowAdapter:
    """One nonoverlapping 10-packet stream per IPv4 transport protocol, host pair only."""
    def __init__(self,inference):
        self.inference=inference;self.pending=defaultdict(list);self.previous={};self.counts=defaultdict(int)
        from ciciot2023_live_features import extract_ciciot2023_live_features
        self.extract=extract_ciciot2023_live_features

    def add(self,pkt):
        if IP not in pkt or {str(pkt[IP].src),str(pkt[IP].dst)}!=HOSTS:
            self.counts['out_of_scope']+=1;return None
        ip=pkt[IP]
        if TCP in pkt and int(ip.proto)==6:
            proto='TCP';transport=pkt[TCP]
            if 22 in [int(transport.sport),int(transport.dport)]:
                self.counts['management_excluded']+=1;return None
        elif UDP in pkt and int(ip.proto)==17:proto='UDP';transport=pkt[UDP]
        elif ICMP in pkt and int(ip.proto)==1:proto='ICMP';transport=None
        else:self.counts['unsupported']+=1;return None
        q=self.pending[proto]
        last=float(q[-1].time) if q else self.previous.get(proto)
        if last is not None and float(pkt.time)<last:
            raise ValueError('Nonmonotonic timestamp in '+proto+' stream; reset session before replay.')
        q.append(pkt);self.counts['accepted_'+proto]+=1
        if len(q)<10:return None
        self.pending[proto]=[]
        feat=self.extract(q,previous_packet_timestamp=self.previous.get(proto));self.previous[proto]=float(q[-1].time)
        if set(feat)!=set(self.inference.feature_columns):raise ValueError('Feature schema mismatch.')
        prediction=self.inference.predict(pd.DataFrame([feat])).iloc[0]
        endpoints=set()
        for p in q:
            src,dst=str(p[IP].src),str(p[IP].dst)
            if proto=='ICMP': endpoints.add((src,None,dst,None))
            else:
                t=p[TCP] if proto=='TCP' else p[UDP]
                endpoints.add(tuple(sorted([(src,int(t.sport)),(dst,int(t.dport))])))
        # Deliberately no attacker IP, no conventional flow key, no prevention dispatch.
        return {'model':MODEL_LABEL,'feature_status':'RESEARCH_PACKET_WINDOW_NOT_PRODUCTION_VALIDATED',
                'protocol':proto,'window_protocol':proto,'packet_count':10,'distinct_endpoint_pairs':len(endpoints),
                'icmp_ports':None if proto=='ICMP' else 'NOT_ATTRIBUTED',
                'classification':'ATTACK' if int(prediction['prediction']) else 'BENIGN','attack_probability':float(prediction['attack_probability']),
                'prediction':int(prediction['prediction']),'research_only':True,'deployment_approved':False,
                'prevention_eligible':False,'attribution_warning':'Window may span multiple flows. No attacker or blockable endpoint inferred.'}


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--root',default='.');a.add_argument('--parent',required=True);a.add_argument('--checkpoint',required=True);args=a.parse_args()
    root=Path(args.root).resolve();torch.set_num_threads(2)
    inf=Step668ResearchInference(root,args.checkpoint,args.parent)
    paths=[root/'results/local_generalization/step668_fresh_benign_gate/20261225T170344917167Z/report.json',root/'results/local_generalization/step668_fresh_portscan_gate/20261225T170808743370Z/report.json']
    results=[];mixed={}; print('=== STEP 675: OFFLINE TCP/UDP/ICMP PROTOCOL-WINDOW ROUTER ===',flush=True)
    print('Host-only pair; per-protocol consecutive 10-packet windows; new research event schema, no prevention.',flush=True)
    for rp in paths:
        data=json.loads(rp.read_text());assert data['pass'] is True
        for item in data['tests']:
            pcap=Path(item['pcap']);assert sha(pcap)==item['pcap_sha256']
            with PcapReader(str(pcap)) as rd:pk=list(rd)
            expected=np.array(item['models']['Step668']['probabilities']);assert len(pk)==10*len(expected)
            router=ProtocolWindowAdapter(inf);events=[]
            for p in pk:
                e=router.add(p)
                if e is not None:events.append(e)
            proto=events[0]['protocol'] if events else 'NONE'
            actual=np.array([e['attack_probability'] for e in events]);count_ok=len(actual)==len(expected)
            delta=float(np.max(abs(actual-expected))) if count_ok and len(actual) else None
            valid=all(e['model']==MODEL_LABEL and e['prevention_eligible'] is False and 'flow_key' not in e and 'attacker_ip' not in e and (e['icmp_ports'] is None if proto=='ICMP' else True) for e in events)
            ok=count_ok and delta is not None and delta<=1e-5 and np.array_equal(actual>=inf.threshold,expected>=inf.threshold) and valid
            results.append({'profile':item['name'],'protocol':proto,'windows':len(events),'expected_windows':len(expected),'max_difference':delta,'metadata_safe':valid,'pass':bool(ok)})
            print(f'{item["name"]:22s} {proto:5s} windows={len(events)}/{len(expected)} max_diff={delta} | {"PASS" if ok else "FAIL"}',flush=True)
            if proto not in mixed:mixed[proto]=(pk,actual)
    # Interleave one saved profile from each protocol in memory without changing the packets.
    # This verifies router isolation only, not realism of simultaneous physical traffic.
    assert set(mixed)=={'TCP','UDP','ICMP'}
    router=ProtocolWindowAdapter(inf);observed=defaultdict(list)
    for k in range(max(len(v[0]) for v in mixed.values())):
        for proto,(pk,_) in mixed.items():
            if k<len(pk):
                e=router.add(pk[k])
                if e is not None:observed[e['protocol']].append(e['attack_probability'])
    mixed_ok=True
    for proto,(_,expected) in mixed.items():
        v=np.asarray(observed[proto]);ok=len(v)==len(expected) and np.allclose(v,expected,rtol=0,atol=1e-5)
        mixed_ok &= ok;print(f'INTERLEAVED {proto}: {len(v)}/{len(expected)} windows | {"PASS" if ok else "FAIL"}',flush=True)
    # Negative scope test: synthetic in-memory out-of-scope and SSH packets are never scored.
    from scapy.all import Ether
    a=router.add(Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/UDP(sport=1234,dport=8798))
    b=router.add(Ether()/IP(src='192.168.56.1',dst='192.168.56.101')/TCP(sport=12345,dport=22))
    negative_ok=a is None and b is None and router.counts['out_of_scope']==1 and router.counts['management_excluded']==1
    passed=all(r['pass'] for r in results) and mixed_ok and negative_ok and sum(r['windows'] for r in results)==29
    out=root/'results/local_generalization/step668_protocol_window_adapter'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'profiles':results,'mixed_protocol_isolation_pass':bool(mixed_ok),'negative_scope_pass':negative_ok,'pass':bool(passed),'limitations':['Reuses existing PCAPs. Interleaving is a synthetic routing test only.','Protocol windows may span multiple flows and are not equivalent to a validated flow-based IDS.','This module is not connected to the original engine, dashboard or prevention.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('NEGATIVE SCOPE TEST:', 'PASS' if negative_ok else 'FAIL',flush=True)
    print('OFFLINE ROUTER GATE:', 'PASS' if passed else 'FAIL',flush=True);print('REPORT:',rp,flush=True)
    print('Research only. Original engine untouched; no packets transmitted.',flush=True)


if __name__=='__main__':main()
