"""Step708: IPv6 support feasibility using only previously authorized training data."""
import argparse,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
from nidps_step686_packet_feature_preflight import FEATURES,decode
from nidps_step695_flow_consensus_pytorch import MANIFEST,load_partition
from nidps_step705_cross_capture_pytorch import EDGE,edge_partition
from nidps_step701_edgeiiotset_diagnostic import reader,PREFIX,PORTSCAN
from nidps_step688_context_deep_network import require,sha

CASES=(
 ('Heart_Rate',PREFIX+'Normal traffic/Heart_Rate/Heart_Rate.pcap',170435,'353a2d5f','Normal scenario'),
 ('PortScan',PORTSCAN,15160,'384ffec9','PortScan scenario'),
)

def count_features(x,y,d):
    v=x[:,FEATURES.index('ipv6_fraction')]
    t=x[:,FEATURES.index('tcp_fraction')]+x[:,FEATURES.index('udp_fraction')]
    out={}
    for source in sorted(set(d.tolist())):
        for label in (0,1):
            sel=(d==source)&(y==label)
            if not sel.any():continue
            out[f'{source}:{label}']={'n':int(sel.sum()),'any_ipv6':int((sel&(v>0)).sum()),
                'all_ipv6_tcp_udp':int((sel&(v>=.999)&(t>=.999)).sum())}
    return out

def scan(z,case):
    name,path,n,crc,scenario=case
    require(f'{z.getinfo(path).CRC:08x}'==crc,'Archive entry mismatch')
    counts=Counter();dec=Counter();pending=[]
    with z.open(path) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        from itertools import islice
        for ts,payload in islice(rd,n):
            counts['records']+=1
            r=decode(payload,float(ts),dec)
            if r is None:cat='non_ip_or_decode_error'
            elif r[2]==6 and r[5]+r[6]==1:cat='IPv6_TCP_UDP'
            elif r[2]==6:cat='IPv6_other'
            elif r[5]+r[6]==1:cat='IPv4_TCP_UDP'
            else:cat='IPv4_other'
            counts[cat]+=1;pending.append((cat,float(ts)))
            if len(pending)==10:
                counts['complete_raw_windows']+=1
                if any(c.startswith('IPv6') for c,_ in pending):counts['windows_with_ipv6']+=1
                if all(c=='IPv6_TCP_UDP' for c,_ in pending):
                    if any(b[1]<a[1] for a,b in zip(pending,pending[1:])) or pending[-1][1]<=pending[0][1]:
                        counts['all_ipv6_invalid_time']+=1
                    else:counts['all_ipv6_tcp_udp_raw_windows']+=1
                pending=[]
    require(counts['records']==n,'Training prefix record count mismatch')
    counts['trailing_records']=len(pending)
    return {'source':name,'scenario':scenario,'counts':{k:counts[k] for k in (
        'records','non_ip_or_decode_error','IPv6_TCP_UDP','IPv6_other','IPv4_TCP_UDP','IPv4_other',
        'complete_raw_windows','windows_with_ipv6','all_ipv6_invalid_time','all_ipv6_tcp_udp_raw_windows','trailing_records')},
        'scenario_only':True,'no_packet_labels_assigned':True}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'));a=p.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    mp=root/MANIFEST;ep=root/EDGE
    print('=== STEP 708: IPV6 TRAINING COVERAGE PREFLIGHT ===',flush=True)
    print('Existing TRAIN arrays only; raw Edge training record prefix only; no validation or holdout arrays, no scoring or training.',flush=True)
    c=count_features(*load_partition(mp,json.loads(mp.read_text(encoding='utf-8')),'train'))
    e=count_features(*edge_partition(ep,json.loads(ep.read_text(encoding='utf-8')),'train'))
    print('CIC TRAIN IPV6:',c,flush=True);print('EDGE TRAIN IPV6:',e,flush=True)
    results=[]
    with zipfile.ZipFile(a.archive) as z:
        for case in CASES:
            r=scan(z,case);results.append(r);print('RAW TRAIN PREFIX:',r,flush=True)
    print('SUPPORT DECISION: IPv6 remains UNVALIDATED; raw scenario counts cannot establish attack ground truth or independent validation.',flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step708_ipv6_training_coverage'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'cic_train':c,'edge_train':e,'raw_train_prefixes':results,
        'ipv6_validated':False,'limitations':['Raw counts are scenario-level, not verified malicious packet labels.',
        'Only previously approved training data/prefixes; no new independent validation evidence.',
        'No model scoring or fitting. Unsupported traffic must remain unscored.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, source, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
