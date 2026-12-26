"""Step707: reproduce failed coverage gate and audit unsupported protocol families."""
import argparse,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import dpkt
from nidps_step701_edgeiiotset_diagnostic import reader,PREFIX,STRIDE,PHASE,WINDOW
from nidps_step686_packet_feature_preflight import decode
from nidps_step688_context_deep_network import require,sha
from nidps_step706_frozen_new_device_gate import NEW_SHA

REPORT='results/local_generalization/step706_frozen_new_device_gate/20261226T015441062205Z/report.json'
NAME='Temperature_and_Humidity'
ENTRY=PREFIX+'Normal traffic/'+NAME+'/'+NAME+'.pcap'

def category(r,payload):
    if r is None:
        try:
            eth=dpkt.ethernet.Ethernet(payload)
            return 'ARP' if isinstance(eth.data,dpkt.arp.ARP) else 'non_IP_other'
        except (dpkt.UnpackError,ValueError,IndexError):
            return 'Ethernet_decode_error'
    if r[2]!=4:return 'IPv6'
    if r[5]:return 'IPv4_TCP'
    if r[6]:return 'IPv4_UDP'
    if r[7]:return 'IPv4_ICMP'
    return 'IPv4_other_or_undecoded_transport'

def audit(z,reference):
    require(f'{z.getinfo(ENTRY).CRC:08x}'==reference['archive_crc32'],'Archive source changed')
    stats=Counter();cats=Counter();by_window=Counter();reasons=Counter();decoder=Counter();pending=[]
    valid={'IPv4_TCP','IPv4_UDP'}
    with z.open(ENTRY) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for i,(ts,payload) in enumerate(rd):
            stats['records']+=1
            if PHASE<=i%STRIDE<PHASE+WINDOW:
                r=decode(payload,float(ts),decoder);c=category(r,payload)
                cats[c]+=1;pending.append((r,c))
                if len(pending)==WINDOW:
                    stats['sampled']+=1
                    disallowed={c for _,c in pending if c not in valid}
                    if disallowed:
                        stats['unsupported']+=1
                        for c in disallowed:reasons[c]+=1
                        by_window[' + '.join(sorted(disallowed))]+=1
                    else:
                        rows=[r for r,_ in pending]
                        if any(b[0]<a[0] for a,b in zip(rows,rows[1:])) or rows[-1][0]<=rows[0][0]:
                            stats['invalid_time']+=1
                        else:stats['eligible']+=1
                    pending=[]
            if (i+1)%1000000==0:print('  scanned',i+1,flush=True)
    for k in ('records','sampled','unsupported','invalid_time','eligible'):
        require(stats[k]==reference[k],f'Step706 {k} mismatch')
    require(stats['sampled']==stats['unsupported']+stats['invalid_time']+stats['eligible'],'Window accounting mismatch')
    require(sum(by_window.values())==stats['unsupported'],'Reason accounting mismatch')
    total=sum(cats.values());supported=sum(cats[c] for c in valid)
    return {'reference_counts_reproduced':True,'window_counts':dict(stats),
            'sampled_packet_categories':dict(cats),'sampled_packet_supported_fraction':supported/total,
            'unsupported_window_reason_combinations':dict(by_window),
            'unsupported_window_reasons_nonexclusive':dict(reasons),'trailing_sample_packets':len(pending),
            'coverage':stats['eligible']/stats['sampled'],'original_gate_pass':reference['gate_pass'],
            'decoder_counts':dict(decoder)}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'));a=p.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    ref=json.loads((root/REPORT).read_text(encoding='utf-8'))
    require(ref['research_only'] is True and ref['step705_sha256']==NEW_SHA and
            ref['stride']==STRIDE and ref['phase']==PHASE and ref['pass'] is False,'Unexpected Step706 report')
    rows=[r for r in ref['results'] if r['source']==NAME];require(len(rows)==1,'Missing source')
    print('=== STEP 707: UNSUPPORTED PROTOCOL COVERAGE AUDIT ===',flush=True)
    print('Same fixed Step706 raw-window sample. No model scoring, no changes to eligibility, no training or network traffic.',flush=True)
    with zipfile.ZipFile(a.archive) as z:r=audit(z,rows[0])
    print('EXACT WINDOW COUNT REPRODUCTION:',r['window_counts'],flush=True)
    print('PACKET CATEGORIES:',r['sampled_packet_categories'],flush=True)
    print('SUPPORTED PACKET FRACTION:',r['sampled_packet_supported_fraction'],flush=True)
    print('UNSUPPORTED WINDOW REASON COMBINATIONS:',r['unsupported_window_reason_combinations'],flush=True)
    print('RAW WINDOW COVERAGE:',r['coverage'],'| Step706 gate remains FAIL',flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step707_unsupported_protocol_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'reference_report_sha256':sha(root/REPORT),
       'results':r,'limitations':['Retrospective aggregate coverage only; no model predictions or verified labels.',
       'Unsupported packets must not be interpreted as benign or attack.',
       'Changing the window contract would require separate validation; original failed coverage gate not overwritten.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, original source, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
