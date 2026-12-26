"""Step729: offline exact DNS message correspondence, aggregate only."""
import argparse,json,hashlib
from collections import Counter,defaultdict
from pathlib import Path
from datetime import datetime,timezone
import dpkt
import pandas as pd
import numpy as np
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha
from nidps_step714_dns_cross_layer_correspondence import REPORT

COLS=['frame.number','frame.len','frame.time_epoch','Label','dns.flags.response','udp.payload','udp.srcport','udp.dstport','udp.length']
TOL=(.1,1.0)
def signature(payload,sport,dport,udp_len):
    require(len(payload)+8==udp_len and 0<=sport<=65535 and 0<=dport<=65535,'UDP length/port mismatch')
    msg=dpkt.dns.DNS(payload)
    require(53 in (sport,dport) and len(msg.qd)==1,'Unsupported DNS message')
    # Contents used only for ephemeral equality comparisons, never emitted or persisted.
    return (hashlib.sha256(payload).digest(),sport,dport,udp_len,int(bool(msg.qr)))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=p.parse_args()
    root=Path(a.root).resolve();folder=Path(a.downloads);engine=root/'src/live_detection.py';before=sha(engine)
    old=json.loads((root/REPORT).read_text(encoding='utf-8'))
    files={n:folder/n for n in ('DNS_Spoof.csv','DNS1_wlan0.pcap','DNS1_wlan1.pcap')}
    require(old['wlan1_ordinal_match'] is True and all(sha(p)==old['sources'][n]['sha256'] for n,p in files.items()),'Source provenance mismatch')
    table=pd.read_csv(files['DNS_Spoof.csv'],usecols=COLS,dtype=str,keep_default_na=False)
    require(len(table)==26670 and np.array_equal(table['frame.number'].astype(int),np.arange(1,len(table)+1)),'Frame ordinal mismatch')
    clocks=[];lengths=[]
    with files['DNS1_wlan1.pcap'].open('rb') as f:
        rd=reader(f);require(rd.datalink()==127,'Unexpected WLAN linktype')
        for t,raw in rd:clocks.append(float(t));lengths.append(len(raw))
    require(len(clocks)==len(table) and np.array_equal(lengths,table['frame.len'].astype(int)) and
        np.array_equal(np.round(clocks),table['frame.time_epoch'].astype(float)),'Ordinal time/length mismatch')
    print('=== STEP 729: EXACT DNS MESSAGE CORRESPONDENCE AUDIT ===',flush=True)
    print('Read-only exact UDP message fingerprint + ports/length; WLAN1 ordinal capture timestamps; fixed 0.1 and 1 second tolerances.',flush=True)
    print('No packet contents, identifiers, packet labels, model scoring, fitting or network traffic.',flush=True)
    csv=[];coverage=defaultdict(Counter)
    for i,row in enumerate(table.to_dict('records')):
        if row['dns.flags.response'] not in ('0','1'):continue
        lab=row['Label'];c=coverage[lab];c['dns_rows']+=1
        try:
            payload=bytes.fromhex(row['udp.payload'].replace(':','').replace('-',''))
            k=signature(payload,int(row['udp.srcport']),int(row['udp.dstport']),int(row['udp.length']))
            require(k[-1]==int(row['dns.flags.response']),'DNS direction mismatch')
        except (ValueError,TypeError,dpkt.UnpackError):c['unusable_message']+=1;continue
        csv.append((lab,clocks[i],k));c['usable_exact_message']+=1
    lookup=defaultdict(list);pcap=[];counts=Counter()
    with files['DNS1_wlan0.pcap'].open('rb') as f:
        rd=reader(f);require(rd.datalink()==1,'Unexpected Ethernet linktype')
        for t,raw in rd:
            counts['records']+=1
            try:
                ip=dpkt.ethernet.Ethernet(raw).data
                if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):continue
                u=ip.data
                if not isinstance(u,dpkt.udp.UDP) or 53 not in (u.sport,u.dport):continue
                counts['udp53']+=1
                k=signature(bytes(u.data),u.sport,u.dport,u.ulen)
                idx=len(pcap);pcap.append(k[-1]);lookup[k].append((float(t),idx))
                counts['eligible_response' if k[-1] else 'eligible_query']+=1
            except (ValueError,TypeError,dpkt.UnpackError,IndexError):counts['unsupported_or_parse_error']+=1
    exact=[];wide=[];rev1=Counter();rev2=Counter()
    for lab,t,k in csv:
        found=lookup.get(k,[])
        narrow=[j for pt,j in found if abs(pt-t)<=TOL[0]]
        broad=[j for pt,j in found if abs(pt-t)<=TOL[1]]
        exact.append(narrow);wide.append(broad);rev1.update(narrow);rev2.update(broad)
        c=coverage[lab]
        if not found:c['no_exact_message_any_time']+=1
        if not narrow:c['no_candidate_narrow']+=1
        elif len(narrow)>1:c['multiple_candidates_narrow']+=1
    matched=set()
    for i,(lab,_,_) in enumerate(csv):
        a,b=exact[i],wide[i];c=coverage[lab]
        if len(a)==len(b)==1 and a==b and rev1[a[0]]==rev2[b[0]]==1:
            c['robust_unique_reciprocal']+=1;matched.add(a[0])
        else:c['not_robust']+=1
    responses=sum(pcap);matched_response=sum(pcap[j] for j in matched)
    result={k:dict(v) for k,v in coverage.items()}
    summary={'ethernet_eligible_responses':responses,'robustly_corresponding_responses':matched_response,
        'remaining_unlabelled_responses':responses-matched_response}
    print('CSV MESSAGE COVERAGE:',result,flush=True);print('ETHERNET:',dict(counts),flush=True)
    print('RESPONSE CORRESPONDENCE:',summary,flush=True)
    print('Even exact correspondence transfers only publisher interval-derived provenance; no verified benign/attack response truth.',flush=True)
    require(sha(engine)==before,'Engine changed')
    out=root/'results/local_generalization/step729_exact_dns_correspondence'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'source_report_sha256':sha(root/REPORT),
        'tolerances_seconds':list(TOL),'csv_message_coverage':result,'ethernet_counts':dict(counts),
        'response_correspondence':summary,'packet_labels_assigned':False,
        'limitations':['Exact message equality and reciprocal temporal correspondence are evidence of linkage, not maliciousness.',
        'CSV exported fields may be merged; ordinal WLAN1 timestamps alone do not prove DNS data originated from those WLAN frames.',
        'No labelled benign responses in original CSV; unmatched Ethernet responses must remain unlabelled.',
        'No message hashes, payloads, identifiers, scores or timestamps exported.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
