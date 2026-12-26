"""Step714: aggregate cross-layer DNS message correspondence audit, no label assignment."""
import argparse,json
from collections import Counter,defaultdict
from datetime import datetime,timezone
from pathlib import Path
import dpkt
import pandas as pd
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha

REPORT='results/local_generalization/step713_dns_label_provenance/20261226T021709352990Z/report.json'
COLS=['Label','frame.time_epoch','dns.flags.response','dns.id','dns.qry.name','dns.count.queries','dns.count.answers']
def normalized_name(v):
    if isinstance(v,bytes):v=v.decode('ascii',errors='strict')
    return v.strip().rstrip('.').lower()
def csv_candidates(path):
    table=pd.read_csv(path,usecols=COLS,dtype=str,keep_default_na=False)
    result=[];counts=Counter()
    for row in table.to_dict('records'):
        label=row['Label'];counts[(label,'total')]+=1
        if row['dns.flags.response'] not in ('0','1'):continue
        try:
            name=normalized_name(row['dns.qry.name'])
            qd=int(row['dns.count.queries']);an=int(row['dns.count.answers'])
            if not name or qd!=1 or ',' in name or ';' in name:raise ValueError('ambiguous')
            key=(int(row['dns.id'],16),name,int(row['dns.flags.response']),qd,an)
            result.append((label,int(row['frame.time_epoch']),key))
            counts[(label,'eligible_dns_fields')]+=1
        except (ValueError,TypeError,UnicodeError):counts[(label,'invalid_dns_fields')]+=1
    return result,counts
def ethernet_candidates(path):
    rows=[];stats=Counter()
    with path.open('rb') as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for ts,raw in rd:
            stats['records']+=1
            try:
                ip=dpkt.ethernet.Ethernet(raw).data
                if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):continue
                udp=ip.data
                if not isinstance(udp,dpkt.udp.UDP) or 53 not in (udp.sport,udp.dport):continue
                stats['udp53']+=1
                dns=dpkt.dns.DNS(bytes(udp.data))
                stats['parsed_response' if dns.qr else 'parsed_query']+=1
                if len(dns.qd)!=1:
                    stats['excluded_question_count']+=1;continue
                name=normalized_name(dns.qd[0].name)
                if not name:
                    stats['excluded_empty_question']+=1;continue
                key=(int(dns.id),name,int(bool(dns.qr)),len(dns.qd),len(dns.an))
                rows.append((int(round(float(ts))),key))
                stats['eligible_response' if dns.qr else 'eligible_query']+=1
            except (dpkt.UnpackError,ValueError,UnicodeError,IndexError,TypeError):
                stats['parse_error']+=1
    return rows,stats

def audit(csv,pcap):
    lookup=defaultdict(list)
    for j,(t,k) in enumerate(pcap):lookup[k].append((t,j))
    exact=[];wide=[];rev_exact=Counter();rev_wide=Counter()
    for lab,t,k in csv:
        a=[j for pt,j in lookup.get(k,[]) if pt==t]
        b=[j for pt,j in lookup.get(k,[]) if abs(pt-t)<=1]
        exact.append(a);wide.append(b);rev_exact.update(a);rev_wide.update(b)
    stats=defaultdict(Counter);matched=set()
    for i,(lab,_,_) in enumerate(csv):
        a=exact[i];b=wide[i];c=stats[lab];c['eligible_csv_dns_rows']+=1
        if not a:c['no_exact_candidate']+=1
        elif len(a)>1:c['multiple_exact_candidates']+=1
        elif rev_exact[a[0]]>1:c['nonreciprocal_exact']+=1
        else:c['unique_reciprocal_exact']+=1
        if len(a)==len(b)==1 and a[0]==b[0] and rev_exact[a[0]]==rev_wide[b[0]]==1:
            c['robust_unique_both_tolerances']+=1;matched.add(a[0])
        else:c['not_robust']+=1
    # No packet-level labels persisted, only counts of robust correspondence.
    response_candidates=sum(k[2]==1 for _,k in pcap)
    matched_response=sum(pcap[j][1][2]==1 for j in matched)
    return {k:dict(v) for k,v in stats.items()}, {'eligible_ethernet_response_candidates':response_candidates,
        'robustly_corresponding_response_candidates':matched_response,
        'remaining_response_candidates_unlabeled':response_candidates-matched_response}
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    ap.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=ap.parse_args()
    root=Path(a.root).resolve();folder=Path(a.downloads);engine=root/'src/live_detection.py';before=sha(engine)
    ref=json.loads((root/REPORT).read_text(encoding='utf-8'))
    require(ref['research_only'] is True and ref['wlan1_ordinal_match'] is True,'Step713 reference mismatch')
    for n in ('DNS_Spoof.csv','DNS1_wlan0.pcap'):
        require(sha(folder/n)==ref['sources'][n]['sha256'],'Source hash mismatch')
    print('=== STEP 714: DNS CROSS-LAYER MESSAGE CORRESPONDENCE ===',flush=True)
    print('Matching rounded seconds and DNS message metadata; require unique reciprocal match at nominal and +/-1s tolerance. No packet labels assigned.',flush=True)
    csv,cc=csv_candidates(folder/'DNS_Spoof.csv');pcap,pc=ethernet_candidates(folder/'DNS1_wlan0.pcap')
    r,coverage=audit(csv,pcap)
    print('CSV FIELD COVERAGE:',{f'{a}:{b}':n for (a,b),n in cc.items()},flush=True)
    print('ETHERNET DNS OBSERVABILITY:',dict(pc),flush=True)
    print('CROSS-LAYER CANDIDATE CONSENSUS:',r,flush=True)
    print('RESPONSE COVERAGE:',coverage,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step714_dns_cross_layer_correspondence'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'reference_sha256':sha(root/REPORT),
        'csv_counts':{f'{a}:{b}':n for (a,b),n in cc.items()},'ethernet_counts':dict(pc),
        'aggregate_correspondence':r,'response_coverage':coverage,'packet_labels_assigned':False,
        'limitations':['Matching message metadata is not cryptographic identity or proof of maliciousness. Timestamp precision is seconds.',
         'Only single-question parsed UDP DNS messages considered; other messages excluded.',
         'WPA3 source labels are interval-derived and direction-confounded; unmatched responses cannot be assumed benign.',
         'No examples, DNS names, transaction IDs, raw timestamps or payload data emitted. No model fitting or traffic.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, source, firewall, dashboard or engine changes.',flush=True)
if __name__=='__main__':main()
