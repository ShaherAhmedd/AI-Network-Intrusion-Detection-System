"""Offline packet decode and richer feature feasibility, no label assignment."""
import argparse
import hashlib
import json
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import dpkt
import numpy as np


FEATURES = (
    'ipv4_fraction','ipv6_fraction','tcp_fraction','udp_fraction','icmp_fraction',
    'transport_decoded_fraction','distinct_sources','distinct_destinations',
    'distinct_endpoint_pairs','distinct_transport_flows','distinct_source_ports',
    'distinct_destination_ports','bidirectional_flow_fraction',
    'length_mean','length_std','length_min','length_max',
    'iat_mean','iat_std','iat_median','duration',
    'tcp_syn_fraction','tcp_ack_fraction','tcp_reset_fraction',
    'udp_dns_candidate_fraction','udp_dns_decoded_fraction',
    'udp_dns_query_fraction','udp_dns_response_fraction',
)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(payload, timestamp, stats):
    """Produce transient packet metadata. Never persist identities or payloads."""
    stats['sampled'] += 1
    try:
        eth = dpkt.ethernet.Ethernet(payload)
    except (dpkt.UnpackError, ValueError, IndexError):
        stats['ethernet_decode_errors'] += 1
        return None
    ip = eth.data
    if isinstance(ip, dpkt.ip.IP):
        version=4
    elif isinstance(ip, dpkt.ip6.IP6):
        version=6
    else:
        stats['non_ip'] += 1
        return None
    stats[f'ipv{version}'] += 1
    src,dst=bytes(ip.src),bytes(ip.dst)
    transport=ip.data
    proto=int(getattr(ip,'p',getattr(ip,'nxt',0)))
    sport=dport=None; tcp=udp=icmp=0; flags=0; dns_candidate=dns_ok=dns_query=dns_response=0
    if isinstance(transport,dpkt.tcp.TCP):
        tcp=1;proto=6;sport,dport=int(transport.sport),int(transport.dport);flags=int(transport.flags)
        stats['tcp_decoded']+=1
    elif isinstance(transport,dpkt.udp.UDP):
        udp=1;proto=17;sport,dport=int(transport.sport),int(transport.dport);stats['udp_decoded']+=1
        if 53 in (sport,dport):
            dns_candidate=1;stats['udp_dns_candidates']+=1
            try:
                dns=dpkt.dns.DNS(bytes(transport.data));dns_ok=1
                dns_response=int(bool(dns.qr));dns_query=1-dns_response
                stats['udp_dns_decoded']+=1
            except (dpkt.UnpackError,ValueError,IndexError,struct.error):
                stats['udp_dns_decode_errors']+=1
    elif isinstance(transport,(dpkt.icmp.ICMP,dpkt.icmp6.ICMP6)):
        icmp=1;stats['icmp_decoded']+=1
    else:
        stats['other_or_unparsed_ip_transport']+=1
    return (timestamp,len(payload),version,src,dst,tcp,udp,icmp,proto,sport,dport,flags,dns_candidate,dns_ok,dns_query,dns_response)


def window_features(rows):
    """Ten eligible IP packets; no absolute timestamps, addresses or raw ports in output."""
    require(len(rows)==10,'Expected exactly ten IP packets')
    n=len(rows);ts=np.asarray([r[0] for r in rows],dtype=np.float64);length=np.asarray([r[1] for r in rows],dtype=np.float64)
    require(np.all(np.diff(ts)>=0),'Nonmonotonic sample window');iat=np.diff(ts)
    flows={(r[3],r[4],r[8],r[9],r[10]) for r in rows if r[9] is not None}
    reversed_count=sum((b,a,p,d,s) in flows for a,b,p,s,d in flows)
    avg=lambda ix:sum(r[ix] for r in rows)/n
    result=[sum(r[2]==4 for r in rows)/n,sum(r[2]==6 for r in rows)/n,avg(5),avg(6),avg(7),sum(r[5]+r[6]+r[7]>0 for r in rows)/n,
            len({r[3] for r in rows}),len({r[4] for r in rows}),len({(r[3],r[4]) for r in rows}),len(flows),
            len({r[9] for r in rows if r[9] is not None}),len({r[10] for r in rows if r[10] is not None}),reversed_count/max(len(flows),1),
            length.mean(),length.std(),length.min(),length.max(),iat.mean(),iat.std(),np.median(iat),ts[-1]-ts[0],
            sum(bool(r[11]&dpkt.tcp.TH_SYN) for r in rows)/n,sum(bool(r[11]&dpkt.tcp.TH_ACK) for r in rows)/n,sum(bool(r[11]&dpkt.tcp.TH_RST) for r in rows)/n,
            avg(12),avg(13),avg(14),avg(15)]
    z=np.asarray(result,dtype=np.float64);require(z.shape==(len(FEATURES),) and np.isfinite(z).all(),'Invalid feature output');return z


def scan(item):
    path=Path(item['file']);require(path.stat().st_size==item['bytes'],'File size changed')
    n=int(item['packet_records']);size=2000
    starts=np.linspace(0,n-size,5,dtype=np.int64).tolist()
    stats=Counter();windows=[];pending=[];h=hashlib.sha256();block=0;records=0
    with path.open('rb',buffering=4*1024*1024) as f:
        gh=f.read(24);require(gh[:4]==b'\xd4\xc3\xb2\xa1' and len(gh)==24,'Unexpected PCAP format')
        h.update(gh);record=struct.Struct('<IIII')
        while True:
            hdr=f.read(16)
            if not hdr:break
            require(len(hdr)==16,'Truncated record header')
            sec,frac,inc,orig=record.unpack(hdr);require(frac<1000000 and inc<=orig and inc<=16*1024*1024,'Invalid record metadata')
            payload=f.read(inc);require(len(payload)==inc,'Truncated payload');h.update(hdr);h.update(payload)
            if block<len(starts) and starts[block]<=records<starts[block]+size:
                row=decode(payload,sec+frac/1e6,stats)
                if row is not None:
                    pending.append(row)
                    if len(pending)==10:
                        windows.append(window_features(pending));pending=[]
                if records==starts[block]+size-1:
                    stats['partial_ip_rows_discarded']+=len(pending);pending=[];block+=1
            records+=1
    require(records==n and block==5 and h.hexdigest()==item['sha256'],'Audit hash/record mismatch')
    require(len(windows)>0,'No IP windows in sampled blocks')
    return {'file':path.name,'hash_verified':True,'sample_blocks':5,'sample_packet_records':stats['sampled'],'valid_feature_windows':len(windows),'feature_count':len(FEATURES),'counts':dict(stats)}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');ap.add_argument('--audit',default='results/local_generalization/step685b_pcap_metadata_audit/20261225T193145572220Z/report.json');args=ap.parse_args()
    root=Path(args.root).resolve();audit=Path(args.audit);audit=audit if audit.is_absolute() else root/audit
    doc=json.loads(audit.read_text(encoding='utf-8'));require(doc['research_only'] is True and doc['structural_pass'] is True and len(doc['files'])==6,'Invalid structural audit')
    print('=== STEP 686: RAW PACKET FEATURE PREFLIGHT ===',flush=True)
    print('Five dispersed contiguous samples per capture, 2,000 packet records each; full SHA256 verified. Offline only, NO labels or training.',flush=True)
    benign=sorted([r for r in doc['files'] if r['category_hint']=='Benign'],key=lambda r:r['first_timestamp'])
    gaps=[b['first_timestamp']-a['last_timestamp'] for a,b in zip(benign,benign[1:])]
    print('Benign file-to-file boundary gaps (s):',[round(g,6) for g in gaps],flush=True)
    print('Treat closely adjacent files as one source family; independence not established.',flush=True)
    results=[]
    for item in doc['files']:
        print('START',Path(item['file']).name,flush=True)
        r=scan(item);results.append(r);c=r['counts']
        print(f'  SAMPLE={r["sample_packet_records"]:,} | decoded IP={c.get("ipv4",0)+c.get("ipv6",0):,} | non-IP={c.get("non_ip",0):,} | Ethernet errors={c.get("ethernet_decode_errors",0):,} | finite 10-IP windows={r["valid_feature_windows"]:,}',flush=True)
        print(f'  UDP DNS parse availability: {c.get("udp_dns_decoded",0):,}/{c.get("udp_dns_candidates",0):,} (not ground truth)',flush=True)
    report={'research_only':True,'deployment_approved':False,'structural_audit':str(audit),'feature_names':list(FEATURES),'files':results,'benign_adjacent_gaps_seconds':gaps,'capture_labels_verified':False,'independent_sessions_verified':False,'pass':True,'limitations':['Bounded samples, not exhaustive packet decode. Full hashes match previously scanned local files; not publisher confirmation.','No raw identities, payloads, absolute timestamps, filenames or labels enter feature vectors.','DNS decode availability is not a DNS-spoofing label.','Source filenames are only provenance hints; capture/window ground truth remains unverified.','No class metrics are inferred from sample counts.']}
    out=root/'results/local_generalization/step686_packet_feature_preflight'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False);rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('FEATURE CONTRACT:',len(FEATURES),'identity-free numerical features | sample windows:',sum(r['valid_feature_windows'] for r in results),flush=True)
    print('PREFLIGHT COMPLETE | label/split validation still required.',flush=True);print('REPORT:',rp,flush=True)
    print('No feature dataset created, no model or firewall changes.',flush=True)


if __name__=='__main__':main()
