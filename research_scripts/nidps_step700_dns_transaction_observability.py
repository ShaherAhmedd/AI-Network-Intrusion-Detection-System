"""Step 700: train-prefix DNS transaction observability, aggregate diagnostics only."""
import argparse
import hashlib
import heapq
import json
import math
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import dpkt

AUDIT='results/local_generalization/step685b_pcap_metadata_audit/20261225T193145572220Z/report.json'
TARGET='results/local_generalization/step687_context_dataset/20261225T193734737108Z/manifest.json'
TTL=30.0  # correlation horizon, not a security rule
MAX_ACTIVE=100000
def require(ok,msg):
    if not ok:raise ValueError(msg)

def records(path,count):
    with path.open('rb',buffering=4*1024*1024) as f:
        gh=f.read(24);require(len(gh)==24 and gh[:4]==b'\xd4\xc3\xb2\xa1','Unexpected PCAP format')
        head=struct.Struct('<IIII')
        for _ in range(count):
            hdr=f.read(16);require(len(hdr)==16,'Incomplete header before training boundary')
            sec,frac,inc,orig=head.unpack(hdr);require(frac<1000000 and inc<=orig and inc<=16*1024*1024,'Invalid record header')
            payload=f.read(inc);require(len(payload)==inc,'Incomplete payload')
            yield sec+frac/1e6,payload

def identity(ip,udp,dns,q):
    # Volatile association only. No endpoint, name, ID or answer values are written.
    name=q.name if isinstance(q.name,bytes) else str(q.name).encode('utf-8',errors='replace')
    question=(hashlib.sha256(name.lower().rstrip(b'.')).digest(),int(q.type),int(q.cls))
    client=(bytes(ip.dst),int(udp.dport)) if dns.qr else (bytes(ip.src),int(udp.sport))
    server=(bytes(ip.src),int(udp.sport)) if dns.qr else (bytes(ip.dst),int(udp.dport))
    return (client,server,int(dns.id),question)

def answer_fingerprint(dns):
    # Compare only address answer sets, ignoring order and TTL. No raw values output.
    if dns.tc or int(dns.rcode)!=0:return None
    answers=[]
    for rr in dns.an:
        kind=int(rr.type)
        if kind not in (1,28):continue
        raw=bytes(rr.rdata)
        if len(raw)!=(4 if kind==1 else 16):continue
        name=rr.name if isinstance(rr.name,bytes) else str(rr.name).encode('utf-8',errors='replace')
        answers.append((hashlib.sha256(name.lower().rstrip(b'.')).digest(),kind,int(rr.cls),raw))
    if not answers:return None
    return frozenset(answers)

class TransactionAudit:
    def __init__(self):
        self.stats=Counter();self.active={};self.expiry=[];self.index=0;self.previous=None
    def expire(self,t):
        while self.expiry and self.expiry[0][0]<t:
            _,i,k=heapq.heappop(self.expiry)
            if k in self.active and self.active[k][0]==i:
                _,responded,_=self.active.pop(k)
                if not responded:self.stats['expired_without_observed_response']+=1
    def observe(self,t,payload):
        s=self.stats;s['records']+=1
        if self.previous is not None and t<self.previous:
            # Conservatively reset association rather than match across backwards clock.
            s['timestamp_regressions']+=1;s['state_discarded_clock_regression']+=len(self.active)
            self.active.clear();self.expiry.clear()
        self.previous=t
        try:
            ip=dpkt.ethernet.Ethernet(payload).data
            if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):return
            s['ip_records']+=1
            udp=ip.data
            if not isinstance(udp,dpkt.udp.UDP):return
            s['udp_records']+=1
            if 53 not in (udp.sport,udp.dport):return
            s['udp_port53_records']+=1
            dns=dpkt.dns.DNS(bytes(udp.data));s['parsed_dns_records']+=1
            if int(dns.opcode)!=0 or len(dns.qd)!=1:
                s['unsupported_dns_question']+=1;return
            if (dns.qr and udp.sport!=53) or (not dns.qr and udp.dport!=53):
                s['unexpected_direction']+=1;return
            if udp.sport==53 and udp.dport==53:
                s['ambiguous_direction']+=1;return
            q=dns.qd[0];k=identity(ip,udp,dns,q)
            self.expire(t)
            if not dns.qr:
                s['eligible_queries']+=1
                if k in self.active and not self.active[k][1]:
                    s['repeated_pending_query']+=1;return
                if len(self.active)>=MAX_ACTIVE and k not in self.active:
                    s['state_limit_queries_excluded']+=1;return
                self.index+=1
                self.active[k]=(self.index,False,None)
                heapq.heappush(self.expiry,(t+TTL,self.index,k))
                s['query_transactions_started']+=1
            else:
                s['eligible_responses']+=1
                if int(dns.rcode)!=0:s['nonzero_response_code']+=1
                if dns.tc:s['truncated_dns_response']+=1
                if k not in self.active:
                    s['response_without_observed_matching_query']+=1;return
                s['matched_responses']+=1
                i,responded,first=self.active[k]
                current=answer_fingerprint(dns)
                if not responded:s['transactions_with_observed_response']+=1
                else:
                    s['additional_matched_responses']+=1
                    if first is not None and current is not None:
                        s['comparable_additional_address_responses']+=1
                        s['same_address_answer_set' if first==current else 'different_address_answer_set']+=1
                self.active[k]=(i,True,first if first is not None else current)
        except (dpkt.UnpackError,ValueError,IndexError,struct.error,TypeError):
            s['decode_or_parse_errors']+=1
    def finish(self):
        self.stats['pending_unanswered_at_boundary']=sum(not v[1] for v in self.active.values())
        self.stats['pending_answered_at_boundary']=sum(v[1] for v in self.active.values())
        return dict(self.stats)

def family(items,category):
    items=sorted(items,key=lambda i:i['first_timestamp'])
    total=sum(int(i['packet_records']) for i in items);limit=math.floor(total*.65)
    tracker=TransactionAudit();consumed=0;sources=[]
    print('START TRAIN PREFIX',category,'records',limit,flush=True)
    for item in items:
        take=min(int(item['packet_records']),limit-consumed)
        if take<=0:break
        path=Path(item['file']);require(path.stat().st_size==item['bytes'],'Capture size mismatch')
        print('  reading train records only:',path.name,take,flush=True)
        for t,payload in records(path,take):
            tracker.observe(t,payload);consumed+=1
            if consumed%1_000_000==0:print('  processed',f'{consumed:,}',flush=True)
        sources.append({'file':path.name,'training_records_read':take,'prior_audit_sha256':item['sha256']})
    require(consumed==limit,'Train boundary mismatch')
    s=tracker.finish()
    rate=lambda a,b:float(s.get(a,0)/s[b]) if s.get(b,0) else None
    summary={'parsed_dns_fraction_of_records':rate('parsed_dns_records','records'),'matched_response_fraction':rate('matched_responses','eligible_responses'),'additional_address_answer_difference_fraction':rate('different_address_answer_set','comparable_additional_address_responses')}
    print(category,'COUNTS:',s,flush=True);print(category,'FRACTIONS:',summary,flush=True)
    return {'scenario':category,'train_records':consumed,'sources':sources,'counts':s,'fractions':summary}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve()
    src=json.loads((root/AUDIT).read_text(encoding='utf-8'));target=json.loads((root/TARGET).read_text(encoding='utf-8'))
    require(src['structural_pass'] is True and src['research_only'] is True,'Missing raw capture integrity audit')
    require(target['research_only'] is True and target['complete'] is True and target['split_policy']['train']==[0.0,.65],'Unexpected Step687 split')
    print('=== STEP 700: DNS TRANSACTION OBSERVABILITY AUDIT ===',flush=True)
    print('Benign and DNS-Spoofing capture TRAIN PREFIX only. UDP port53 observability and response pairing; aggregate diagnostics, NO attack labels or training.',flush=True)
    results=[]
    for category,expected in [('Benign',4),('DNS-Spoofing',1)]:
        items=[i for i in src['files'] if i['category_hint']==category]
        require(len(items)==expected,'Unexpected capture source count')
        results.append(family(items,category))
    out=root/'results/local_generalization/step700_dns_transaction_observability'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'training_performed':False,'packet_labels_assigned':False,'validation_or_holdout_records_decoded':False,'association_horizon_seconds':TTL,'results':results,'limitations':['Scenario labels are not verified transactions. Unmatched or differing responses can have benign causes and are not attack labels.','Only decoded UDP port 53, standard single-question DNS; excludes TCP DNS, encrypted DNS, and other unsupported traffic.','Finite correlation horizon, capture truncation and missing packets affect pairing; additional response comparison ignores TTL and order.','Raw identities, names, transaction IDs, responses and payload values held transiently only; no example records saved.','Source size checked against prior integrity audit; no full hash recomputed because only training prefixes read.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('AUDIT COMPLETE. No training, model, threshold, deployment, firewall or original source changes.',flush=True)

if __name__=='__main__':main()
