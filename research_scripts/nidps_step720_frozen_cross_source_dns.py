"""Step720: frozen DNS AE cross-source scenario diagnostic; no tuning."""
import argparse,json,struct
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step719_frozen_dns_holdout_and_scenario import load_frozen,evaluate,EXPECTED_SHA,PROVENANCE
from nidps_step717_dns_benign_context_dataset import response,features,WINDOW
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step687_build_context_dataset import limits,AUDIT
from nidps_step697_cross_capture_scenario_diagnostic import TARGET
from nidps_step688_context_deep_network import require,sha

PREVIOUS='results/local_generalization/step719_frozen_dns_holdout_and_scenario/20261226T030446774830Z/report.json'
def read(p):return json.loads(p.read_text(encoding='utf-8'))

def validation_records(path,start,end,total):
    # Skip only record headers / seek payloads until selected range. Never decode other splits.
    with path.open('rb',buffering=4*1024*1024) as f:
        gh=f.read(24);require(len(gh)==24 and gh[:4]==b'\xd4\xc3\xb2\xa1','Unexpected PCAP format')
        require((struct.unpack('<I',gh[20:24])[0]&0xffff)==1,'Expected Ethernet')
        hdr=struct.Struct('<IIII')
        require(0<=start<end<=total,'Invalid selected bounds')
        for i in range(end):
            h=f.read(16);require(len(h)==16,'Truncated record header')
            s,us,inc,orig=hdr.unpack(h);require(us<1000000 and inc<=orig and inc<=16*1024*1024,'Invalid record metadata')
            if i<start:f.seek(inc,1);continue
            raw=f.read(inc);require(len(raw)==inc,'Truncated selected record')
            yield s+us/1e6,raw

def collect(records):
    c=Counter();xs=[];pending=[]
    for ts,raw in records:
        r=response(ts,raw,c)
        if r is None:continue
        pending.append(r)
        if len(pending)==WINDOW:
            if any(b[0]<a[0] for a,b in zip(pending,pending[1:])) or pending[-1][0]<=pending[0][0]:c['invalid_time_windows']+=1
            else:xs.append(features(pending));c['accepted_windows']+=1
            pending=[]
    c['trailing_responses']=len(pending)
    require(c['eligible_responses']==WINDOW*(c['accepted_windows']+c['invalid_time_windows'])+c['trailing_responses'],'Response accounting mismatch')
    return xs,dict(c)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=p.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2);m,mean,std,threshold=load_frozen(root)
    prior=read(root/PREVIOUS)
    require(prior['checkpoint_sha256']==EXPECTED_SHA and prior['holdout_opened'] is True and prior['benign_gate_pass'] is False,'Unexpected frozen reference')
    doc=read(root/TARGET);audit=read(root/AUDIT)
    require(doc['research_only'] is True and doc['label_scope']=='capture_scenario_weak_labels' and doc['split_policy']['validation']==[.7,.85],'Historical split mismatch')
    raw={item['sha256']:item for item in audit['files']}
    print('=== STEP 720: FROZEN CROSS-SOURCE DNS RESPONSE DIAGNOSTIC ===',flush=True)
    print('CICIoT2023 historical validation record ranges only; WPA3 already-audited unlabelled Ethernet capture.',flush=True)
    print('Frozen AE and threshold. Scenario anomaly flags are not verified FPR or DNS-Spoofing recall.',flush=True)
    results=[]
    for family in ('Benign','DNS-Spoofing'):
        sources=[r for r in doc['source_families'] if r['capture_family']==family]
        n=sum(r['records'] for r in sources)
        lo,hi=next((lo,hi) for name,lo,hi in limits(n) if name=='validation')
        for s in sources:
            start=max(0,lo-s['family_record_offset']);end=min(s['records'],hi-s['family_record_offset'])
            if start>=end:continue
            item=raw[s['sha256']];path=Path(item['file'])
            require(item['packet_records']==s['records'] and path.stat().st_size==item['bytes'],'Source metadata mismatch')
            rows,counts=collect(validation_records(path,start,end,s['records']))
            require(counts['records']==end-start,'Selected record count mismatch')
            r={'source_family':family,'source_index':s['source_index'],'counts':counts,**evaluate(rows,m,mean,std,threshold)}
            results.append(r);print('CICIoT2023:',r,flush=True)
    prov=read(root/PROVENANCE);path=Path(a.downloads)/'DNS1_wlan0.pcap';require(sha(path)==prov['sources'][path.name]['sha256'],'WPA3 capture hash mismatch')
    with path.open('rb') as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        rows,counts=collect(rd)
    r={'source_family':'WPA3 mixed unlabelled Ethernet','counts':counts,**evaluate(rows,m,mean,std,threshold)}
    results.append(r);print('WPA3:',r,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step720_frozen_cross_source_dns'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    rp=out/'report.json';rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'checkpoint_sha256':EXPECTED_SHA,
        'threshold':threshold,'results':results,'pops_holdout_reopened':False,'ciciot_holdout_decoded':False,
        'limitations':['CICIoT2023 capture scenario labels and WPA3 unmatched Ethernet responses do not establish individual maliciousness.',
          'CICIoT2023 validation historically explored; no pristine external evaluation claim.',
          'CICIoT source size checked against prior full hash audit; raw source hash not recomputed.',
          'Only eligible IPv4 UDP DNS response contexts scored. No tuning or model replacement.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No training, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
