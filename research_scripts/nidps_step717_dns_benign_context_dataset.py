"""Step717: benign-only DNS response context feature dataset; no fitting or attack labels."""
import argparse,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from itertools import islice
from pathlib import Path
import dpkt
import numpy as np
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha

REPORT='results/local_generalization/step716_pops_benign_train_prefix/20261226T025442762792Z/report.json'
ACQ='results/local_generalization/step715_pops_benign_archive_integrity/20261226T025038441917Z/report.json'
WINDOW=10
FEATURES=(
 'dns_bytes_mean','dns_bytes_std','dns_bytes_min','dns_bytes_max',
 'answers_mean','answers_std','authority_mean','additional_mean','nonempty_answer_fraction',
 'answer_ttl_mean','answer_ttl_std','no_answer_fraction',
 'error_response_fraction','truncated_fraction','authoritative_fraction','recursion_available_fraction','recursion_desired_fraction',
 'iat_mean','iat_std','iat_median','duration',
 'distinct_questions','distinct_responder_count','distinct_client_count','distinct_answer_type_count',
)

def response(ts,raw,c):
    c['records']+=1
    try:
        ip=dpkt.ethernet.Ethernet(raw).data
        if not isinstance(ip,dpkt.ip.IP):c['non_ipv4']+=1;return None
        tr=ip.data
        if not isinstance(tr,dpkt.udp.UDP) or 53 not in (tr.sport,tr.dport):return None
        c['udp53']+=1
        msg=dpkt.dns.DNS(bytes(tr.data))
        if not msg.qr:c['queries_excluded']+=1;return None
        if tr.sport!=53 or tr.dport==53 or int(msg.opcode)!=0 or len(msg.qd)!=1:
            c['unsupported_response']+=1;return None
        c['eligible_responses']+=1
        question=msg.qd[0]
        name=question.name if isinstance(question.name,bytes) else str(question.name).encode('utf-8',errors='replace')
        ttl=[float(rr.ttl) for rr in msg.an]
        # Identifiers stay transient and contribute only set-cardinality features.
        return (float(ts),len(bytes(tr.data)),len(msg.an),len(msg.ns),len(msg.ar),
            float(np.mean(ttl)) if ttl else 0.,int(bool(msg.an)),int(bool(msg.rcode)),
            int(bool(msg.tc)),int(bool(msg.aa)),int(bool(msg.ra)),int(bool(msg.rd)),
            (name.lower().rstrip(b'.'),int(question.type),int(question.cls)),
            bytes(ip.src),bytes(ip.dst),frozenset(int(rr.type) for rr in msg.an))
    except (dpkt.UnpackError,ValueError,IndexError,TypeError):
        c['parse_error']+=1;return None

def features(rows):
    require(len(rows)==WINDOW,'Window size mismatch')
    a=np.asarray([r[:12] for r in rows],np.float64);dt=np.diff(a[:,0])
    require((dt>=0).all() and a[-1,0]>a[0,0],'Invalid time window')
    ttl=a[a[:,6]>0,5]
    x=np.asarray([a[:,1].mean(),a[:,1].std(),a[:,1].min(),a[:,1].max(),
        a[:,2].mean(),a[:,2].std(),a[:,3].mean(),a[:,4].mean(),a[:,6].mean(),
        ttl.mean() if len(ttl) else 0.,ttl.std() if len(ttl) else 0.,1-a[:,6].mean(),
        a[:,7].mean(),a[:,8].mean(),a[:,9].mean(),a[:,10].mean(),a[:,11].mean(),
        dt.mean(),dt.std(),np.median(dt),a[-1,0]-a[0,0],
        len({r[12] for r in rows}),len({r[13] for r in rows}),len({r[14] for r in rows}),
        len(set().union(*(r[15] for r in rows)))],dtype=np.float32)
    require(x.shape==(len(FEATURES),) and np.isfinite(x).all() and np.all(x>=0),'Invalid DNS feature vector')
    return x

def extract(z,entry,limit):
    c=Counter();pending=[];xs=[]
    with z.open(entry) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for ts,raw in islice(rd,limit):
            r=response(ts,raw,c)
            if r is None:continue
            pending.append(r)
            if len(pending)==WINDOW:
                if any(b[0]<a[0] for a,b in zip(pending,pending[1:])) or pending[-1][0]<=pending[0][0]:
                    c['invalid_time_windows']+=1
                else:
                    xs.append(features(pending));c['accepted_windows']+=1
                pending=[]
    c['trailing_responses']=len(pending)
    require(c['eligible_responses']==WINDOW*(c['accepted_windows']+c['invalid_time_windows'])+c['trailing_responses'],'Response accounting mismatch')
    return xs,dict(c)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    ref=json.loads((root/REPORT).read_text(encoding='utf-8'));acq=json.loads((root/ACQ).read_text(encoding='utf-8'))
    require(ref['research_only'] is True and ref['validation_packet_records_opened'] is False and ref['holdout_packet_records_opened'] is False
            and ref['acquisition_report_sha256']==sha(root/ACQ),'Partition provenance mismatch')
    parts=ref['partitions'];require({k:len(v) for k,v in parts.items()}=={'train':18,'embargo_1':1,'validation':5,'embargo_2':1,'holdout':8},'Unexpected splits')
    archive=Path(acq['archive']);require(archive.stat().st_size==acq['archive_bytes'],'Archive size changed')
    limit=int(ref['train_prefix_records_per_file']);require(limit==25000,'Unexpected fixed prefix')
    print('=== STEP 717: BENIGN-ONLY DNS RESPONSE CONTEXT DATASET ===',flush=True)
    print('10 consecutive eligible IPv4 UDP DNS responses per file; 25 identity-free features. No queries used as negatives.',flush=True)
    print('Fixed 25,000 raw-record prefixes of predeclared train and validation captures; embargo / holdout unopened.',flush=True)
    print('Publisher-designated benign source only. No malicious labels or model training.',flush=True)
    arrays={};reports=[]
    with zipfile.ZipFile(archive) as z:
        for split in ('train','validation'):
            for i,item in enumerate(parts[split],1):
                info=z.getinfo(item['entry']);require(f'{info.CRC:08x}'==item['crc32'],'Source CRC mismatch')
                rows,counts=extract(z,item['entry'],limit)
                key=f'{split}_{i:02d}';arrays[key]=rows
                reports.append({'split':split,'capture_index':i,'entry_crc32':item['crc32'],'counts':counts})
                print(key,'responses',counts.get('eligible_responses',0),'windows',len(rows),flush=True)
    counts={s:sum(len(v) for k,v in arrays.items() if k.startswith(s+'_')) for s in ('train','validation')}
    complete=counts['train']>=10000 and counts['validation']>=2000 and all(len(v)>=100 for v in arrays.values())
    print('TOTAL WINDOWS:',counts,'| coverage gate',complete,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step717_dns_benign_context_dataset'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);files=[]
    if complete:
        for name,rows in arrays.items():
            x=np.stack(rows).astype(np.float32)
            dest=out/(name+'.npz');np.savez_compressed(dest,X=x)
            files.append({'file':dest.name,'split':name.split('_')[0],'capture_index':int(name.split('_')[1]),'windows':len(x),'sha256':sha(dest)})
    manifest=out/'manifest.json';manifest.write_text(json.dumps({'research_only':True,'deployment_approved':False,'complete':complete,
        'source_partition_report_sha256':sha(root/REPORT),'feature_names':list(FEATURES),'feature_extractor_sha256':sha(Path(__file__)),
        'window_size':WINDOW,'label_scope':'publisher_benign_scenario_response_context_only',
        'counts':counts,'sources':reports,'files':files,'holdout_packet_records_opened':False,
        'limitations':['Publisher benign scenario is proxy provenance; not verified per-response truth.',
        'Benign-only archive family and chronological split; no independently labelled malicious examples.',
        'Response-only contexts: no assumption of query matching; excluded protocols remain unscored.',
        'Consecutive eligible responses may skip other packets; no windows across capture boundaries.',
        'Raw identifiers, transaction IDs, DNS names, payloads and timestamps not persisted.',
        'No full archive hash recomputed; previous acquisition and member CRC metadata checked.']},indent=2),encoding='utf-8')
    print('MANIFEST:',manifest,flush=True);print('DATASET COMPLETE' if complete else 'COVERAGE FAILED; no arrays written',flush=True)
    print('No training, threshold, model replacement, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
