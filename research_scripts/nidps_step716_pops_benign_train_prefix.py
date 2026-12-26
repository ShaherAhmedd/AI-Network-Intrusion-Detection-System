"""Step716: prespecify chronological POPS benign partitions and audit training prefixes."""
import argparse,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from itertools import islice
from pathlib import Path
from nidps_step700_dns_transaction_observability import TransactionAudit
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha

REPORT='results/local_generalization/step715_pops_benign_archive_integrity/20261226T025038441917Z/report.json'
PREFIX_RECORDS=25000
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    a=ap.parse_args();root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    ref=json.loads((root/REPORT).read_text(encoding='utf-8'))
    require(ref['research_only'] is True and ref['deployment_approved'] is False and ref['packet_records_read'] is False,
            'Invalid acquisition report')
    archive=Path(ref['archive']);require(archive.stat().st_size==ref['archive_bytes'],'Archive size changed')
    entries=sorted(ref['entries'],key=lambda r:r['entry'])
    require(len(entries)==33 and all(r['format']=='pcap' and r['linktype']==1 for r in entries),'Unexpected capture inventory')
    # Partition by filename chronology before any packet records are inspected.
    parts={'train':entries[:18],'embargo_1':entries[18:19],'validation':entries[19:24],
           'embargo_2':entries[24:25],'holdout':entries[25:]}
    require(sum(map(len,parts.values()))==33,'Partition count mismatch')
    print('=== STEP 716: POPS BENIGN DNS TRAIN-PREFIX OBSERVABILITY ===',flush=True)
    print('Chronological file split BEFORE packet reads:',{k:len(v) for k,v in parts.items()},flush=True)
    print('Only first 25,000 records of each TRAIN capture; all other packet records remain unopened.',flush=True)
    print('Same source family; held-back files are not independent external validation. No training or labels assigned.',flush=True)
    aggregate=Counter();results=[]
    with zipfile.ZipFile(archive) as z:
        require(set(e.filename for e in z.infolist() if not e.is_dir())=={r['entry'] for r in entries},'ZIP member inventory changed')
        for item in entries:
            info=z.getinfo(item['entry'])
            require(f'{info.CRC:08x}'==item['crc32'] and info.file_size==item['bytes_uncompressed'],'ZIP directory metadata mismatch')
        for i,item in enumerate(parts['train'],1):
            tracker=TransactionAudit()
            with z.open(item['entry']) as f:
                rd=reader(f);require(rd.datalink()==1,'Unexpected capture format')
                for ts,raw in islice(rd,PREFIX_RECORDS):tracker.observe(float(ts),raw)
            stats=tracker.finish();aggregate.update(stats)
            results.append({'training_capture_index':i,'entry_crc32':item['crc32'],'counts':stats})
            print(f'TRAIN {i:02d} | records={stats.get("records",0):,} DNS={stats.get("parsed_dns_records",0):,} queries={stats.get("eligible_queries",0):,} responses={stats.get("eligible_responses",0):,} matched={stats.get("matched_responses",0):,}',flush=True)
    print('AGGREGATE:',dict(aggregate),flush=True)
    q=aggregate['eligible_queries'];r=aggregate['eligible_responses'];matched=aggregate['matched_responses']
    print('TRANSACTION OBSERVABILITY:',{'eligible_queries':q,'eligible_responses':r,'matched_responses':matched,
          'matched_response_fraction':matched/r if r else None},flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step716_pops_benign_train_prefix'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'acquisition_report_sha256':sha(root/REPORT),
         'archive_sha256_from_step715':ref['sha256'],'archive_sha256_recomputed':False,
         'partitions':{k:[{'entry':r['entry'],'crc32':r['crc32']} for r in v] for k,v in parts.items()},
         'train_prefix_records_per_file':PREFIX_RECORDS,'results':results,'aggregate':dict(aggregate),
         'validation_packet_records_opened':False,'holdout_packet_records_opened':False,'limitations':[
             'Publisher-designated benign source, not independently verified transaction truth.',
             'Files from one historical capture family; chronological embargo is not proof of independent sessions.',
             'Only bounded training prefixes inspected; transaction state resets per file, so pairing may be incomplete.',
             'Archive size and ZIP central metadata verified against Step715; full archive hash not recomputed.',
             'No packet labels or raw addresses, names, DNS IDs, timestamps or payloads written. No training.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, firewall, dashboard or original source changes.',flush=True)
if __name__=='__main__':main()
