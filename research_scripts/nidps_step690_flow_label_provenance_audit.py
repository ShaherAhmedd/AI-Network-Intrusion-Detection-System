"""Offline aggregate flow-label provenance audit; no packet labels assigned."""
import argparse
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd


COLS=('Source IP','Destination IP','Source Port','Destination Port','Protocol','Timestamp','Flow Duration','Label')


def require(ok,msg):
    if not ok:raise ValueError(msg)


def audit_group(df):
    # Canonical direction-neutral flow key is temporary diagnostic metadata,
    # never a model feature; no keys or addresses are emitted or persisted.
    sp=pd.to_numeric(df['Source Port'],errors='coerce');dp=pd.to_numeric(df['Destination Port'],errors='coerce');proto=pd.to_numeric(df['Protocol'],errors='coerce')
    src=df['Source IP'].astype('string').str.strip();dst=df['Destination IP'].astype('string').str.strip()
    label=df['Label'].astype('string').str.strip().str.upper()
    valid=src.notna()&dst.notna()&src.ne('')&dst.ne('')&sp.between(0,65535)&dp.between(0,65535)&proto.isin([6,17])&label.notna()&label.ne('')
    x=df.loc[valid].copy();sp=sp[valid].astype('int64').astype('string');dp=dp[valid].astype('int64').astype('string');proto=proto[valid].astype('int64').astype('string')
    a=src[valid]+'|'+sp;b=dst[valid]+'|'+dp
    swap=a>b;lo=a.where(~swap,b);hi=b.where(~swap,a)
    key=proto+'|'+lo+'|'+hi
    ts=x['Timestamp'].astype('string').str.strip();parsed=pd.to_datetime(ts,format='mixed',dayfirst=True,errors='coerce')
    duration=pd.to_numeric(x['Flow Duration'],errors='coerce')
    # Timestamp precision is a property of textual metadata, not alignment proof.
    has_seconds=ts.str.contains(r'\d{1,2}:\d{2}:\d{2}',regex=True,na=False)
    per=pd.DataFrame({'key':key,'label':label[valid]})
    counts=per.groupby('key',sort=False).agg(rows=('label','size'),labels=('label','nunique'))
    mixed=counts['labels']>1;repeat=counts['rows']>1
    key_bad=set(counts.index[mixed]);bad_rows=per['key'].isin(key_bad)
    label_counts={str(k):int(v) for k,v in per['label'].value_counts().items()}
    conflicted={str(k):int(v) for k,v in per.loc[bad_rows,'label'].value_counts().items()}
    return {'rows_total':len(df),'valid_tcp_udp_rows':len(per),'excluded_invalid_or_non_tcp_udp':int(len(df)-len(per)),'labels':label_counts,'timestamp_parse_errors':int(parsed.isna().sum()),'timestamp_rows_with_seconds':int(has_seconds.sum()),'invalid_or_negative_duration':int((duration.isna()|(duration<0)).sum()),'unique_bidirectional_keys':len(counts),'repeated_keys':int(repeat.sum()),'conflicting_label_keys':int(mixed.sum()),'rows_on_conflicting_keys':int(bad_rows.sum()),'conflicting_rows_by_label':conflicted}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');root=Path(ap.parse_args().root).resolve();archive=root/'data_metadata/GeneratedLabelledFlows.zip'
    require(archive.is_file(),'Missing flow metadata archive')
    print('=== STEP 690: FLOW LABEL PROVENANCE AUDIT ===',flush=True)
    print('Aggregate CICIDS2017 labels/keys from existing archive. No packet assignment, training, holdout access or traffic transmission.',flush=True)
    results=[]
    with zipfile.ZipFile(archive) as z:
        entries=[n for n in z.namelist() if n.lower().endswith('.csv') and ('monday-workinghours' in n.lower() or 'friday-workinghours' in n.lower())]
        require(len(entries)==4,'Expected Monday + three Friday metadata CSVs')
        for day in ('Monday','Friday'):
            members=[n for n in entries if day.lower()+'-workinghours' in n.lower()];frames=[]
            for name in members:
                print('READ',name.split('/')[-1],flush=True)
                with z.open(name) as f:
                    df=pd.read_csv(f,usecols=lambda c:c.strip() in COLS,encoding='utf-8-sig',encoding_errors='replace',low_memory=False,dtype={' Timestamp':'string','Timestamp':'string'})
                df.columns=df.columns.str.strip();require(set(COLS)==set(df.columns),'Missing metadata columns');frames.append(df)
            # Friday must audit all portions together so other scenarios can
            # expose conflicting keys rather than be silently ignored.
            combined=pd.concat(frames,ignore_index=True);del frames
            r=audit_group(combined);r['capture_day']=day;results.append(r)
            print(f'{day} valid TCP/UDP rows={r["valid_tcp_udp_rows"]:,} excluded={r["excluded_invalid_or_non_tcp_udp"]:,}',flush=True)
            print('  label counts:',r['labels'],flush=True)
            print(f'  parsed timestamp errors={r["timestamp_parse_errors"]:,} | timestamps with seconds={r["timestamp_rows_with_seconds"]:,} | invalid/negative durations={r["invalid_or_negative_duration"]:,}',flush=True)
            print(f'  unique keys={r["unique_bidirectional_keys"]:,} repeated={r["repeated_keys"]:,} conflict keys={r["conflicting_label_keys"]:,} conflict rows={r["rows_on_conflicting_keys"]:,}',flush=True)
            print('  conflicting rows by label:',r['conflicting_rows_by_label'],flush=True);del combined
    # PCAP presence alone does not establish clock alignment or full coverage.
    captures={day:(root/'captures/cic_ids2017'/f'{day}-WorkingHours.pcap').is_file() for day in ('Monday','Friday')}
    print('Corresponding PCAP presence:',captures,flush=True)
    print('NOTE: flow metadata labels are richer than scenario names, but matching packet/flow clocks and keys is still unverified.',flush=True)
    print('NOTE: CICIDS2017 already used historically; no new independent holdout claim. DNS-Spoofing labels not established here.',flush=True)
    report={'research_only':True,'deployment_approved':False,'audit':results,'pcap_presence':captures,'packet_alignment_verified':False,'limitations':['Source CSV flow labels are not assumed perfect.','Canonical keys may be reused; conflicts and timestamp precision limit attribution.','Prior CICIDS2017 exposure means this is not pristine independent evaluation.','No validated DNS-Spoofing source in this audit.']}
    out=root/'results/local_generalization/step690_flow_label_provenance'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False);rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('AUDIT COMPLETE | no training, model changes or firewall actions.',flush=True)


if __name__=='__main__':main()
