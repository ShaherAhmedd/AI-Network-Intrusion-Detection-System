"""Step 692: offline timestamp-format and interval ambiguity audit; no labels assigned."""
import argparse
import json
import ipaddress
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import nidps_step691_pcap_flow_alignment_preflight as prior

OFFSET_SECONDS = 3 * 3600

def corrected_start(start, hour, day, part):
    # Candidate only: source-specific 12-hour clock with missing AM/PM.
    afternoon = (day == 'Friday' and 'afternoon' in part.lower())
    monday_pm = day == 'Monday' and 1 <= hour <= 5
    return start + (43200 if (afternoon and 1 <= hour < 12) or monday_pm else 0)

def interval_match(t, start, duration, precision):
    return start - precision <= t <= start + duration + precision

def load_sample_intervals(archive, day, sample_keys):
    records = defaultdict(list)
    counts = Counter()
    with zipfile.ZipFile(archive) as z:
        names = [n for n in z.namelist() if n.lower().endswith('.csv') and day.lower()+'-workinghours' in n.lower()]
        prior.require(len(names) == (1 if day == 'Monday' else 3), 'Unexpected metadata portions')
        for name in names:
            print('  METADATA', name.split('/')[-1], flush=True)
            with z.open(name) as f:
                df = pd.read_csv(f, usecols=lambda c:c.strip() in prior.COLS, encoding='utf-8-sig', encoding_errors='replace', low_memory=False)
            df.columns = df.columns.str.strip()
            df = df[list(prior.COLS)]
            ts = df['Timestamp'].astype('string').str.strip()
            dt = pd.to_datetime(ts, format='mixed', dayfirst=True, errors='coerce')
            sec = dt.to_numpy(dtype='datetime64[s]').astype(np.int64)
            hours = dt.dt.hour.to_numpy()
            valid_time = dt.notna().to_numpy()
            precision = np.where(ts.str.contains(r'\d{1,2}:\d{2}:\d{2}', regex=True, na=False), 1, 60)
            for i, (a,b,ap,bp,proto,_,duration,label) in enumerate(df.itertuples(index=False,name=None)):
                try:
                    if int(proto) not in (6,17) or not 0<=int(ap)<=65535 or not 0<=int(bp)<=65535:
                        continue
                    k = prior.key(ipaddress.ip_address(str(a).strip()).packed,ap,ipaddress.ip_address(str(b).strip()).packed,bp,proto)
                except (ValueError,TypeError,OverflowError):
                    continue
                if k not in sample_keys:
                    continue
                lab = str(label).strip().upper()
                counts['sample_key_metadata_rows'] += 1
                try:
                    dur = float(duration)/1e6
                    if not valid_time[i] or not np.isfinite(dur) or dur < 0 or lab in ('','NAN','NONE','<NA>'):
                        raise ValueError('invalid interval')
                    start = int(sec[i])
                    records[k].append((lab,start,corrected_start(start,int(hours[i]),day,name),dur,int(precision[i])))
                except (ValueError,TypeError,OverflowError):
                    records[k].append((lab,None,None,None,None))
                    counts['invalid_sample_key_intervals'] += 1
    return records, counts

def summarize(samples, records, corrected):
    counts = Counter()
    for t, k in samples:
        rows = records.get(k, [])
        counts['decoded_samples'] += 1
        if not rows:
            counts['key_missing'] += 1
            continue
        group = 'single_row' if len(rows)==1 else 'repeated_key'
        counts[group+'_total'] += 1
        matched = []
        for lab,raw,fix,dur,p in rows:
            if raw is None:
                continue
            if interval_match(t-OFFSET_SECONDS,fix if corrected else raw,dur,p):
                matched.append(lab)
        if not matched:
            counts[group+'_no_interval'] += 1
            continue
        counts[group+'_interval_match'] += 1
        if len(matched)==1:
            counts['exactly_one_candidate_interval'] += 1
        else:
            counts['multiple_candidate_intervals'] += 1
        if len(set(matched))>1:
            counts['opposing_label_candidates'] += 1
        elif any(r[1] is None for r in rows):
            counts['same_label_candidates_with_invalid_intervals'] += 1
        else:
            counts['candidate_labels_agree'] += 1
    result = dict(counts)
    for name in ('single_row','repeated_key'):
        result[name+'_match_pct'] = 100*counts[name+'_interval_match']/max(1,counts[name+'_total'])
    return result

def audit(root, archive, day):
    print('START',day,flush=True)
    samples = []
    scan = Counter()
    path = root/'captures/cic_ids2017'/f'{day}-WorkingHours.pcap'
    for t,payload in prior.blocks(path,scan):
        k = prior.packet_key(payload)
        if k is not None:
            samples.append((t,k))
    records,metadata_counts = load_sample_intervals(archive,day,{k for _,k in samples})
    before = summarize(samples,records,False)
    after = summarize(samples,records,True)
    for name,result in [('ORIGINAL CLOCK',before),('12-HOUR FORMAT CANDIDATE',after)]:
        print(f'  {name}: single-row={result["single_row_match_pct"]:.2f}% | repeated-key={result["repeated_key_match_pct"]:.2f}%')
        print('  aggregate:',result,flush=True)
    return {'day':day,'scan_counts':dict(scan),'metadata_counts':dict(metadata_counts),'original_clock':before,'candidate_clock':after}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',default='.')
    root=Path(ap.parse_args().root).resolve()
    archive=root/'data_metadata/GeneratedLabelledFlows.zip'
    print('=== STEP 692: TIMESTAMP FORMAT / INTERVAL AMBIGUITY AUDIT ===',flush=True)
    print('Same stride and 3h offset as Step691. Candidate 12-hour correction; aggregate diagnostics only. No packet labels, training, holdout access or traffic.',flush=True)
    results=[audit(root,archive,day) for day in ('Monday','Friday')]
    out=root/'results/local_generalization/step692_timestamp_interval_audit'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    report=out/'report.json'
    report.write_text(json.dumps({'research_only':True,'clock_candidate_only':True,'packet_labels_assigned':False,'offset_candidate_hours':3,'sample_stride':prior.STRIDE,'results':results,'limitations':['Clock rule inferred retrospectively from metadata format; not independently verified.','A candidate interval match or label agreement is not verified packet ground truth.','Coarse minute timestamps and invalid/repeated intervals can create ambiguity.','Historical source captures; no independent holdout or DNS-Spoofing label evidence.']},indent=2),encoding='utf-8')
    print('REPORT:',report,flush=True)
    print('AUDIT COMPLETE | No training, threshold, model, firewall or original source changes.',flush=True)

if __name__=='__main__':
    main()
