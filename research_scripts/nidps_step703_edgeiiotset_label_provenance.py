"""STEP 703: external CSV/PCAP provenance, clock correspondence only."""
import argparse
import csv
import io
import json
import re
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from nidps_step701_edgeiiotset_diagnostic import reader, PREFIX, PORTSCAN
from nidps_step688_context_deep_network import sha, require

DAY = 86400 * 10**6
HOUR = 3600 * 10**6
CLOCK = re.compile(r'(?<!\d)(\d{2}):(\d{2}):(\d{2})\.(\d{1,9})(?!\d)')
CASES = [
    ('Heart_Rate', PREFIX+'Normal traffic/Heart_Rate/Heart_Rate.pcap',
     PREFIX+'Normal traffic/Heart_Rate/Heart_Rate.csv'),
    ('PortScan', PORTSCAN, PREFIX+'Attack traffic/Port_Scanning_attack.csv'),
]

def csv_clock(value):
    m = CLOCK.search(value or '')
    if not m:
        return None
    h, mi, s = map(int, m.groups()[:3])
    if h >= 24 or mi >= 60 or s >= 60:
        return None
    frac = m.group(4).ljust(9, '0')
    if int(frac[6:]) != 0:
        return None
    return ((h*60+mi)*60+s)*10**6 + int(frac[:6])

def audit(z, pcap, table):
    ticks = Counter()
    raw = 0
    days = set()
    with z.open(pcap) as f:
        for ts, _ in reader(f):
            us = int(round(ts*10**6))
            ticks[us % DAY] += 1
            days.add(us // DAY)
            raw += 1
    csv_ticks = Counter()
    label_counts = Counter()
    rows = 0
    bad = 0
    with z.open(table) as f:
        r = csv.DictReader(io.TextIOWrapper(f, encoding='utf-8-sig', newline=''))
        require(all(x in r.fieldnames for x in ('frame.time','Attack_label','Attack_type')), 'CSV schema changed')
        for row in r:
            rows += 1
            label_counts[(row['Attack_label'], row['Attack_type'])] += 1
            t = csv_clock(row['frame.time'])
            if t is None:
                bad += 1
            else:
                csv_ticks[t] += 1
    candidates = []
    for hour in range(24):
        overlap = 0
        unambiguous = 0
        for t, count in csv_ticks.items():
            matches = ticks.get((t+hour*HOUR)%DAY, 0)
            overlap += min(count,matches)
            if count == matches == 1:
                unambiguous += 1
        candidates.append({'utc_minus_csv_hours_mod24':hour,'one_to_one_count_upper_bound':overlap,
                           'unique_clock_matches':unambiguous})
    candidates.sort(key=lambda c:c['one_to_one_count_upper_bound'],reverse=True)
    best = candidates[0]
    return {'pcap_records':raw,'pcap_utc_days':len(days),'csv_rows':rows,
            'csv_labels':[{'binary':a,'class':b,'rows':n} for (a,b),n in sorted(label_counts.items())],
            'unparsed_or_submicrosecond_csv_rows':bad,
            'pcap_duplicate_clock_records':sum(n for n in ticks.values() if n>1),
            'csv_duplicate_clock_rows':sum(n for n in csv_ticks.values() if n>1),
            'top_clock_candidates':candidates[:3],
            'unique_clock_match_fraction_csv':best['unique_clock_matches']/rows if rows else None,
            'unique_clock_match_fraction_pcap':best['unique_clock_matches']/raw if raw else None,
            'independently_verified_attack_labels':False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',default='.')
    p.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'))
    a=p.parse_args()
    root=Path(a.root).resolve()
    engine=root/'src/live_detection.py'
    before=sha(engine)
    print('=== STEP 703: EDGE-IIOTSET CSV / PCAP LABEL PROVENANCE ===',flush=True)
    print('Clock-only aggregate correspondence; integer-hour offsets modulo 24; no packet label assignment, training or traffic.',flush=True)
    results={}
    with zipfile.ZipFile(a.archive) as z:
        for name,pcap,table in CASES:
            print('START:',name,flush=True)
            r=audit(z,pcap,table)
            results[name]=r
            print(name,r,flush=True)
    require(sha(engine)==before,'Engine hash changed')
    folder=root/'results/local_generalization/step703_edgeiiotset_label_provenance'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    folder.mkdir(parents=True,exist_ok=False)
    report=folder/'report.json'
    report.write_text(json.dumps({'research_only':True,'results':results,'limitations':[
        'Only time of day is compared; no dates, packet identity or payload are used.',
        'Whole-hour clock offsets are diagnostic candidates, not externally validated timezone metadata.',
        'Even exact unique timestamp matches do not verify whether scenario labels describe individual attacks.',
        'Only already inspected Heart_Rate and PortScan sources; no held-back capture opened.',
        'No packet label assignment or training; aggregate report only.']},indent=2),encoding='utf-8')
    print('REPORT:',report,flush=True)
    print('AUDIT COMPLETE. No model, threshold, engine or firewall changes.',flush=True)

if __name__=='__main__':
    main()
