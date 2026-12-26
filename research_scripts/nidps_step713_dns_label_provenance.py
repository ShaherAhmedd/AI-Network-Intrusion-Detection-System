"""Step713: offline WPA3/POPS DNS label and capture provenance; aggregate only."""
import argparse,hashlib,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import dpkt
import numpy as np
import pandas as pd
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha

POPS_MD5='cc125c7bfffcf70bd8f71d34f9b799f3'
def link_audit(file,table):
    pcap_lengths=[];pcap_times=[]
    with file.open('rb') as f:
        rd=reader(f);linktype=rd.datalink()
        for ts,data in rd:
            pcap_times.append(float(ts));pcap_lengths.append(len(data))
    n=len(pcap_times);m=len(table)
    row={}
    if n==m:
        frames=table['frame.number'].to_numpy(dtype=np.int64)
        ct=table['frame.time_epoch'].to_numpy(dtype=np.float64)
        t=np.asarray(pcap_times);l=np.asarray(pcap_lengths)
        row={'sequential_frame_numbers':bool(np.array_equal(frames,np.arange(1,n+1))),
             'captured_length_matches':int((l==table['frame.len'].to_numpy(dtype=np.int64)).sum()),
             'rounded_second_matches':int((np.round(t)==ct).sum()),
             'floor_second_matches':int((np.floor(t)==ct).sum())}
    return {'linktype':linktype,'records':n,'csv_rows':m,'ordinal_alignment':row}
def dns_counts(f):
    rd=reader(f);link=rd.datalink();c=Counter()
    for ts,payload in rd:
        c['records']+=1
        if link!=1:continue
        try:
            ip=dpkt.ethernet.Ethernet(payload).data
            if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):c['non_ip']+=1;continue
            tr=ip.data
            if isinstance(tr,dpkt.udp.UDP) and 53 in (tr.sport,tr.dport):
                c['udp_53']+=1
                try:
                    msg=dpkt.dns.DNS(bytes(tr.data))
                    c['dns_response' if msg.qr else 'dns_query']+=1
                except (dpkt.UnpackError,ValueError,IndexError,TypeError):c['dns_parse_error']+=1
            elif isinstance(tr,dpkt.tcp.TCP) and 53 in (tr.sport,tr.dport): c['tcp_53_unparsed']+=1
        except (dpkt.UnpackError,ValueError,IndexError,TypeError):c['decode_error']+=1
    return {'linktype':link,'counts':dict(c)}
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    ap.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=ap.parse_args()
    root=Path(a.root).resolve();folder=Path(a.downloads).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    names=('DNS1_wlan0.pcap','DNS1_wlan1.pcap','DNS_Spoof.csv','attack_pcaps.zip')
    files={n:folder/n for n in names}
    require(all(p.is_file() for p in files.values()),'One or more expected downloads missing')
    print('=== STEP 713: DNS CAPTURE / LABEL PROVENANCE AUDIT ===',flush=True)
    print('Offline reads only. No traffic, no scoring, no assignment of attack labels to Ethernet packets.',flush=True)
    csvpath=files['DNS_Spoof.csv']; cols=['frame.number','frame.len','frame.time_epoch','Label','dns.flags.response','dns','ip.proto']
    d=pd.read_csv(csvpath,usecols=cols,dtype=str,keep_default_na=False)
    labels=Counter(d['Label']);require(set(labels)=={'Normal','DNS_Spoofing'},'Unexpected labels')
    qr=d.groupby(['Label','dns.flags.response']).size()
    qr_counts=[{'label':str(l),'qr':str(q) if q else 'missing','n':int(n)} for (l,q),n in qr.items()]
    ct=pd.to_numeric(d['frame.time_epoch'],errors='raise');require(np.isfinite(ct).all() and np.all(ct==np.floor(ct)),'Timestamp precision changed')
    print('CSV LABEL COUNTS:',dict(labels),flush=True);print('CSV DNS DIRECTION BY LABEL:',qr_counts,flush=True)
    alignment={n:link_audit(files[n],d) for n in names[:2]}
    print('PCAP ORDINAL CORRESPONDENCE:',alignment,flush=True)
    wlan1=alignment['DNS1_wlan1.pcap'];r=wlan1['ordinal_alignment']
    ordinal_match=(wlan1['linktype']==127 and bool(r) and r['sequential_frame_numbers'] and
                   r['captured_length_matches']==len(d) and r['rounded_second_matches']==len(d))
    with files['DNS1_wlan0.pcap'].open('rb') as f:ethernet=dns_counts(f)
    print('ETHERNET DNS OBSERVABILITY:',ethernet,flush=True)
    archive=files['attack_pcaps.zip']
    md5=hashlib.md5(archive.read_bytes()).hexdigest();require(md5==POPS_MD5,'POPS archive MD5 differs from publisher')
    pops=[]
    with zipfile.ZipFile(archive) as z:
        entries=[v for v in z.infolist() if not v.is_dir()]
        require(len(entries)==3 and all(v.filename.lower().endswith('.pcap') and v.file_size<100_000_000 for v in entries),'Unexpected POPS archive structure')
        for i,v in enumerate(entries):
            with z.open(v) as f:r=dns_counts(f)
            pops.append({'capture_index':i+1,'crc32':f'{v.CRC:08x}','bytes':v.file_size,**r})
    print('POPS ARCHIVE VERIFIED:',pops,flush=True)
    print('WLAN1 ORDINAL MATCH:',ordinal_match,'| Ethernet record labels NOT established.',flush=True)
    print('DIRECTION CONFOUND: compare benign responses with attack responses; do not train queries versus responses as if they were benign versus malicious.',flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step713_dns_label_provenance'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,
        'sources':{n:{'bytes':p.stat().st_size,'sha256':sha(p)} for n,p in files.items()},
        'csv_labels':dict(labels),'csv_dns_direction':qr_counts,'csv_timestamp_precision':'integer seconds',
        'ordinal_alignment':alignment,'wlan1_ordinal_match':ordinal_match,'ethernet_dns_counts':ethernet,
        'pops_archive_md5_verified':True,'pops_captures':pops,'limitations':[
          'WPA3 published labels use attack intervals. Ordinal/length/rounded-time agreement supports WLAN1 linkage but not maliciousness of each frame.',
          'WLAN0 contains Ethernet records; no verified mapping from merged CSV DNS fields to WLAN0 packet identity.',
          'Normal DNS queries and attack-labeled responses may be direction-confounded. Need representative benign response examples.',
          'POPS archive is simulated attack benchmark traffic; file-level provenance does not establish packet truth. Benign archive not provided.',
          'No raw addresses, names, payloads, timestamps or example packets emitted; no attack generation or execution.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, engine, dashboard, firewall or source changes.',flush=True)
if __name__=='__main__':main()

