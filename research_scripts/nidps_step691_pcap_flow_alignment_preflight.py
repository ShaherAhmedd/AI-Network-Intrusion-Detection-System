"""Aggregate, offline PCAPNG/flow-metadata alignment preflight. No labels assigned."""
import argparse
import ipaddress
import json
import struct
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd


COLS=('Source IP','Destination IP','Source Port','Destination Port','Protocol','Timestamp','Flow Duration','Label')
OFFSETS=tuple(range(-12,15))
STRIDE=1000


def require(ok,msg):
    if not ok:raise ValueError(msg)


def key(a,ap,b,bp,proto):
    x=(a,int(ap));y=(b,int(bp));return (int(proto),min(x,y),max(x,y))


def metadata(archive,day):
    rows={};mixed=set();duplicates=set();valid=0;malformed=0
    with zipfile.ZipFile(archive) as z:
        names=[n for n in z.namelist() if n.lower().endswith('.csv') and day.lower()+'-workinghours' in n.lower()]
        require(len(names)==(1 if day=='Monday' else 3),'Unexpected metadata portions')
        for name in names:
            print('  METADATA',name.split('/')[-1],flush=True)
            with z.open(name) as f:
                df=pd.read_csv(f,usecols=lambda c:c.strip() in COLS,encoding='utf-8-sig',encoding_errors='replace',low_memory=False)
            df.columns=df.columns.str.strip();require(set(COLS)==set(df.columns),'Missing metadata columns');df=df[list(COLS)]
            dt=pd.to_datetime(df['Timestamp'].astype('string').str.strip(),format='mixed',dayfirst=True,errors='coerce')
            sec=dt.to_numpy(dtype='datetime64[s]').astype(np.int64)
            not_nat=dt.notna().to_numpy()
            precision=np.where(df['Timestamp'].astype('string').str.contains(r'\d{1,2}:\d{2}:\d{2}',regex=True,na=False),1,60)
            for i,(a,b,ap,bp,proto,_,duration,label) in enumerate(df.itertuples(index=False,name=None)):
                try:
                    if int(proto) not in (6,17) or not 0<=int(ap)<=65535 or not 0<=int(bp)<=65535:continue
                    k=key(ipaddress.ip_address(str(a).strip()).packed,ap,ipaddress.ip_address(str(b).strip()).packed,bp,proto)
                    lab=str(label).strip().upper();require(lab not in ('','NAN','NONE'),'Missing label')
                except (ValueError,TypeError,OverflowError):malformed+=1;continue
                valid+=1
                try:
                    dur=float(duration)/1e6
                    interval=(int(sec[i]),dur,int(precision[i])) if not_nat[i] and np.isfinite(dur) and dur>=0 else None
                except (TypeError,ValueError):interval=None
                if k in rows:
                    duplicates.add(k)
                    if rows[k][0]!=lab:mixed.add(k)
                else:rows[k]=(lab,interval)
    return rows,mixed,duplicates,valid,malformed


def blocks(path,stats):
    """Read PCAPNG blocks and each interface's timestamp metadata explicitly."""
    endian=None;interfaces=[];count=0;sections=0
    with path.open('rb',buffering=4*1024*1024) as f:
        while True:
            head=f.read(12)
            if not head:break
            require(len(head)==12,'Incomplete PCAPNG block header')
            if head[:4]==b'\x0a\x0d\x0d\x0a':
                magic=head[8:12];require(magic in (b'\x4d\x3c\x2b\x1a',b'\x1a\x2b\x3c\x4d'),'Invalid section byte order');endian='<' if magic==b'\x4d\x3c\x2b\x1a' else '>';interfaces=[];sections+=1
            require(endian is not None,'Missing PCAPNG section')
            kind,length=struct.unpack(endian+'II',head[:8]);require(12<=length<=64*1024*1024 and length%4==0,'Invalid block size')
            tail=f.read(length-12);require(len(tail)==length-12,'Incomplete PCAPNG block');whole=head[8:]+tail;require(struct.unpack(endian+'I',whole[-4:])[0]==length,'Mismatched trailing block length');body=whole[:-4]
            if kind==1:
                require(len(body)>=8,'Short interface description');link,_,snap=struct.unpack(endian+'HHI',body[:8]);div=1e6;offset=0;pos=8
                while pos+4<=len(body):
                    code,n=struct.unpack(endian+'HH',body[pos:pos+4]);pos+=4
                    if code==0:break
                    require(pos+n<=len(body),'Invalid interface option')
                    if code==9 and n==1:
                        v=body[pos];div=float(2**(v&127) if v&128 else 10**v)
                    elif code==14 and n==8:offset=struct.unpack(endian+'q',body[pos:pos+8])[0]
                    pos+=(n+3)//4*4
                interfaces.append((link,div,offset));stats['interfaces']+=1
            elif kind in (2,6):
                require(len(body)>=20,'Short packet block')
                if kind==6:idx,hi,lo,inc,orig=struct.unpack(endian+'IIIII',body[:20])
                else:idx,_,hi,lo,inc,orig=struct.unpack(endian+'HHIIII',body[:20])
                require(idx<len(interfaces) and inc<=orig and 20+inc<=len(body),'Invalid packet block')
                count+=1
                if count%STRIDE==1:
                    link,div,offset=interfaces[idx];stats['sampled']+=1
                    if link!=1:stats['unsupported_sample_linktype']+=1;continue
                    yield ((hi<<32)|lo)/div+offset,body[20:20+inc]
                if count%2_000_000==0:print('  scanned packet blocks:',f'{count:,}',flush=True)
            elif kind==3:stats['untimed_simple_packet_blocks']+=1
    stats['packet_blocks']=count;stats['sections']=sections


def packet_key(payload):
    try:
        ip=dpkt.ethernet.Ethernet(payload).data
        if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):return None
        tr=ip.data
        if isinstance(tr,dpkt.tcp.TCP):p=6
        elif isinstance(tr,dpkt.udp.UDP):p=17
        else:return None
        return key(bytes(ip.src),tr.sport,bytes(ip.dst),tr.dport,p)
    except (dpkt.UnpackError,ValueError,IndexError,struct.error):return None


def audit(root,archive,day):
    rows,mixed,repeated,valid,bad=metadata(archive,day);stats=Counter();labs=Counter();offset_hits=Counter()
    path=root/'captures/cic_ids2017'/f'{day}-WorkingHours.pcap';require(path.is_file(),'Missing capture')
    print(f'  PCAPNG {day}: {len(rows):,} canonical metadata keys; every {STRIDE}th record sampled',flush=True)
    for ts,payload in blocks(path,stats):
        k=packet_key(payload)
        if k is None:stats['sample_not_decoded_tcp_udp']+=1;continue
        stats['sample_decoded_tcp_udp']+=1
        if k not in rows:stats['sample_key_not_found']+=1;continue
        stats['sample_key_found']+=1
        if k in mixed:stats['sample_conflicting_key']+=1;continue
        lab,iv=rows[k];stats['sample_single_label_key']+=1;labs[lab]+=1
        if k in repeated:stats['sample_repeated_key']+=1;continue
        if iv is None:stats['sample_bad_single_interval']+=1;continue
        stats['clock_comparison_samples']+=1
        start,duration,precision=iv
        # A broad text-resolution tolerance is only a clock-alignment diagnostic.
        for h in OFFSETS:
            local=ts-h*3600
            if start-precision<=local<=start+duration+precision:offset_hits[h]+=1
    ranked=sorted(((h,offset_hits[h]) for h in OFFSETS),key=lambda v:(-v[1],v[0]));top=ranked[:3];den=stats['clock_comparison_samples']
    rates=[{'utc_minus_metadata_hours':h,'matches':n,'fraction':n/max(den,1)} for h,n in top]
    print(day,'aggregate:',dict(stats),flush=True)
    print('  single-label-key match counts (NOT assigned packet labels):',dict(labs),flush=True)
    print('  best clock-offset diagnostic candidates:',rates,flush=True)
    return {'day':day,'metadata_rows':valid,'metadata_bad_rows':bad,'metadata_keys':len(rows),'conflicting_keys':len(mixed),'repeated_keys':len(repeated),'counts':dict(stats),'single_label_key_match_counts':dict(labs),'clock_candidates':rates}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');root=Path(ap.parse_args().root).resolve();archive=root/'data_metadata/GeneratedLabelledFlows.zip';require(archive.is_file(),'Missing metadata archive')
    print('=== STEP 691: PCAPNG FLOW ALIGNMENT PREFLIGHT ===',flush=True)
    print('Offline bounded packet sampling across whole captures. No packet labels assigned, no addresses or payloads emitted, no training or holdout access.',flush=True)
    results=[audit(root,archive,day) for day in ('Monday','Friday')]
    out=root/'results/local_generalization/step691_pcap_flow_alignment'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False);rp=out/'report.json';rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'sample_stride':STRIDE,'results':results,'packet_labels_assigned':False,'limitations':['Sampled keys are not confirmed packet labels.','Clock candidates estimated only using single-row, nonconflicting keys and coarse timestamp tolerance.','PCAPNG interfaces handled separately; only Ethernet TCP/UDP keyed samples considered.','No independent test claim; historical CICIDS2017 source data.','No DNS-Spoofing labels established.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('PREFLIGHT COMPLETE. No training or model changes.',flush=True)


if __name__=='__main__':main()

