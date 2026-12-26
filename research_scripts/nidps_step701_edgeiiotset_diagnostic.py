"""Step 701: Edge-IIoTset archive provenance and frozen cross-source diagnostic."""
import argparse
import io
import json
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd
import torch
from nidps_step686_packet_feature_preflight import FEATURES,decode,window_features
from nidps_step688_context_deep_network import sha,require
from nidps_step696_flow_consensus_holdout_audit import MANIFEST,EXPECTED_SHA,load_frozen,predict

PREFIX='Edge-IIoTset dataset/'
MITM=PREFIX+'Attack traffic/MITM (ARP spoofing + DNS) Attack.pcap'
PORTSCAN=PREFIX+'Attack traffic/Port Scanning attack.pcap'
CASES=[('Benign',PREFIX+'Normal traffic/'+n+'/'+n+'.pcap') for n in ('Heart_Rate','Modbus','phValue')]+[('PortScan scenario',PORTSCAN)]
STRIDE=50
PHASE=20
WINDOW=10

def reader(f):
    magic=f.read(4);f.seek(0)
    if magic==b'\x0a\x0d\x0d\x0a':return dpkt.pcapng.Reader(f)
    return dpkt.pcap.Reader(f)

def label_counts(z,name):
    with z.open(name) as f:
        d=pd.read_csv(f,usecols=['Attack_label','Attack_type'],low_memory=False)
    return {'rows':len(d),'binary':{str(k):int(v) for k,v in d.Attack_label.value_counts(dropna=False).items()},'types':{str(k):int(v) for k,v in d.Attack_type.value_counts(dropna=False).items()}}

def mitm_audit(z):
    counts=Counter()
    with z.open(MITM) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for _,payload in rd:
            counts['records']+=1
            try:
                ip=dpkt.ethernet.Ethernet(payload).data
                if isinstance(ip,dpkt.arp.ARP):
                    counts['ARP']+=1;continue
                if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):continue
                counts['IP']+=1;tr=ip.data
                if isinstance(tr,dpkt.tcp.TCP):
                    counts['TCP']+=1
                    if 53 in (tr.sport,tr.dport):counts['TCP53']+=1
                if isinstance(tr,dpkt.udp.UDP):
                    counts['UDP']+=1;ports={int(tr.sport),int(tr.dport)}
                    proto=next((k for p,k in ((53,'DNS53'),(5353,'mDNS'),(5355,'LLMNR'),(137,'NBNS'),(67,'DHCP'),(68,'DHCP')) if p in ports),'other_udp')
                    counts[proto]+=1
                    if proto in ('DNS53','mDNS','LLMNR'):
                        try:
                            dns=dpkt.dns.DNS(bytes(tr.data));counts[proto+('_response' if dns.qr else '_query')]+=1
                        except (dpkt.UnpackError,ValueError,IndexError):counts[proto+'_parse_error']+=1
            except (dpkt.UnpackError,ValueError,IndexError):counts['decode_error']+=1
    lab=label_counts(z,PREFIX+'Attack traffic/MITM_attack.csv')
    out={'counts':{**dict(counts),'DNS53':counts['DNS53'],'TCP53':counts['TCP53']},'csv':lab,'dns_specific_verified_labels':False}
    print('MITM PROVENANCE:',out,flush=True)
    return out

def score_capture(z,name,model,state):
    pending=[];features=[];stats=Counter();flags=0
    def flush():
        nonlocal flags
        if features:
            x=np.stack(features)
            require(np.isfinite(x).all(),'Nonfinite external feature')
            flags+=int(predict(model,state,x).sum());features.clear()
    with z.open(name) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet')
        for i,(ts,payload) in enumerate(rd):
            stats['records']+=1
            phase=i%STRIDE
            if PHASE<=phase<PHASE+WINDOW:
                row=decode(payload,float(ts),stats)
                pending.append(row)
                if len(pending)==WINDOW:
                    stats['sampled_windows']+=1
                    if any(r is None or r[5]+r[6]!=1 for r in pending):stats['unsupported_windows']+=1
                    elif any(pending[j][0]<pending[j-1][0] for j in range(1,WINDOW)):stats['nonmonotonic_windows']+=1
                    else:
                        features.append(window_features(pending).astype(np.float32));stats['eligible_windows']+=1
                        if len(features)>=2048:flush()
                    pending=[]
            if (i+1)%1_000_000==0:print('  processed',i+1,flush=True)
    flush()
    n=stats['eligible_windows'];total=stats['sampled_windows']
    return {'records':stats['records'],'sampled_windows':total,'eligible':n,'excluded':total-n,'flagged':flags,'coverage':n/total if total else None,'flag_fraction':flags/n if n else None,'decoder_counts':dict(stats)}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.');ap.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'));args=ap.parse_args()
    root=Path(args.root).resolve();archive=Path(args.archive).resolve();torch.set_num_threads(2)
    engine=root/'src/live_detection.py';before=sha(engine);mp=root/MANIFEST
    model,state,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')))
    print('=== STEP 701: EDGE-IIOTSET PROVENANCE / FROZEN PORTSCAN DIAGNOSTIC ===',flush=True)
    print('Read directly from ZIP; no extraction, packet transmission, training, parameter changes or holdout access.',flush=True)
    results=[]
    with zipfile.ZipFile(archive) as z:
        names=set(z.namelist())
        require(MITM in names and PORTSCAN in names and 'Readme.txt' in names and all(n in names for _,n in CASES),'Expected Edge-IIoTset archive entries missing')
        mitm=mitm_audit(z)
        labels=label_counts(z,PREFIX+'Attack traffic/Port_Scanning_attack.csv');print('PORTSCAN CSV LABELS:',labels,flush=True)
        for label,n in CASES:
            print('START:',Path(n).name,label,flush=True)
            r=score_capture(z,n,model,state);info=z.getinfo(n);r.update(scenario=label,file=Path(n).name,archive_entry_crc32=f'{info.CRC:08x}',archive_entry_bytes=info.file_size)
            results.append(r)
            print('  RESULT:',{k:v for k,v in r.items() if k!='decoder_counts'},flush=True)
    require(sha(engine)==before,'Original engine changed unexpectedly')
    out=root/'results/local_generalization/step701_edgeiiotset_diagnostic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'archive':str(archive),'checkpoint_sha256':EXPECTED_SHA,'threshold':state['threshold'],'mitm_provenance':mitm,'portscan_csv_labels':labels,'stride':STRIDE,'phase':PHASE,'window_size':WINDOW,'results':results,'limitations':['MITM file has combined scenario labels; not verified DNS-specific attack truth.','PortScan and normal capture names used only as scenario provenance; flag fractions are not verified packet recall/FPR.','Three prespecified normal device captures; not exhaustive coverage.','Different external capture conditions and label methodology; no model fitting or threshold selection.','No raw identities, addresses, payload values or example scores written.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('DIAGNOSTIC COMPLETE. No model, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
