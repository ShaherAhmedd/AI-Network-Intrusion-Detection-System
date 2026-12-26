"""STEP 677: live mixed host-only benign UDP/ICMP and bounded TCP PortScan inference sidecar.

Capture and score during bounded authorized host-only test traffic. The original
engine and dashboard are not imported or modified. No firewall or prevention actions.
"""
import argparse
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import torch
from scapy.all import AsyncSniffer,IP,TCP,UDP,ICMP,get_if_addr,wrpcap
from nidps_step673_step668_inference import Step668ResearchInference
from nidps_step675_protocol_window_adapter import ProtocolWindowAdapter,MODEL_LABEL

HOST,VM,IFACE='192.168.56.1','192.168.56.101','Ethernet 2'


def require(ok,message):
    if not ok:raise RuntimeError(message)


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--root',default='.');a.add_argument('--parent',required=True);a.add_argument('--checkpoint',required=True);args=a.parse_args()
    root=Path(args.root).resolve();torch.set_num_threads(2)
    require(get_if_addr(IFACE)==HOST,'Not the expected host-only adapter.')
    key=Path.home()/'.ssh/nidps_lab_ed25519';require(key.is_file(),'Lab SSH key missing.')
    ssh=['ssh','-T','-i',str(key),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8',f'idsuser@{VM}']
    pre=subprocess.run(ssh+['true'],capture_output=True,text=True,timeout=15);require(pre.returncode==0,'Ubuntu SSH unavailable: '+pre.stderr[-350:])
    ports=list(range(8801,8900,2))+list(range(8800,8820,2)); require(len(ports)==60 and len(set(ports))==60,'Unexpected fixed lab range.')
    seen_ports=set()
    inf=Step668ResearchInference(root,args.checkpoint,args.parent); router=ProtocolWindowAdapter(inf)
    out=root/'results/local_generalization/step668_live_mixed_sidecar'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    messages=queue.Queue(maxsize=4096);stop=threading.Event();packets=[];events=[];errors=[];drops=0;counts={'TCP':0,'UDP':0,'ICMP':0};scoring_before_generation_end=0;finished=threading.Event();lock=threading.Lock()
    def on_packet(pkt):
        nonlocal drops
        if IP not in pkt or {str(pkt[IP].src),str(pkt[IP].dst)}!={HOST,VM}:return
        if TCP in pkt and str(pkt[IP].src)==VM and int(pkt[TCP].dport) in ports and int(pkt[TCP].flags)&0x12==0x02:
            port=int(pkt[TCP].dport)
            if port in seen_ports:return
            seen_ports.add(port);proto='TCP'
        elif UDP in pkt and str(pkt[IP].src)==VM and int(pkt[UDP].dport)==8798:proto='UDP'
        elif ICMP in pkt and str(pkt[IP].src)==VM and int(pkt[ICMP].type)==8:proto='ICMP'
        else:return
        try:messages.put_nowait((proto,pkt,time.perf_counter()))
        except queue.Full:drops+=1
    def worker():
        nonlocal scoring_before_generation_end
        while not stop.is_set() or not messages.empty():
            try:proto,pkt,t0=messages.get(timeout=.2)
            except queue.Empty:continue
            try:
                packets.append(pkt);counts[proto]+=1;event=router.add(pkt)
                if event:
                    require(event['prevention_eligible'] is False and event['model']==MODEL_LABEL,'Research output safety mismatch.')
                    event['queue_to_prediction_ms']=(time.perf_counter()-t0)*1000;event['observed_during_generation']=not finished.is_set();events.append(event)
                    scoring_before_generation_end+=int(event['observed_during_generation'])
                    print(f'LIVE {proto} WINDOW {len(events)} | {event["classification"]} p={event["attack_probability"]:.5f}',flush=True)
            except Exception as exc:errors.append(f'{type(exc).__name__}: {exc}');print('WINDOW ERROR:',errors[-1],flush=True)
            finally:messages.task_done()
    # All three bounded generators use the fixed host-only pair; no open target/range options.
    remote=f"""import socket,time,subprocess,threading
def normal_udp():
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 sizes=[60,120,240,480,720]
 for k in range(30):
  s.sendto(bytes([65+k%26])*sizes[k%len(sizes)],('192.168.56.1',8798));time.sleep(.4)
 s.close();print('UDP_COMPLETE:30',flush=True)
def scan():
 for port in {ports!r}:
  s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.25);s.connect_ex(('192.168.56.1',port));s.close();time.sleep(.10)
 print('SCAN_COMPLETE:60',flush=True)
t=threading.Thread(target=normal_udp);v=threading.Thread(target=scan);t.start();v.start()
p=subprocess.run(['ping','-n','-c','30','-i','0.7','-W','1','192.168.56.1'],capture_output=True,text=True,timeout=65)
print('ICMP_COMPLETE:30',flush=True);t.join();v.join()
"""
    bpf=f'host {HOST} and host {VM} and ((tcp and src host {VM} and dst portrange 8800-8899) or (udp and src host {VM} and dst port 8798) or (icmp and src host {VM}))'
    sniffer=AsyncSniffer(iface=IFACE,filter=bpf,store=False,prn=on_packet)
    w=threading.Thread(target=worker,daemon=True);w.start();sniffer.start();capture_ok=False;generator_ok=False
    print('=== STEP 677: LIVE MIXED BENIGN / PORTSCAN SIDECAR ===',flush=True)
    print('Fixed authorized TCP probe range with simultaneous normal UDP/ICMP; realtime scoring; no original engine or firewall changes.',flush=True)
    try:
        time.sleep(1);require(sniffer.running,'Npcap capture not running.');capture_ok=True
        r1=subprocess.run(ssh+['python3 -'],input=remote,capture_output=True,text=True,timeout=90)
        finished.set();generator_ok=r1.returncode==0 and all(x in r1.stdout for x in ['UDP_COMPLETE:30','ICMP_COMPLETE:30','SCAN_COMPLETE:60'])
        print('VM:',r1.stdout.strip(),flush=True)
        if not generator_ok:errors.append('Generator verification failed: '+r1.stderr[-350:])
        time.sleep(1)
    finally:
        finished.set()
        if sniffer.running:sniffer.stop()
        stop.set();w.join(timeout=10)
    if w.is_alive():errors.append('Inference worker did not terminate.')
    window_counts={p:sum(e['protocol']==p for e in events) for p in counts}
    false_flags={p:sum(e['protocol']==p and e['prediction']==1 for e in events) for p in counts}
    coverage=counts['UDP']==30 and counts['ICMP']==30 and counts['TCP']==60 and seen_ports==set(ports) and all(window_counts[p]==counts[p]//10 for p in counts)
    gate=capture_ok and generator_ok and coverage and drops==0 and not errors and scoring_before_generation_end==sum(window_counts.values()) and false_flags['TCP']==6 and false_flags['UDP']==0 and false_flags['ICMP']==0
    if packets:
        pcap=out/'controlled_mixed_live.pcap';wrpcap(str(pcap),packets);pcap_sha=hashlib.sha256(pcap.read_bytes()).hexdigest()
    else:pcap=None;pcap_sha=None
    report={'research_only':True,'deployment_approved':False,'model':MODEL_LABEL,'packet_counts':counts,'window_counts':window_counts,'flagged_windows':false_flags,'ground_truth':{'TCP':'AUTHORIZED_PORTSCAN_TEST','UDP':'BENIGN','ICMP':'BENIGN'},'scored_during_generation':scoring_before_generation_end,'queue_drops':drops,'errors':errors,'generator_verified':generator_ok,'coverage_verified':coverage,'pass':gate,'pcap':str(pcap) if pcap else None,'pcap_sha256':pcap_sha,'events':events,'limitations':['Controlled mixed labeled traffic, same host-only setup; limited correlated windows.','Only unique outbound TCP SYN probes in the existing bounded lab range, normal UDP 8798 and outbound ICMP echo; no general capture or external network validation.','Sidecar only. No prevention or original dashboard integration.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('PACKETS:',counts,'WINDOWS:',window_counts,'ATTACK FLAGS:',false_flags,flush=True)
    print('SCORED DURING GENERATION:',scoring_before_generation_end,'QUEUE DROPS:',drops,'ERRORS:',len(errors),flush=True)
    print('LIVE MIXED SIDECAR GATE:', 'PASS' if gate else 'FAIL',flush=True);print('REPORT:',rp,flush=True)
    print('Research-only sidecar. Original engine unchanged; no firewall actions.',flush=True)


if __name__=='__main__':main()
