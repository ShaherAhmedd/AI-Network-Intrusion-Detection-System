"""STEP 676: live isolated benign TCP/UDP/ICMP inference sidecar, no prevention.

Capture and score during bounded, operator-generated normal lab traffic. The original
engine and the dashboard are not imported or modified. No attack generation.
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
    http=root/'scripts/nidps_normal_http_lab.py';require(http.is_file(),'Existing normal HTTP lab script missing.')
    inf=Step668ResearchInference(root,args.checkpoint,args.parent); router=ProtocolWindowAdapter(inf)
    out=root/'results/local_generalization/step668_live_benign_sidecar'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    messages=queue.Queue(maxsize=4096);stop=threading.Event();packets=[];events=[];errors=[];drops=0;counts={'TCP':0,'UDP':0,'ICMP':0};scoring_before_generation_end=0;finished=threading.Event();lock=threading.Lock()
    def on_packet(pkt):
        nonlocal drops
        if IP not in pkt or {str(pkt[IP].src),str(pkt[IP].dst)}!={HOST,VM}:return
        if TCP in pkt and 8765 in [int(pkt[TCP].sport),int(pkt[TCP].dport)]:proto='TCP'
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
    # The VM runs two benign streams concurrently, alongside the host's existing HTTP lab helper.
    # No arbitrary targets or protocols; the exact fixed host-only interfaces are verified above.
    remote='''import socket,time,subprocess,threading
def normal_udp():
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 sizes=[52,104,208,416,640]
 for k in range(30):
  s.sendto(bytes([65+k%26])*sizes[k%len(sizes)],('192.168.56.1',8798));time.sleep(.4)
 s.close()
 print('UDP_COMPLETE:30',flush=True)
t=threading.Thread(target=normal_udp);t.start()
p=subprocess.run(['ping','-n','-c','30','-i','0.6','-W','1','192.168.56.1'],capture_output=True,text=True,timeout=60)
print('ICMP_COMPLETE:30',flush=True)
t.join()
'''
    def vm_job():return subprocess.run(ssh+['python3 -'],input=remote,capture_output=True,text=True,timeout=75)
    def http_job():return subprocess.run([sys.executable,'-B',str(http)],cwd=str(root),capture_output=True,text=True,timeout=65)
    bpf=f'host {HOST} and host {VM} and ((tcp and port 8765) or (udp and src host {VM} and dst port 8798) or (icmp and src host {VM}))'
    sniffer=AsyncSniffer(iface=IFACE,filter=bpf,store=False,prn=on_packet)
    w=threading.Thread(target=worker,daemon=True);w.start();sniffer.start();capture_ok=False;generator_ok=False
    print('=== STEP 676: LIVE BENIGN MULTI-PROTOCOL SIDECAR ===',flush=True)
    print('Controlled benign host-only TCP/UDP/ICMP; realtime scoring; no original engine or firewall changes.',flush=True)
    try:
        time.sleep(1);require(sniffer.running,'Npcap capture not running.');capture_ok=True
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1=pool.submit(vm_job);f2=pool.submit(http_job);r1=f1.result();r2=f2.result()
        finished.set();generator_ok=r1.returncode==0 and 'UDP_COMPLETE:30' in r1.stdout and 'ICMP_COMPLETE:30' in r1.stdout and r2.returncode==0 and 'connections=10' in r2.stdout
        print('VM:',r1.stdout.strip(),flush=True);print('HTTP:',r2.stdout.strip(),flush=True)
        if not generator_ok:errors.append('Generator verification failed: '+r1.stderr[-200:]+' '+r2.stderr[-200:])
        time.sleep(1)
    finally:
        finished.set()
        if sniffer.running:sniffer.stop()
        stop.set();w.join(timeout=10)
    if w.is_alive():errors.append('Inference worker did not terminate.')
    window_counts={p:sum(e['protocol']==p for e in events) for p in counts}
    false_flags={p:sum(e['protocol']==p and e['prediction']==1 for e in events) for p in counts}
    coverage=counts['UDP']==30 and counts['ICMP']==30 and counts['TCP']>=10 and all(window_counts[p]==counts[p]//10 for p in counts)
    gate=capture_ok and generator_ok and coverage and drops==0 and not errors and scoring_before_generation_end>0 and sum(false_flags.values())==0
    if packets:
        pcap=out/'controlled_benign_live.pcap';wrpcap(str(pcap),packets);pcap_sha=hashlib.sha256(pcap.read_bytes()).hexdigest()
    else:pcap=None;pcap_sha=None
    report={'research_only':True,'deployment_approved':False,'model':MODEL_LABEL,'packet_counts':counts,'window_counts':window_counts,'flagged_benign_windows':false_flags,'scored_during_generation':scoring_before_generation_end,'queue_drops':drops,'errors':errors,'generator_verified':generator_ok,'coverage_verified':coverage,'pass':gate,'pcap':str(pcap) if pcap else None,'pcap_sha256':pcap_sha,'events':events,'limitations':['Controlled normal traffic only, same host-only setup; limited correlated windows.','Explicitly selected lab channels (TCP 8765, UDP 8798, outbound ICMP echo); not general capture or external network validation.','Sidecar only. No prevention or original dashboard integration.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('PACKETS:',counts,'WINDOWS:',window_counts,'BENIGN FLAGS:',false_flags,flush=True)
    print('SCORED DURING GENERATION:',scoring_before_generation_end,'QUEUE DROPS:',drops,'ERRORS:',len(errors),flush=True)
    print('LIVE BENIGN SIDECAR GATE:', 'PASS' if gate else 'FAIL',flush=True);print('REPORT:',rp,flush=True)
    print('Research-only sidecar. Original engine unchanged; no firewall actions.',flush=True)


if __name__=='__main__':main()
