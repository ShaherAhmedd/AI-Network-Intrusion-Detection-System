"""Step706: frozen new-device normal-traffic diagnostic, aggregate only."""
import argparse,json,zipfile
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step701_edgeiiotset_diagnostic import reader,PREFIX,STRIDE,PHASE,WINDOW
from nidps_step686_packet_feature_preflight import FEATURES,decode,window_features
from nidps_step695_flow_consensus_pytorch import BinaryContext,MANIFEST,CLASSES,THRESHOLD
from nidps_step696_flow_consensus_holdout_audit import load_frozen,predict,EXPECTED_SHA
from nidps_step705_cross_capture_pytorch import EDGE
from nidps_step688_context_deep_network import require,sha

REPORT='results/local_generalization/step705_cross_capture_pytorch/20261226T015219822145Z/report.json'
NEW_SHA='0ca54b06a85fad7e72127bb040707fc76181630b5e919fe82ded754bbbe63c68'
CASES=('Distance','Flame_Sensor','IR_Receiver','Soil_Moisture','Sound_Sensor','Temperature_and_Humidity','Water_Level')

def load_new(root):
    rp=root/REPORT; report=json.loads(rp.read_text(encoding='utf-8'))
    require(report['research_only'] is True and report['deployment_approved'] is False and
            report['selected_epoch']==2 and report['post_selection_gate']==[0,11,0,13,0],'Unexpected Step705 result')
    require(report['saved_sha256']==NEW_SHA and report['manifest_sha256']==sha(root/MANIFEST) and
            report['edge_manifest_sha256']==sha(root/EDGE),'Step705 provenance mismatch')
    cp=Path(report['saved_checkpoint'])
    require(cp.resolve().parent==rp.resolve().parent and sha(cp)==NEW_SHA,'Step705 checkpoint integrity failure')
    state=torch.load(cp,map_location='cpu',weights_only=True)
    require(state['research_only'] is True and state['deployment_approved'] is False and
            state['architecture']=='BinaryContext56_96_res2_48_1' and state['epoch']==2 and
            state['feature_names']==list(FEATURES) and state['classes']==CLASSES and state['threshold']==THRESHOLD
            and state['manifest_sha256']==report['manifest_sha256'] and state['edge_manifest_sha256']==report['edge_manifest_sha256'],
            'Step705 checkpoint contract')
    m=BinaryContext();m.load_state_dict(state['state_dict'],strict=True);m.eval()
    require(all(torch.isfinite(v).all().item() for v in m.state_dict().values()),'Nonfinite model state')
    return m,state

def audit(z,name,old,os,new,ns):
    entry=PREFIX+'Normal traffic/'+name+'/'+name+'.pcap'
    stats=Counter();decoder=Counter();pending=[];batch=[]
    def flush():
        if not batch:return
        x=np.stack(batch)
        a=predict(old,os,x);b=predict(new,ns,x)
        stats['step695_flags']+=int(a.sum());stats['step705_flags']+=int(b.sum())
        stats['both_flags']+=int((a&b).sum());stats['disagreements']+=int((a!=b).sum())
        batch.clear()
    with z.open(entry) as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet capture')
        for i,(ts,payload) in enumerate(rd):
            stats['records']+=1
            q=i%STRIDE
            if PHASE<=q<PHASE+WINDOW:
                pending.append(decode(payload,float(ts),decoder))
                if len(pending)==WINDOW:
                    stats['sampled']+=1
                    if any(r is None or r[2]!=4 or r[5]+r[6]!=1 for r in pending):
                        stats['unsupported']+=1
                    elif any(b[0]<a[0] for a,b in zip(pending,pending[1:])) or pending[-1][0]<=pending[0][0]:
                        stats['invalid_time']+=1
                    else:
                        batch.append(window_features(pending).astype(np.float32));stats['eligible']+=1
                        if len(batch)>=2048:flush()
                    pending=[]
            if (i+1)%1000000==0: print('  scanned',i+1,flush=True)
    flush()
    n=stats['eligible'];cnt=stats['sampled'];info=z.getinfo(entry)
    require(cnt==n+stats['unsupported']+stats['invalid_time'],'Window accounting mismatch')
    cov=n/cnt if cnt else 0
    oldrate=stats['step695_flags']/n if n else None
    newrate=stats['step705_flags']/n if n else None
    pass_gate=n>=100 and cov>=.80 and newrate is not None and newrate<=.01
    result={'source':name,'records':stats['records'],'sampled':cnt,'eligible':n,'coverage':cov,
            'step695_flags':stats['step695_flags'],'step705_flags':stats['step705_flags'],
            'step695_flag_fraction':oldrate,'step705_flag_fraction':newrate,
            'both_flags':stats['both_flags'],'disagreements':stats['disagreements'],
            'unsupported':stats['unsupported'],'invalid_time':stats['invalid_time'],
            'archive_crc32':f'{info.CRC:08x}','gate_pass':pass_gate}
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    ap.add_argument('--archive',default=str(Path.home()/'Downloads/archive.zip'));a=ap.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2);mp=root/MANIFEST
    old,os,_=load_frozen(root,mp,json.loads(mp.read_text(encoding='utf-8')));new,ns=load_new(root)
    print('=== STEP 706: FROZEN NEW-DEVICE NORMAL SCENARIO GATE ===',flush=True)
    print('Seven Edge-IIoTset normal captures not used in Step705 fitting or selection; same dataset family, not independently verified labels.',flush=True)
    print('Fixed sampled 10-raw-record windows; common IPv4 TCP/UDP eligibility; scenario flag fractions, not actual packet FPR.',flush=True)
    print('Gate per source: >=100 eligible, >=80% eligibility and Step705 <=1% flags. No tuning or historical holdout access.',flush=True)
    results=[]
    with zipfile.ZipFile(a.archive) as z:
        for name in CASES:
            print('START:',name,flush=True)
            r=audit(z,name,old,os,new,ns);results.append(r)
            print(' ',r,flush=True)
    require(sha(engine)==before,'Original engine changed')
    passed=all(r['gate_pass'] for r in results)
    out=root/'results/local_generalization/step706_frozen_new_device_gate'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    rp=out/'report.json';rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,
        'step695_sha256':EXPECTED_SHA,'step705_sha256':NEW_SHA,'threshold':THRESHOLD,'stride':STRIDE,'phase':PHASE,'results':results,'pass':passed,
        'limitations':['Normal scenario filenames are provenance, not independently verified per-window truth.',
          'Same external dataset family, not necessarily independent sessions or devices.',
          'Only sampled raw IPv4 TCP/UDP windows scored; no other protocols or attack recall evaluated.',
          'Captures not used in Step705 fitting/selection; no further tuning based on this frozen diagnostic.']},indent=2),encoding='utf-8')
    print('NEW-DEVICE NORMAL SCENARIO GATE:', 'PASS' if passed else 'FAIL',flush=True)
    print('REPORT:',rp,flush=True);print('No training, historical holdout access, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
