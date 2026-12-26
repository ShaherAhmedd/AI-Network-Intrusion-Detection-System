"""Step727: frozen Step722/726 historical DNS anomaly comparison, no heldback reads."""
import argparse,json,zipfile
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
import torch
from nidps_step718_dns_benign_autoencoder import DNSContextAE,FEATURES,WINDOW,load_source,score,transform
from nidps_step722_multidomain_dns_autoencoder import POPS,CIC,cic_source
from nidps_step726_three_domain_dns_autoencoder import MONDAY
from nidps_step723_frozen_multidomain_dns_diagnostic import load_new as load_step722,NEW_SHA as STEP722_SHA
from nidps_step719_frozen_dns_holdout_and_scenario import load_frozen,EXPECTED_SHA,PROVENANCE,TRAIN_REPORT
from nidps_step720_frozen_cross_source_dns import collect,validation_records,limits,AUDIT,TARGET,PREVIOUS
from nidps_step717_dns_benign_context_dataset import extract
from nidps_step701_edgeiiotset_diagnostic import reader
from nidps_step688_context_deep_network import require,sha

NEW='results/local_generalization/step726_three_domain_dns_autoencoder/20261226T032634320813Z/report.json'
PAIRED_PRIOR='results/local_generalization/step723_frozen_multidomain_dns_diagnostic/20261226T031854435378Z/report.json'
CROSS='results/local_generalization/step720_frozen_cross_source_dns/20261226T030644469393Z/report.json'
NEW_SHA='84b1a78180e6bb48410118b971cd92b0580e6a305ca514a727c42a6cc5ce56d5'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def load_new(root):
    rp=root/NEW;r=read(rp);p=Path(r['saved_checkpoint'])
    require(r['research_only'] is True and r['deployment_approved'] is False and r['validation_passed'] is False
        and r['saved_sha256']==NEW_SHA and p.resolve().parent==rp.resolve().parent and sha(p)==NEW_SHA,'Step726 integrity mismatch')
    require(r['pops_manifest_sha256']==sha(root/POPS) and r['cic_manifest_sha256']==sha(root/CIC) and r['monday_manifest_sha256']==sha(root/MONDAY),'Manifest hash mismatch')
    s=torch.load(p,map_location='cpu',weights_only=True)
    require(s['research_only'] is True and s['deployment_approved'] is False and s['validation_passed'] is False
        and s['architecture']=='DNSContextAE25_64_32_8_32_64_25' and s['feature_names']==list(FEATURES)
        and s['window_size']==WINDOW and s['epoch']==30 and s['comparison']=='strict_greater_than'
        and s['threshold']==r['anomaly_threshold']==0.6368262767791748
        and s['pops_manifest_sha256']==r['pops_manifest_sha256'] and s['cic_manifest_sha256']==r['cic_manifest_sha256'] and s['monday_manifest_sha256']==r['monday_manifest_sha256'],'Checkpoint contract mismatch')
    m=DNSContextAE();m.load_state_dict(s['state_dict'],strict=True);m.eval()
    mean=np.asarray(s['log_mean'],dtype=np.float64);std=np.asarray(s['log_std'],dtype=np.float64)
    require(mean.shape==std.shape==(len(FEATURES),) and np.isfinite(mean).all() and np.isfinite(std).all() and np.all(std>=.05),'Scaler mismatch')
    require(all(torch.isfinite(v).all().item() for v in m.state_dict().values()),'Nonfinite model')
    return m,mean,std,float(s['threshold'])

def paired(rows,old,new,ref):
    n=len(rows)
    if n:
        x=np.asarray(rows);require(x.shape==(n,len(FEATURES)),'Feature shape mismatch')
        a,b=[score(m,transform(x,mu,sd))>t for m,mu,sd,t in (old,new)]
    else:a=b=np.zeros(0,dtype=bool)
    x,y=int(a.sum()),int(b.sum())
    require(n==ref['windows'] and x==ref['step722_flags'],'Old reference parity failed')
    return {'windows':n,'step722_flags':x,'step726_flags':y,'step722_fraction':x/n if n else None,
        'step726_fraction':y/n if n else None,'both_flags':int((a&b).sum()),
        'old_only':int((a&~b).sum()),'new_only':int((b&~a).sum())}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=p.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    torch.set_num_threads(2);old=load_step722(root);new=load_new(root)
    pr=read(root/PAIRED_PRIOR);require(pr['checkpoint_sha256']['step722']==STEP722_SHA,'Step723 provenance mismatch')
    prior_by_name={r['source']:r for r in pr['results']}
    old_val=read(root/TRAIN_REPORT)['validation'];cross=read(root/CROSS);sim=read(root/PREVIOUS)
    require(cross['checkpoint_sha256']==sim['checkpoint_sha256']==EXPECTED_SHA,'Reference mismatch')
    mp=root/POPS;pd=read(mp)
    require(pd['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py')),'Feature extractor mismatch')
    items=sorted([i for i in pd['files'] if i['split']=='validation'],key=lambda i:i['capture_index'])
    require([i['capture_index'] for i in items]==list(range(1,6)),'Validation split mismatch')
    print('=== STEP 727: FROZEN THREE-DOMAIN DNS PAIRED DIAGNOSTIC ===',flush=True)
    print('Step722 vs Step726; separate frozen scalers and thresholds. Historical validation and already-inspected scenario captures only.',flush=True)
    print('No fitting, tuning, selection or held-back benign reads. Flags are NOT verified FPR or recall.',flush=True)
    results=[];benign=[]
    def emit(name,rows,ref,normal=False,counts=None):
        r={'source':name,**paired(rows,old,new,prior_by_name[name])}
        if counts is not None:r['counts']=counts
        if normal:
            r['benign_proxy_gate']=r['windows']>=100 and r['step726_fraction']<=.01
            benign.append(r)
        results.append(r)
        print(name, r,flush=True)
    for i,ref in zip(items,old_val):
        require(i['capture_index']==ref['capture_index'],'Capture order mismatch')
        emit('POPS validation '+str(i['capture_index']),load_source(mp,i),ref,True)
    doc=read(root/TARGET);audit=read(root/AUDIT)
    require(doc['research_only'] is True and doc['label_scope']=='capture_scenario_weak_labels' and doc['split_policy']['validation']==[.7,.85],'Historical split mismatch')
    raw={i['sha256']:i for i in audit['files']}
    for family in ('Benign','DNS-Spoofing'):
        sources=[r for r in doc['source_families'] if r['capture_family']==family]
        lo,hi=next((lo,hi) for name,lo,hi in limits(sum(r['records'] for r in sources)) if name=='validation')
        for s in sources:
            start=max(0,lo-s['family_record_offset']);end=min(s['records'],hi-s['family_record_offset'])
            if start>=end:continue
            item=raw[s['sha256']];path=Path(item['file'])
            require(item['packet_records']==s['records'] and path.stat().st_size==item['bytes'],'Source metadata mismatch')
            rows,counts=collect(validation_records(path,start,end,s['records']))
            require(counts['records']==end-start,'Record count mismatch')
            ref=next(r for r in cross['results'] if r['source_family']==family and r['source_index']==s['source_index'])
            require(counts==ref['counts'],'Prior extraction parity failed')
            emit('CICIoT2023 '+family,rows,ref,family=='Benign',counts)
    prov=read(root/PROVENANCE);path=Path(a.downloads)/'DNS1_wlan0.pcap'
    require(sha(path)==prov['sources'][path.name]['sha256'],'WPA3 capture hash mismatch')
    with path.open('rb') as f:
        rd=reader(f);require(rd.datalink()==1,'Expected Ethernet');rows,counts=collect(rd)
    ref=next(r for r in cross['results'] if r['source_family']=='WPA3 mixed unlabelled Ethernet')
    require(counts==ref['counts'],'WPA3 extraction mismatch')
    emit('WPA3 mixed unlabelled Ethernet',rows,ref,counts=counts)
    path=Path(a.downloads)/'attack_pcaps.zip'
    require(sha(path)==prov['sources'][path.name]['sha256'],'Simulated archive hash mismatch')
    with zipfile.ZipFile(path) as z:
        entries=[v for v in z.infolist() if not v.is_dir()]
        require(len(entries)==len(prov['pops_captures'])==len(sim['simulated_scenarios'])==3,'Inventory mismatch')
        for i,(entry,meta,ref) in enumerate(zip(entries,prov['pops_captures'],sim['simulated_scenarios']),1):
            require(f'{entry.CRC:08x}'==meta['crc32'] and ref['capture_index']==i,'Archive member mismatch')
            rows,counts=extract(z,entry.filename,meta['counts']['records'])
            require(counts==ref['counts'],'Simulated extraction parity failed')
            emit('POPS simulated scenario '+str(i),rows,ref,counts=counts)
    # Monday groups were previously inspected and used in Step726 fit/calibration.
    # These diagnostics cannot contribute to the historical validation gate.
    monday=[];mp=root/MONDAY;md=read(mp)
    ref724=read(root/'results/local_generalization/step724_third_domain_dns_diagnostic/20261226T032210556618Z/report.json')
    for item,ref in zip(sorted(md['files'],key=lambda i:i['group_index']),ref724['groups']):
        require(item['group_index']==ref['group_index'],'Monday group mismatch')
        row={'group_index':item['group_index'],'partition':item['partition'],**paired(cic_source(mp,item),old,new,ref)}
        monday.append(row);print('MONDAY IN-SAMPLE/CALIBRATION ONLY:',row,flush=True)
    gate=all(r['benign_proxy_gate'] for r in benign)
    require(len(benign)==6 and sha(engine)==before,'Final contract mismatch')
    print('HISTORICAL BENIGN PROXY GATE:', 'PASS' if gate else 'FAIL',flush=True)
    out=root/'results/local_generalization/step727_frozen_three_domain_dns_diagnostic'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'checkpoint_sha256':{'step722':STEP722_SHA,'step726':NEW_SHA},
        'thresholds':{'step722':old[3],'step726':new[3]},'historical_benign_proxy_gate':gate,'results':results,'monday_fit_calibration_diagnostics':monday,
        'heldback_benign_reopened':False,'ciciot_holdout_decoded':False,'model_selected':False,'limitations':[
        'Retrospective diagnostic, not independent validation; scenario flags are not verified FPR or DNS-Spoofing recall.',
        'Monday fit and calibration diagnostics are in-sample/calibration only, not validation; no candidate selection.',
        'CIC source metadata and extraction parity checked, but full raw source hashes not recomputed.',
        'Only complete IPv4 UDP response windows scored. Empty scenarios unscored.',
        'No fitting, threshold tuning or deployment.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()

