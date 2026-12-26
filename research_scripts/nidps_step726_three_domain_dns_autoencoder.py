"""Step726: source-balanced three-domain benign DNS autoencoder, fit/calibration only."""
import argparse,json
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
import torch
from nidps_step718_dns_benign_autoencoder import DNSContextAE,FEATURES,WINDOW,load_source,transform,score
from nidps_step722_multidomain_dns_autoencoder import POPS,CIC,cic_source
from nidps_step725_third_domain_dns_train import PRIOR as MONDAY_AUDIT
from nidps_step688_context_deep_network import require,sha

MONDAY='results/local_generalization/step725_third_domain_dns_train/20261226T032510051000Z/manifest.json'
DOMAINS=('POPS','CICIoT2023','CICIDS2017')
EPOCHS=30
Q=.995

def read(p):return json.loads(p.read_text(encoding='utf-8'))
def sources(root):
    pp,cp,mp=[root/s for s in (POPS,CIC,MONDAY)]
    pd,cd,md=[read(p) for p in (pp,cp,mp)]
    feature_hash=sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py'))
    require(all(d['research_only'] is True and d['deployment_approved'] is False and d['complete'] is True
        and d['feature_names']==list(FEATURES) and d['window_size']==WINDOW and d['feature_extractor_sha256']==feature_hash
        for d in (pd,cd,md)),'Manifest feature contract mismatch')
    hashes={'pops_manifest_sha256':sha(pp),'cic_manifest_sha256':sha(cp),'monday_manifest_sha256':sha(mp)}
    require(cd['pops_manifest_sha256']==md['pops_manifest_sha256']==hashes['pops_manifest_sha256']
        and md['ciciot_manifest_sha256']==hashes['cic_manifest_sha256'] and md['step724_report_sha256']==sha(root/MONDAY_AUDIT),'Manifest lineage mismatch')
    require(cd['historical_validation_decoded'] is False and cd['historical_holdout_decoded'] is False
        and md['historical_holdout_arrays_opened'] is False and md['previously_inspected'] is True,'Split provenance mismatch')
    require([d['label_scope'] for d in (pd,cd,md)]==['publisher_benign_scenario_response_context_only',
        'historical_benign_capture_scenario_response_context_only','historical_benign_flow_consensus_response_context_proxy'],'Label scope mismatch')
    pf=sorted([i for i in pd['files'] if i['split']=='train'],key=lambda i:i['capture_index'])
    cf=sorted(cd['files'],key=lambda i:i['source_index'])
    mf=sorted(md['files'],key=lambda i:i['group_index'])
    require([i['capture_index'] for i in pf]==list(range(1,19)) and
        [(i['source_index'],i['partition']) for i in cf]==[(0,'fit'),(1,'fit'),(2,'calibration')] and
        [(i['group_index'],i['partition']) for i in mf]==[(i,'fit' if i<=4 else 'calibration') for i in range(1,7)],'Source partition mismatch')
    fit=[[load_source(pp,i) for i in pf[:15]],[cic_source(cp,i) for i in cf[:2]],[cic_source(mp,i) for i in mf[:4]]]
    require([sum(map(len,g)) for g in fit]==[18072,5699,8945],'Unexpected fit counts')
    # Return only unopened calibration references, not validation or held-back arrays.
    cal=[('POPS','capture_index',pp,i,load_source) for i in pf[15:]]+[
        ('CICIoT2023','source_index',cp,cf[2],cic_source)]+[
        ('CICIDS2017','group_index',mp,i,cic_source) for i in mf[4:]]
    require(sum(i['windows'] for _,_,_,i,_ in cal)==3756+636+11565,'Unexpected calibration counts')
    return fit,cal,hashes

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    raw,cal,hashes=sources(root)
    # Equal domain weight and equal within-domain capture/group weight.
    logs=[[np.log1p(x.astype(np.float64)) for x in group] for group in raw]
    mu=np.mean([np.mean([x.mean(0) for x in g],axis=0) for g in logs],axis=0)
    sec=np.mean([np.mean([(x*x).mean(0) for x in g],axis=0) for g in logs],axis=0)
    sd=np.sqrt(np.maximum(sec-mu**2,0)).clip(.05)
    require(np.isfinite(mu).all() and np.isfinite(sd).all(),'Invalid normalization')
    fit=[[transform(x,mu,sd) for x in group] for group in raw];del raw,logs
    counts={d:sum(map(len,g)) for d,g in zip(DOMAINS,fit)}
    torch.manual_seed(726);torch.set_num_threads(2);rng=np.random.default_rng(726)
    model=DNSContextAE();opt=torch.optim.AdamW(model.parameters(),lr=5e-4,weight_decay=1e-5)
    print('=== STEP 726: SOURCE-BALANCED THREE-DOMAIN DNS AUTOENCODER ===',flush=True)
    print('Same 25-feature PyTorch architecture; fresh weights; equal domains and within-domain capture/group sampling.',flush=True)
    print('FIT:',counts,flush=True)
    print('Fixed 30 epochs. Calibration only after fitting; Monday groups already inspected. No validation, heldback or simulated scenario reads.',flush=True)
    def draw(group):
        c=rng.integers(len(group),size=128)
        return torch.cat([group[j][rng.integers(len(group[j]),size=int((c==j).sum()))] for j in range(len(group)) if (c==j).any()])
    history=[]
    for epoch in range(1,EPOCHS+1):
        model.train();sums=np.zeros(len(DOMAINS))
        for _ in range(80):
            batch=[draw(g) for g in fit]
            preds=model(torch.cat(batch)).split([128]*len(batch))
            losses=torch.stack([(a-b).square().mean() for a,b in zip(preds,batch)])
            opt.zero_grad();losses.mean().backward();torch.nn.utils.clip_grad_norm_(model.parameters(),5.);opt.step()
            sums+=losses.detach().numpy()
        avg=(sums/80).tolist();require(np.isfinite(avg).all(),'Nonfinite training metrics');history.append(avg)
        print(f'E{epoch:02d} FIT MSE '+ ' '.join(f'{d}={v:.6f}' for d,v in zip(DOMAINS,avg)),flush=True)
    model.eval()
    for w in model.parameters():w.requires_grad_(False)
    calibration=[]
    for domain,key,mp,item,loader in cal:
        x=loader(mp,item);s=score(model,transform(x,mu,sd))
        calibration.append({'domain':domain,key:item[key],'windows':len(s),'q995':float(np.quantile(s,Q,method='higher'))})
    threshold=max(r['q995'] for r in calibration)
    require(np.isfinite(threshold) and threshold>=0,'Invalid threshold')
    print('CALIBRATION:',calibration,flush=True);print('FROZEN NEW ANOMALY THRESHOLD:',threshold,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step726_three_domain_dns_autoencoder'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);cp=out/'three_domain_dns_autoencoder_research_only.pt'
    torch.save({'research_only':True,'deployment_approved':False,'validation_passed':False,'architecture':'DNSContextAE25_64_32_8_32_64_25',
        'state_dict':model.state_dict(),'feature_names':list(FEATURES),'window_size':WINDOW,'log_mean':mu.tolist(),'log_std':sd.tolist(),
        'threshold':threshold,'comparison':'strict_greater_than','epoch':EPOCHS,**hashes},cp)
    report={'research_only':True,'deployment_approved':False,'validation_passed':False,**hashes,
        'fit_windows_by_domain':counts,'domain_order':list(DOMAINS),'fit_losses_by_domain':history,
        'calibration_quantile':Q,'calibration':calibration,'anomaly_threshold':threshold,'saved_checkpoint':str(cp),'saved_sha256':sha(cp),
        'limitations':['Benign-only anomaly model, not verified DNS-Spoofing classification.',
        'Monday fit/calibration groups share one historical capture and were inspected in Step724.',
        'All source provenance is proxy/scenario level; calibration is not validation.',
        'No original validation, held-back or simulated attack arrays accessed; no production changes.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('PROVISIONAL FROZEN RESEARCH CANDIDATE:',cp,flush=True);print('VALIDATION: PENDING | NOT DEPLOYABLE',flush=True)
    print('REPORT:',rp,flush=True);print('No existing model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
