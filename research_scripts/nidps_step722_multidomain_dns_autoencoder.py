"""Step722: source-balanced multi-domain benign DNS autoencoder; fit/calibration only."""
import argparse,json
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
import torch
from nidps_step718_dns_benign_autoencoder import DNSContextAE,MANIFEST as POPS,FEATURES,WINDOW,load_source,transform,score
from nidps_step688_context_deep_network import require,sha

CIC='results/local_generalization/step721_multisource_dns_benign_train/20261226T030835452874Z/manifest.json'
EPOCHS=30
Q=.995
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def cic_source(mp,item):
    require(item['partition'] in ('fit','calibration'),'Unexpected CIC partition')
    path=mp.parent/item['file'];require(path.resolve().parent==mp.parent.resolve() and sha(path)==item['sha256'],'CIC array hash mismatch')
    with np.load(path,allow_pickle=False) as z:
        require(set(z.files)=={'X'},'Unexpected fields')
        x=z['X'];require(x.shape==(item['windows'],len(FEATURES)) and np.isfinite(x).all() and np.all(x>=0),'Invalid CIC array')
    return x

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    pp=root/POPS;cp=root/CIC;pd=read(pp);cd=read(cp)
    require(all(d['research_only'] is True and d['deployment_approved'] is False and d['complete'] is True
        and d['feature_names']==list(FEATURES) and d['window_size']==WINDOW for d in (pd,cd)),'Manifest contract mismatch')
    require(cd['pops_manifest_sha256']==sha(pp) and cd['feature_extractor_sha256']==pd['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py'))
            and cd['historical_validation_decoded'] is False and cd['historical_holdout_decoded'] is False,'Source feature provenance mismatch')
    require(pd['label_scope']=='publisher_benign_scenario_response_context_only' and cd['label_scope']=='historical_benign_capture_scenario_response_context_only','Label scope mismatch')
    pf=sorted([i for i in pd['files'] if i['split']=='train'],key=lambda i:i['capture_index'])
    cf=sorted(cd['files'],key=lambda i:i['source_index'])
    require([i['capture_index'] for i in pf]==list(range(1,19)) and [(i['source_index'],i['partition']) for i in cf]==[(0,'fit'),(1,'fit'),(2,'calibration')],'Source split mismatch')
    fit_raw=[[load_source(pp,i) for i in pf[:15]],[cic_source(cp,i) for i in cf[:2]]]
    # Equal weight for each domain; within each domain equal capture weights.
    logs=[[np.log1p(x.astype(np.float64)) for x in group] for group in fit_raw]
    domain_means=[np.mean([x.mean(0) for x in group],axis=0) for group in logs]
    domain_seconds=[np.mean([(x*x).mean(0) for x in group],axis=0) for group in logs]
    mean=np.mean(domain_means,axis=0);std=np.sqrt(np.maximum(np.mean(domain_seconds,axis=0)-mean**2,0)).clip(.05)
    require(np.isfinite(mean).all() and np.isfinite(std).all(),'Nonfinite scaler')
    fit=[[transform(x,mean,std) for x in group] for group in fit_raw];del logs,fit_raw
    torch.manual_seed(722);torch.set_num_threads(2);rng=np.random.default_rng(722)
    model=DNSContextAE();opt=torch.optim.AdamW(model.parameters(),lr=5e-4,weight_decay=1e-5)
    print('=== STEP 722: SOURCE-BALANCED MULTI-DOMAIN DNS AUTOENCODER ===',flush=True)
    print('Fresh PyTorch AE, equal domain and capture sampling. Fit-only log scaler. No domain identifiers as features.',flush=True)
    print('FIT POPS/CIC:',[sum(len(x) for x in group) for group in fit],flush=True)
    print('Fixed 30 epochs; calibration POPS captures 16-18 and CIC source2 TRAIN prefix; no validation/holdout/attack access.',flush=True)
    def draw(group):
        # 128 windows per domain; capture choice uniform, rows sampled with replacement.
        c=rng.integers(len(group),size=128)
        return torch.cat([group[j][rng.integers(len(group[j]),size=int((c==j).sum()))] for j in range(len(group)) if (c==j).any()])
    history=[]
    for epoch in range(1,EPOCHS+1):
        model.train();sums=np.zeros(2)
        for _ in range(80):
            a,b=draw(fit[0]),draw(fit[1]);za,zb=model(torch.cat([a,b])).split([128,128])
            la=(za-a).square().mean();lb=(zb-b).square().mean();loss=(la+lb)/2
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(model.parameters(),5.);opt.step()
            sums+=np.asarray([float(la.detach()),float(lb.detach())])
        loss=(sums/80).tolist();require(np.isfinite(loss).all(),'Nonfinite fit loss');history.append(loss)
        print(f'E{epoch:02d} FIT MSE POPS={loss[0]:.6f} CIC={loss[1]:.6f}',flush=True)
    model.eval()
    for v in model.parameters():v.requires_grad_(False)
    cal=[]
    for item in pf[15:]:
        x=load_source(pp,item);s=score(model,transform(x,mean,std))
        cal.append({'domain':'POPS','capture_index':item['capture_index'],'windows':len(s),
                    'q995':float(np.quantile(s,Q,method='higher'))})
    x=cic_source(cp,cf[2]);s=score(model,transform(x,mean,std))
    cal.append({'domain':'CICIoT2023','source_index':2,'windows':len(s),'q995':float(np.quantile(s,Q,method='higher'))})
    threshold=max(c['q995'] for c in cal)
    require(np.isfinite(threshold) and threshold>=0,'Invalid anomaly threshold')
    print('CALIBRATION:',cal,flush=True);print('FROZEN NEW ANOMALY THRESHOLD:',threshold,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step722_multidomain_dns_autoencoder'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);path=out/'multidomain_dns_autoencoder_research_only.pt'
    torch.save({'research_only':True,'deployment_approved':False,'validation_passed':False,'architecture':'DNSContextAE25_64_32_8_32_64_25',
        'state_dict':model.state_dict(),'feature_names':list(FEATURES),'window_size':WINDOW,'log_mean':mean.tolist(),'log_std':std.tolist(),
        'threshold':threshold,'comparison':'strict_greater_than','pops_manifest_sha256':sha(pp),'cic_manifest_sha256':sha(cp),'epoch':EPOCHS},path)
    report={'research_only':True,'deployment_approved':False,'validation_passed':False,
        'pops_manifest_sha256':sha(pp),'cic_manifest_sha256':sha(cp),'fit_windows_by_domain':{'POPS':sum(len(x) for x in fit[0]),'CICIoT2023':sum(len(x) for x in fit[1])},
        'fit_losses_by_domain':history,'calibration_quantile':Q,'calibration':cal,'anomaly_threshold':threshold,
        'saved_checkpoint':str(path),'saved_sha256':sha(path),'limitations':[
          'Benign-only anomaly model, not a verified DNS-Spoofing classifier.',
          'Both source families carry scenario/proxy benign provenance rather than verified response truth.',
          'Calibration is not validation. No old validation, holdout or simulated attack data opened.',
          'Source-balanced fitting prevents domination by volume but does not guarantee generalization.',
          'New standalone threshold; original binary threshold, models, engine and firewall unchanged.']}
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('PROVISIONAL FROZEN RESEARCH CANDIDATE:',path,flush=True);print('VALIDATION: PENDING | NOT DEPLOYABLE',flush=True)
    print('REPORT:',rp,flush=True);print('No validation/holdout/attack access or production changes.',flush=True)
if __name__=='__main__':main()
