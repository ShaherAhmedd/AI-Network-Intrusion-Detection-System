"""Step718: benign-only DNS response-context PyTorch autoencoder; no attack labels."""
import argparse,json
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from torch import nn
from nidps_step717_dns_benign_context_dataset import FEATURES,WINDOW
from nidps_step688_context_deep_network import require,sha

MANIFEST='results/local_generalization/step717_dns_benign_context_dataset/20261226T025850035039Z/manifest.json'
EPOCHS=30
CAL_QUANTILE=.995
class DNSContextAE(nn.Module):
    def __init__(self):
        super().__init__()
        self.net=nn.Sequential(nn.Linear(25,64),nn.SiLU(),nn.Linear(64,32),nn.SiLU(),nn.Linear(32,8),
                               nn.Linear(8,32),nn.SiLU(),nn.Linear(32,64),nn.SiLU(),nn.Linear(64,25))
    def forward(self,x):return self.net(x)
def load_source(mp,item):
    require(item['split'] in ('train','validation'),'Holdout access prohibited')
    p=mp.parent/item['file']
    require(p.resolve().parent==mp.parent.resolve() and sha(p)==item['sha256'],'Artifact integrity mismatch')
    with np.load(p,allow_pickle=False) as z:
        require(set(z.files)=={'X'},'Unexpected array fields')
        x=z['X']
        require(x.shape==(item['windows'],len(FEATURES)) and np.isfinite(x).all() and np.all(x>=0),'Feature contract mismatch')
    return x
def transform(x,mean,std):
    require(np.isfinite(x).all() and np.all(x>=0),'Invalid features')
    z=(np.log1p(x.astype(np.float64))-mean)/std
    require(np.isfinite(z).all(),'Nonfinite normalized feature')
    return torch.from_numpy(z.astype(np.float32))
def score(model,x):
    model.eval()
    with torch.inference_mode():
        q=torch.cat([(model(t)-t).square().mean(1) for t in x.split(2048)]).numpy()
    require(np.isfinite(q).all() and np.all(q>=0),'Invalid reconstruction scores')
    return q

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();mp=root/MANIFEST;engine=root/'src/live_detection.py';before=sha(engine)
    doc=json.loads(mp.read_text(encoding='utf-8'))
    require(doc['research_only'] is True and doc['deployment_approved'] is False and doc['complete'] is True
        and doc['label_scope']=='publisher_benign_scenario_response_context_only' and doc['holdout_packet_records_opened'] is False
        and doc['feature_names']==list(FEATURES) and doc['window_size']==WINDOW and
        doc['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py')),'Manifest contract mismatch')
    train=sorted([x for x in doc['files'] if x['split']=='train'],key=lambda m:m['capture_index'])
    val=sorted([x for x in doc['files'] if x['split']=='validation'],key=lambda m:m['capture_index'])
    require([m['capture_index'] for m in train]==list(range(1,19)) and [m['capture_index'] for m in val]==list(range(1,6)),'Unexpected capture coverage')
    require(sum(m['windows'] for m in train)==doc['counts']['train'] and sum(m['windows'] for m in val)==doc['counts']['validation'],'Manifest counts mismatch')
    fit_items=train[:15];cal_items=train[15:]
    raw=np.concatenate([load_source(mp,m) for m in fit_items])
    lg=np.log1p(raw.astype(np.float64));mean=lg.mean(0);std=lg.std(0).clip(.05)
    x=transform(raw,mean,std);del raw,lg
    torch.manual_seed(718);torch.set_num_threads(2)
    generator=torch.Generator().manual_seed(718)
    model=DNSContextAE();opt=torch.optim.AdamW(model.parameters(),lr=5e-4,weight_decay=1e-5)
    print('=== STEP 718: BENIGN-ONLY DNS DEEP AUTOENCODER ===',flush=True)
    print('Fit captures 1-15; calibration captures 16-18; 5 validation captures opened only after freeze.',flush=True)
    print('Fit-only log1p normalization, minimum std 0.05, no feature clipping. Fixed 30 epochs; no attack/holdout access.',flush=True)
    print('FIT WINDOWS:',len(x),'| Independent anomaly threshold for this research branch only.',flush=True)
    losses=[]
    for ep in range(1,EPOCHS+1):
        model.train();total=0.
        for ids in torch.randperm(len(x),generator=generator).split(256):
            clean=x[ids];pred=model(clean);loss=(pred-clean).square().mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(model.parameters(),5.);opt.step()
            total+=float(loss.detach())*len(ids)
        avg=total/len(x);require(np.isfinite(avg),'Nonfinite training loss');losses.append(avg)
        print(f'E{ep:02d} FIT MSE={avg:.6f}',flush=True)
    model.eval()
    for v in model.parameters():v.requires_grad_(False)
    # Source-wise conservative threshold, no validation or synthetic attack score accessed.
    calibration=[]
    for item in cal_items:
        scores=score(model,transform(load_source(mp,item),mean,std))
        q=float(np.quantile(scores,CAL_QUANTILE,method='higher'))
        calibration.append({'capture_index':item['capture_index'],'windows':len(scores),'q995':q})
    threshold=max(r['q995'] for r in calibration)
    require(np.isfinite(threshold) and threshold>=0,'Invalid calibration threshold')
    print('CALIBRATION:',calibration,'FROZEN THRESHOLD:',threshold,flush=True)
    validation=[]
    for item in val:
        scores=score(model,transform(load_source(mp,item),mean,std));count=int((scores>threshold).sum())
        row={'capture_index':item['capture_index'],'windows':len(scores),'anomaly_flags':count,'flag_fraction':count/len(scores)}
        validation.append(row);print('BENIGN VALIDATION:',row,flush=True)
    passed=all(r['flag_fraction']<=.01 for r in validation)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step718_dns_benign_autoencoder'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False)
    report={'research_only':True,'deployment_approved':False,'manifest_sha256':sha(mp),'fit_windows':len(x),
        'fit_capture_indices':list(range(1,16)),'calibration_capture_indices':[16,17,18],
        'fit_losses':losses,'calibration_quantile':CAL_QUANTILE,'calibration':calibration,'anomaly_threshold':threshold,
        'validation':validation,'pass':passed,'saved_checkpoint':None,'holdout_opened':False,
        'limitations':['Publisher-designated benign response contexts are proxy provenance; flags are not verified FPR.',
          'Unsupervised reconstruction anomaly score, not supervised DNS-Spoofing classification.',
          'Chronological captures from one historical source family; no independent external validation.',
          'No attack or holdout used for fitting, calibration, selection or evaluation in this step.',
          'New standalone anomaly threshold; original binary threshold, model and production system unchanged.']}
    if passed:
        cp=out/'dns_context_autoencoder_research_only.pt'
        torch.save({'research_only':True,'deployment_approved':False,'architecture':'DNSContextAE25_64_32_8_32_64_25',
          'state_dict':model.state_dict(),'feature_names':list(FEATURES),'window_size':WINDOW,
          'log_mean':mean.tolist(),'log_std':std.tolist(),'threshold':threshold,'comparison':'strict_greater_than',
          'manifest_sha256':sha(mp),'epoch':EPOCHS},cp)
        report.update(saved_checkpoint=str(cp),saved_sha256=sha(cp));print('RESEARCH CANDIDATE:',cp,flush=True)
    else:print('BENIGN VALIDATION GATE FAIL. No checkpoint saved.',flush=True)
    rp=out/'report.json';rp.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('GATE:', 'PASS' if passed else 'FAIL',flush=True)
    print('REPORT:',rp,flush=True);print('No attack/holdout access, threshold change to existing models, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
