"""Step719: frozen DNS AE held-back benign and simulated scenario diagnostic."""
import argparse,json,zipfile
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
import torch
from nidps_step718_dns_benign_autoencoder import DNSContextAE,MANIFEST,transform,score,FEATURES,WINDOW
from nidps_step717_dns_benign_context_dataset import extract,REPORT as PARTITION_REPORT,ACQ
from nidps_step688_context_deep_network import require,sha

TRAIN_REPORT='results/local_generalization/step718_dns_benign_autoencoder/20261226T030238037549Z/report.json'
PROVENANCE='results/local_generalization/step713_dns_label_provenance/20261226T021709352990Z/report.json'
EXPECTED_SHA='d606c2555ab3cbafb1463a14a7bf2cb1aa92eac800d1cff72bdd27354a16f81a'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def load_frozen(root):
    rp=root/TRAIN_REPORT;r=read(rp);mp=root/MANIFEST
    require(r['research_only'] is True and r['deployment_approved'] is False and r['pass'] is True
            and r['holdout_opened'] is False and r['saved_sha256']==EXPECTED_SHA and r['manifest_sha256']==sha(mp),'Training report mismatch')
    p=Path(r['saved_checkpoint']);require(p.resolve().parent==rp.resolve().parent and sha(p)==EXPECTED_SHA,'Checkpoint hash mismatch')
    s=torch.load(p,map_location='cpu',weights_only=True)
    require(s['research_only'] is True and s['deployment_approved'] is False and
            s['architecture']=='DNSContextAE25_64_32_8_32_64_25' and s['feature_names']==list(FEATURES) and
            s['window_size']==WINDOW and s['epoch']==30 and s['manifest_sha256']==r['manifest_sha256'] and
            s['comparison']=='strict_greater_than' and s['threshold']==r['anomaly_threshold'],'Checkpoint model contract mismatch')
    mean=np.asarray(s['log_mean'],dtype=np.float64);std=np.asarray(s['log_std'],dtype=np.float64)
    require(mean.shape==std.shape==(len(FEATURES),) and np.isfinite(mean).all() and np.isfinite(std).all() and np.all(std>0),'Scaler contract failure')
    model=DNSContextAE();model.load_state_dict(s['state_dict'],strict=True);model.eval()
    require(all(torch.isfinite(v).all().item() for v in model.state_dict().values()),'Nonfinite weights')
    return model,mean,std,float(s['threshold'])

def evaluate(rows,model,mean,std,threshold):
    if not rows:return {'windows':0,'anomaly_flags':0,'flag_fraction':None}
    x=np.stack(rows);scores=score(model,transform(x,mean,std));n=len(scores)
    flags=int((scores>threshold).sum())
    return {'windows':n,'anomaly_flags':flags,'flag_fraction':flags/n}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    p.add_argument('--downloads',default=str(Path.home()/'Downloads'));a=p.parse_args()
    root=Path(a.root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    outbase=root/'results/local_generalization/step719_frozen_dns_holdout_and_scenario'
    require(not any(outbase.glob('*/report.json')),'Frozen holdout already opened; do not repeat for tuning')
    torch.set_num_threads(2);model,mean,std,threshold=load_frozen(root)
    part=read(root/PARTITION_REPORT);acq=read(root/ACQ);prov=read(root/PROVENANCE)
    require(part['holdout_packet_records_opened'] is False and part['acquisition_report_sha256']==sha(root/ACQ),'Partition mismatch')
    require(len(part['partitions']['holdout'])==8 and part['train_prefix_records_per_file']==25000,'Unexpected holdout contract')
    archive=Path(acq['archive']);require(archive.stat().st_size==acq['archive_bytes'],'Benign archive size mismatch')
    attack=Path(a.downloads)/'attack_pcaps.zip';require(sha(attack)==prov['sources']['attack_pcaps.zip']['sha256'],'POPS attack archive hash mismatch')
    print('=== STEP 719: FROZEN DNS AUTOENCODER HELD-BACK / SIMULATED SCENARIO DIAGNOSTIC ===',flush=True)
    print('Frozen checkpoint and separate anomaly threshold:',threshold,flush=True)
    print('Benign holdout: eight original held-back capture prefixes, no fitting or selection. Same historical source family.',flush=True)
    benign=[]
    with zipfile.ZipFile(archive) as z:
        for i,item in enumerate(part['partitions']['holdout'],1):
            require(f'{z.getinfo(item["entry"]).CRC:08x}'==item['crc32'],'Holdout CRC mismatch')
            rows,counts=extract(z,item['entry'],25000)
            row={'capture_index':i,'counts':counts,**evaluate(rows,model,mean,std,threshold)}
            row['gate_pass']=row['windows']>=100 and row['flag_fraction'] is not None and row['flag_fraction']<=.01
            benign.append(row);print('BENIGN HOLDOUT:',row,flush=True)
    gate=all(r['gate_pass'] for r in benign)
    print('BENIGN HOLDOUT GATE:', 'PASS' if gate else 'FAIL',flush=True)
    print('Simulated POPS attack captures are scenario-level and may include authentic traffic. Flag fractions are not recall.',flush=True)
    attacks=[]
    with zipfile.ZipFile(attack) as z:
        entries=[v for v in z.infolist() if not v.is_dir()]
        require(len(entries)==len(prov['pops_captures'])==3,'Unexpected attack inventory')
        for i,(entry,ref) in enumerate(zip(entries,prov['pops_captures']),1):
            require(f'{entry.CRC:08x}'==ref['crc32'],'Attack member mismatch')
            expected=ref['counts']['records'];rows,counts=extract(z,entry.filename,expected)
            require(counts['records']==expected,'Attack record count mismatch')
            row={'capture_index':i,'counts':counts,**evaluate(rows,model,mean,std,threshold)}
            attacks.append(row);print('SIMULATED SCENARIO:',row,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=outbase/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out.mkdir(parents=True,exist_ok=False)
    rp=out/'report.json';rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'checkpoint_sha256':EXPECTED_SHA,
        'threshold':threshold,'holdout_opened':True,'benign_holdout':benign,'benign_gate_pass':gate,'simulated_scenarios':attacks,
        'limitations':['Benign held-back captures from same historical family; publisher labels, not verified FPR.',
          'Simulated attack capture flags are not packet-level attack recall; small captures may have no complete response windows.',
          'Response context anomaly model only; no claim of DNS-Spoofing specificity or general NIDS replacement.',
          'No validation, holdout or simulated scenario tuning; keep all evaluation captures frozen.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
