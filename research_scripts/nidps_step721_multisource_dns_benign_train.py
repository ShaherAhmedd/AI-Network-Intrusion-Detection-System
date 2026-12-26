"""Step721: training-only extra benign DNS source for multi-domain AE research."""
import argparse,json
from datetime import datetime,timezone
from pathlib import Path
import numpy as np
from nidps_step720_frozen_cross_source_dns import validation_records,collect
from nidps_step717_dns_benign_context_dataset import FEATURES,WINDOW
from nidps_step687_build_context_dataset import limits,AUDIT
from nidps_step697_cross_capture_scenario_diagnostic import TARGET
from nidps_step688_context_deep_network import require,sha

POPS='results/local_generalization/step717_dns_benign_context_dataset/20261226T025850035039Z/manifest.json'
MAX_FIT_RECORDS=1000000
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',default='.')
    root=Path(p.parse_args().root).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    doc=read(root/TARGET);audit=read(root/AUDIT);pops=read(root/POPS)
    require(doc['research_only'] is True and doc['label_scope']=='capture_scenario_weak_labels'
            and doc['split_policy']['train']==[0.,.65],'CIC training split mismatch')
    require(pops['research_only'] is True and pops['complete'] is True and pops['feature_names']==list(FEATURES)
            and pops['window_size']==WINDOW and pops['label_scope']=='publisher_benign_scenario_response_context_only'
            and pops['feature_extractor_sha256']==sha(Path(__file__).with_name('nidps_step717_dns_benign_context_dataset.py')),'POPS feature contract mismatch')
    sources=sorted([s for s in doc['source_families'] if s['capture_family']=='Benign'],key=lambda s:s['family_record_offset'])
    require([s['source_index'] for s in sources]==[0,1,2,3],'Unexpected CIC benign source layout')
    n=sum(int(s['records']) for s in sources);lo,hi=next((l,h) for name,l,h in limits(n) if name=='train')
    require(lo==0,'Unexpected training range')
    prior={i['sha256']:i for i in audit['files']}
    print('=== STEP 721: MULTI-SOURCE BENIGN DNS TRAINING DATA ===',flush=True)
    print('CICIoT2023 historical TRAIN prefixes only; source0/1 fit, source2 train-prefix calibration. No old validation or holdout records decoded.',flush=True)
    print('Same 25-feature DNS response contract; no attack labels, fitting or scoring.',flush=True)
    arrays={};reports=[]
    for s in sources[:3]:
        idx=s['source_index'];part='fit' if idx in (0,1) else 'calibration'
        raw=prior[s['sha256']];path=Path(raw['file'])
        require(path.stat().st_size==raw['bytes'] and int(raw['packet_records'])==s['records'],'Raw metadata mismatch')
        available=min(s['records'],hi-s['family_record_offset'])
        require(available>0,'No historical train prefix')
        take=min(available,MAX_FIT_RECORDS) if part=='fit' else available
        key=f'{part}_source{idx:02d}'
        print('START:',key,'train prefix records',take,flush=True)
        rows,counts=collect(validation_records(path,0,take,s['records']))
        require(counts['records']==take,'Prefix count mismatch')
        arrays[key]=rows;reports.append({'source_index':idx,'partition':part,'source_sha256_prior_audit':s['sha256'],
            'training_prefix_records':take,'counts':counts})
        print(key,'windows',len(rows),'eligible responses',counts.get('eligible_responses',0),flush=True)
    counts={'fit':sum(len(x) for k,x in arrays.items() if k.startswith('fit_')),
            'calibration':sum(len(x) for k,x in arrays.items() if k.startswith('calibration_'))}
    complete=counts['fit']>=1000 and counts['calibration']>=200 and all(len(x)>=200 for x in arrays.values())
    print('COUNTS:',counts,'coverage gate',complete,flush=True)
    require(sha(engine)==before,'Original engine changed')
    out=root/'results/local_generalization/step721_multisource_dns_benign_train'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);files=[]
    if complete:
        for name,rows in arrays.items():
            x=np.stack(rows).astype(np.float32);require(x.shape==(len(rows),len(FEATURES)) and np.isfinite(x).all(),'Invalid DNS arrays')
            p=out/(name+'.npz');np.savez_compressed(p,X=x)
            files.append({'file':p.name,'partition':name.split('_')[0],'source_index':int(name[-2:]),'windows':len(x),'sha256':sha(p)})
    manifest=out/'manifest.json';manifest.write_text(json.dumps({'research_only':True,'deployment_approved':False,
        'complete':complete,'label_scope':'historical_benign_capture_scenario_response_context_only','feature_names':list(FEATURES),
        'window_size':WINDOW,'feature_extractor_sha256':pops['feature_extractor_sha256'],'pops_manifest_sha256':sha(root/POPS),
        'ciciot_partition_manifest_sha256':sha(root/TARGET),'counts':counts,'sources':reports,'files':files,
        'historical_validation_decoded':False,'historical_holdout_decoded':False,'limitations':[
          'Benign capture scenario provenance, not verified per-response truth.',
          'CIC benign chunks are contiguous same-family files; calibration prefix is not independent external validation.',
          'Fixed bounded fit prefixes and historical train calibration prefix only; no original validation/holdout decoded.',
          'Raw source file size checked against prior full hash audit; source hash not recomputed.',
          'No attack labels, no fitting, no score, no raw identity or payload persistence.']},indent=2),encoding='utf-8')
    print('MANIFEST:',manifest,flush=True);print('DATASET COMPLETE' if complete else 'COVERAGE FAIL; no arrays written',flush=True)
    print('No model, threshold, engine, dashboard or firewall changes.',flush=True)
if __name__=='__main__':main()
