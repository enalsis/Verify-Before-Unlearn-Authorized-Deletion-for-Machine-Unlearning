"""Concrete GPU/CPU single-request exact-retraining and checkpoint-publication demonstration.

Unlike experiment.py's simulated admission counters, this driver stages a
trained unlearning artifact and requires a live unconsumed certificate before
publication. One deletion request per model version is deliberately enforced;
batch authorization is not established by a single-record certificate.
"""
from __future__ import annotations
import argparse, copy, hashlib, io, json, time, gc
from pathlib import Path
import numpy as np
import torch
from aegisu_gpu.data import DATASETS, get_data, ExcludeIds
from aegisu_gpu.training import seed_all,device_config,build_learner,fit,evaluate
from aegisu_gpu.registry_bridge import register_training_samples
from aegisu_gpu.execution import CheckpointPublisher
from aegisu_gpu.security import AdmissionError


def main(argv=None):
    p=argparse.ArgumentParser(description='One authorized request -> actual retrain -> gated checkpoint publication')
    p.add_argument('--datasets',nargs='+',default=['digits'],choices=DATASETS)
    p.add_argument('--seeds',nargs='+',type=int,default=[42])
    p.add_argument('--model',choices=['cnn','resnet18'],default='cnn')
    p.add_argument('--epochs',type=int,default=2)
    p.add_argument('--workers',type=int,default=2)
    p.add_argument('--batch-size',type=int,default=128)
    p.add_argument('--lr',type=float,default=.001)
    p.add_argument('--registry-limit',type=int,default=0)
    p.add_argument('--data-root',default='data')
    p.add_argument('--output',default='results/gated_gpu')
    p.add_argument('--download',action='store_true')
    p.add_argument('--device',default='auto')
    p.add_argument('--no-amp',action='store_true')
    p.add_argument('--resume',action='store_true',help='Skip completed cases, continue training from epoch checkpoints')
    p.add_argument('--epoch-checkpoints',action='store_true',help='Save restartable checkpoints for original and retrain stages')
    a=p.parse_args(argv)
    if a.epochs<1 or a.registry_limit<0 or a.batch_size<1 or not 0<=a.workers<=4:p.error('invalid training arguments (workers 0-4)')
    device=device_config(a.device)
    root=Path(a.output);root.mkdir(parents=True,exist_ok=True)
    for name in a.datasets:
        for seed in a.seeds:
            start=time.perf_counter();seed_all(seed,False)
            folder=root/f'{name}_{a.model}_seed{seed}'
            completed=folder/'gated_result.json'
            if a.resume and completed.is_file():
                prior=json.loads(completed.read_text())
                if prior.get('dataset')==name and prior.get('seed')==seed and prior.get('status')=='published':
                    print(f'SKIP published gated result dataset={name} seed={seed}',flush=True)
                    continue
                raise RuntimeError(f'Unexpected completed manifest {completed}')
            # A partly executed certificate must not be silently discarded during recovery.
            if (folder/'checkpoints').exists() and list((folder/'checkpoints').glob('*.journal.json')):
                raise RuntimeError(f'Unfinished execution journal in {folder}; manual audited recovery is required')
            if (folder/'registry.sqlite').exists():
                if not a.resume:
                    raise RuntimeError(f'Existing registry at {folder}; choose --resume or new output directory')
                for fn in ('registry.sqlite','registry.sqlite-wal','registry.sqlite-shm'):
                    if (folder/fn).exists():(folder/fn).unlink()
            folder.mkdir(parents=True,exist_ok=True)
            train,val,test,classes,channels,size=get_data(name,a.data_root,seed,download=a.download)
            model_id=f'{name}-{a.model}-{seed}';version='v1'
            gateway,keys,ids,reg=register_training_samples(folder/'registry.sqlite',train,model_id,version,a.registry_limit)
            if len(train)<2:raise RuntimeError('need at least two training records')
            record_id=int(np.random.default_rng(seed).choice(ids))
            retained=ExcludeIds(train,{record_id})
            if len(retained)!=len(train)-1:raise RuntimeError('nonunique training record IDs')
            print(f'START original training dataset={name} seed={seed}',flush=True)
            seed_all(seed,False)
            original=build_learner(a.model,channels,classes,size,device,False)
            init=copy.deepcopy({k:v.detach().cpu() for k,v in original.state_dict().items()})
            original_hist,t_original=fit(original,train,val,device,epochs=a.epochs,batch_size=a.batch_size,
                lr=a.lr,workers=a.workers,seed=seed,amp=not a.no_amp,initial_state=init,
                checkpoint_path=folder/'original_epoch.ckpt' if a.epoch_checkpoints else None,
                resume=a.resume,progress=True,stage='gated_original')
            owner=f'user_{record_id%8}'
            req=gateway.create_request(keys[owner],owner,model_id,version,str(record_id),
                gateway.get_epoch(model_id,version,str(record_id),owner))
            cert=gateway.admit(req,gateway.get_membership_witness(model_id,version,str(record_id)))
            print(f'START authorized exact retraining dataset={name} seed={seed} removed_id={record_id}',flush=True)
            seed_all(seed,False)
            retrained=build_learner(a.model,channels,classes,size,device,False)
            retained_hist,t_retrain=fit(retrained,retained,val,device,epochs=a.epochs,batch_size=a.batch_size,
                lr=a.lr,workers=a.workers,seed=seed,amp=not a.no_amp,initial_state=init,
                checkpoint_path=folder/'retrain_epoch.ckpt' if a.epoch_checkpoints else None,
                resume=a.resume,progress=True,stage='gated_retrain')
            # Actual excluded IDs are computed from the training dataloader's dataset,
            # not inferred from a statement supplied by the requesting client.
            actual_ids={int(retained[i][2]) for i in range(len(retained))}
            assert record_id not in actual_ids
            metadata={'dataset':name,'model_id':model_id,'version':version,'seed':seed,
                      'excluded_id':record_id,'retained_count':len(retained),
                      'retained_ids_sha256':hashlib.sha256(json.dumps(sorted(actual_ids)).encode()).hexdigest()}
            buf=io.BytesIO();torch.save({'model':{k:v.detach().cpu() for k,v in retrained.state_dict().items()},
                                        'metadata':metadata},buf)
            artifact=buf.getvalue()
            expected_hash=hashlib.sha256(artifact).hexdigest()
            # A locally trusted validator checks actual artifact contents against
            # the *independently computed* retained-dataset digest and request.
            # This is an integrity check, NOT a cryptographic proof of forgetting.
            def verifier(certificate,contents):
                if certificate!=cert or certificate['payload']['record_id']!=str(record_id):return False
                if hashlib.sha256(contents).hexdigest()!=expected_hash:return False
                payload=torch.load(io.BytesIO(contents),map_location='cpu',weights_only=True)
                meta=payload.get('metadata',{})
                if (meta.get('excluded_id')!=record_id or meta.get('retained_count')!=len(retained)
                    or meta.get('retained_ids_sha256')!=metadata['retained_ids_sha256']
                    or meta.get('model_id')!=model_id or meta.get('version')!=version):return False
                return all(torch.isfinite(value).all().item() for value in payload['model'].values()
                           if torch.is_floating_point(value))
            publisher=CheckpointPublisher(folder/'checkpoints',gateway,artifact_validator=verifier)
            state=publisher.submit(cert,artifact)
            if not publisher.verify_active():raise RuntimeError('publication verification failed')
            summary={'dataset':name,'seed':seed,'record_id':record_id,'registered':reg['registered'],
                     'registry_coverage':reg['coverage'],'certificate_job':cert['payload']['job_id'],
                     'status':state['phase'],'checkpoint_sha256':state['digest'],
                     'original_seconds':t_original,'retrain_seconds':t_retrain,
                     'retrain_test_accuracy':evaluate(retrained,test,device)['accuracy'],
                     'elapsed_seconds':time.perf_counter()-start,
                     'proof_scope':'single-request exact retraining; provenance/authentication; no semantic computational forgetting proof'}
            (folder/'gated_result.json').write_text(json.dumps(summary,indent=2))
            for stage_file in (folder/'original_epoch.ckpt',folder/'retrain_epoch.ckpt'):
                if stage_file.exists():stage_file.unlink()
            del original,retrained,init,artifact;gc.collect()
            if device.type=='cuda':torch.cuda.empty_cache()
            print('GATED_RETRAIN_PUBLISHED '+json.dumps(summary),flush=True)
    return 0

if __name__=='__main__':raise SystemExit(main())
