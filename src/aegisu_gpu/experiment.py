"""GPU reproducible research driver.

Run via: PYTHONPATH=src python -m aegisu_gpu.experiment --datasets digits ...
"""
from __future__ import annotations
import argparse, copy, csv, json, os, platform, subprocess, sys, time, traceback, gc, hashlib
from pathlib import Path
import numpy as np
import torch
from torch.utils.data import Subset
from .data import DATASETS,get_data,ExcludeIds
from .training import seed_all,device_config,build_learner,fit,evaluate
from .registry_bridge import register_training_samples,admit_and_consume
from .bench_security import run_suite
from .metrics import model_comparison,attack_statistics
from .advanced import mia_auc,run_sharded_unlearning
from .adaptive import benchmark as adaptive_benchmark

def parse_args(argv=None):
    p=argparse.ArgumentParser(description='Aegis-U CUDA research benchmark')
    p.add_argument('--datasets',nargs='+',default=['digits','mnist','fashion_mnist','cifar10','svhn'],choices=DATASETS)
    p.add_argument('--model',choices=['cnn','resnet18'],default='cnn')
    p.add_argument('--seeds',nargs='+',type=int,default=[42,43,44])
    p.add_argument('--epochs',type=int,default=8)
    p.add_argument('--retrain-epochs',type=int,default=None)
    p.add_argument('--finetune-epochs',type=int,default=2)
    p.add_argument('--batch-size',type=int,default=256)
    p.add_argument('--lr',type=float,default=.001)
    p.add_argument('--workers',type=int,default=2,help='0-4; use 0 if worker crashes occur')
    p.add_argument('--device',default='auto')
    p.add_argument('--output',default='results')
    p.add_argument('--data-root',default='data')
    p.add_argument('--download',action='store_true')
    p.add_argument('--forget-count',type=int,default=32)
    p.add_argument('--registry-limit',type=int,default=512,help='0 registers ALL training records')
    p.add_argument('--no-amp',action='store_true')
    p.add_argument('--no-channels-last',action='store_true')
    p.add_argument('--deterministic',action='store_true')
    p.add_argument('--skip-finetune',action='store_true')
    p.add_argument('--sisa-shards',type=int,default=0,help='0 disables shard retraining; recommended 4')
    p.add_argument('--mia',action='store_true',help='calibrated loss-based membership inference evaluation')
    p.add_argument('--mia-examples',type=int,default=1000)
    p.add_argument('--adaptive-mutations',type=int,default=0,help='number of security mutation attacks; e.g. 100')
    p.add_argument('--no-save-weights',action='store_true')
    p.add_argument('--resume',action='store_true',help='Skip completed runs and resume epoch checkpoints')
    p.add_argument('--epoch-checkpoints',action='store_true',help='Save restartable model, optimizer and RNG each epoch')
    p.add_argument('--fail-fast',action='store_true')
    p.add_argument('--quiet-epochs',action='store_true',help='Disable per-epoch progress messages')
    args=p.parse_args(argv)
    if args.epochs<1 or args.forget_count<1 or args.registry_limit<0 or args.batch_size<1 or not 0<=args.workers<=4:
        p.error('epochs, forget-count and batch-size must be >=1; registry-limit >=0')
    return args

def environment():
    return {'python':sys.version.split()[0],'platform':platform.platform(),'torch':torch.__version__,
      'cuda_built':torch.version.cuda,'cuda_available':torch.cuda.is_available(),
      'gpu':torch.cuda.get_device_name(0) if torch.cuda.is_available() else None}

def write_csv(path,rows):
    if not rows:return
    fields=sorted(set().union(*(r.keys() for r in rows)))
    with open(path,'w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)

def run_one(args,name,seed,out,device):
    start=time.perf_counter();seed_all(seed,args.deterministic)
    train,val,test,classes,channels,size=get_data(name,args.data_root,seed,download=args.download)
    model_id=f'{name}-{args.model}-seed{seed}';version='train-v1'
    run_dir=out/f'{name}_seed{seed}';run_dir.mkdir(parents=True,exist_ok=True)
    # An interrupted run can leave a partial registry. Start a fresh registry,
    # while preserving independently resumable training-stage checkpoints.
    registry_path=run_dir/'registry.db'
    if registry_path.exists():
        if not args.resume:
            raise RuntimeError(f'Existing partial registry at {registry_path}; use --resume or a new output directory')
        for candidate in [registry_path,Path(str(registry_path)+'-wal'),Path(str(registry_path)+'-shm')]:
            if candidate.exists():candidate.unlink()
    gateway,keys,ids,registration=register_training_samples(registry_path,train,model_id,version,args.registry_limit)
    # Forget candidates are registered training samples, not test/val samples.
    rng=np.random.default_rng(seed);requested=rng.choice(ids,size=min(args.forget_count,len(ids)),replace=False).tolist()
    if len(train)-len(requested)<1:raise RuntimeError('forget set leaves no training records')
    admission=[admit_and_consume(gateway,keys,model_id,version,int(i)) for i in requested]
    retained=ExcludeIds(train,set(requested))
    forgot=Subset(train,[i for i in range(len(train)) if int(train[i][2]) in set(requested)])
    seed_all(seed,args.deterministic)
    original=build_learner(args.model,channels,classes,size,device,not args.no_channels_last)
    initial=copy.deepcopy({k:v.detach().cpu() for k,v in original.state_dict().items()})
    history,t_train=fit(original,train,val,device,epochs=args.epochs,batch_size=args.batch_size,
        lr=args.lr,workers=args.workers,seed=seed,amp=not args.no_amp,
        channels_last=not args.no_channels_last,initial_state=initial,
        checkpoint_path=run_dir/'stage_original.ckpt' if args.epoch_checkpoints else None,
        resume=args.resume,progress=not args.quiet_epochs,stage='original')
    trained_state=copy.deepcopy({k:v.detach().cpu() for k,v in original.state_dict().items()})
    if not args.no_save_weights:
        torch.save({'model':trained_state,'config':vars(args)},run_dir/'original.pt')
    # Retain fitted model for evaluation, including in --no-save-weights mode.
    seed_all(seed,args.deterministic)
    retrained=build_learner(args.model,channels,classes,size,device,not args.no_channels_last)
    history_retrain,t_retrain=fit(retrained,retained,val,device,
        epochs=args.retrain_epochs or args.epochs,batch_size=args.batch_size,
        lr=args.lr,workers=args.workers,seed=seed,amp=not args.no_amp,
        channels_last=not args.no_channels_last,initial_state=initial,
        checkpoint_path=run_dir/'stage_retrain.ckpt' if args.epoch_checkpoints else None,
        resume=args.resume,progress=not args.quiet_epochs,stage='retrain')
    approx=None;t_ft=0.;history_ft=[]
    if not args.skip_finetune and args.finetune_epochs>0:
        approx=build_learner(args.model,channels,classes,size,device,not args.no_channels_last)
        approx.load_state_dict(copy.deepcopy(original.state_dict()))
        history_ft,t_ft=fit(approx,retained,val,device,epochs=args.finetune_epochs,
            batch_size=args.batch_size,lr=args.lr/10,workers=args.workers,
            seed=seed+1234,amp=not args.no_amp,channels_last=not args.no_channels_last,
            checkpoint_path=run_dir/'stage_finetune.ckpt' if args.epoch_checkpoints else None,
            resume=args.resume,progress=not args.quiet_epochs,stage='finetune')
    measures=model_comparison(original,retrained,approx,retained,forgot,test,device)
    if args.mia:
        for key,net in [('original',original),('retrain',retrained)]+([('approx',approx)] if approx is not None else []):
            mia=mia_auc(net,forgot,test,device,seed=seed,max_examples=args.mia_examples)
            measures.update({f'{key}_{k}':v for k,v in mia.items()})
    if args.sisa_shards:
        sisa_initial,sisa_updated,sm=run_sharded_unlearning(train,requested,val,device,
            args.model,channels,classes,size,seed,args.epochs,args.lr,args.batch_size,args.workers,
            shards=args.sisa_shards,amp=not args.no_amp,
            checkpoint_dir=run_dir/'sisa_checkpoints' if args.epoch_checkpoints else None,
            resume=args.resume,progress=not args.quiet_epochs)
        measures.update({f'sisa_{k}':v for k,v in sm.items()})
        measures['sisa_original_test_accuracy']=evaluate(sisa_initial,test,device)['accuracy']
        measures['sisa_updated_test_accuracy']=evaluate(sisa_updated,test,device)['accuracy']
        if args.mia:
            measures.update({f'sisa_updated_{k}':v for k,v in
                mia_auc(sisa_updated,forgot,test,device,seed,args.mia_examples).items()})
    security=run_suite(run_dir/'security',seed=seed)
    write_csv(run_dir/'attack_cases.csv',security)
    if args.adaptive_mutations:
        adaptive=adaptive_benchmark(run_dir/'adaptive',seed,args.adaptive_mutations)
        write_csv(run_dir/'adaptive_attack_cases.csv',adaptive)
        measures['adaptive_attack_rejection_rate']=sum(1-r['accepted'] for r in adaptive if not r['expected_legitimate'])/max(1,sum(not r['expected_legitimate'] for r in adaptive))
        measures['adaptive_legitimate_acceptance_rate']=sum(r['accepted'] for r in adaptive if r['expected_legitimate'])/max(1,sum(r['expected_legitimate'] for r in adaptive))
        measures['adaptive_cases']=len(adaptive)
    if not args.no_save_weights:
        torch.save({'model':retrained.cpu().state_dict(),'seed':seed,'excluded_ids':requested},run_dir/'exact_retrain.pt')
        if approx is not None:torch.save({'model':approx.cpu().state_dict(),'seed':seed},run_dir/'finetune.pt')
    report={'dataset':name,'seed':seed,'model':args.model,'epochs':args.epochs,
        'train_size':len(train),'val_size':len(val),'test_size':len(test),'forget_size':len(requested),
        'device':str(device),'training_seconds':t_train,'exact_retrain_seconds':t_retrain,
        'approx_finetune_seconds':t_ft,'total_seconds':time.perf_counter()-start,
        'mean_admission_ms':1e3*np.mean([r['admission_seconds'] for r in admission]),
        **registration,**measures,**attack_statistics(security)}
    (run_dir/'details.json').write_text(json.dumps({'metrics':report,'forget_ids':requested,
        'training_history':history,'retrain_history':history_retrain,'finetune_history':history_ft,
        'environment':environment()},indent=2))
    if args.epoch_checkpoints:
        for f in list(run_dir.glob('stage_*.ckpt'))+list((run_dir/'sisa_checkpoints').glob('*.ckpt')):
            f.unlink()  # completed run no longer needs potentially large optimizer snapshots
    return report,security

def make_plots(out,rows):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    for metric,label in [('original_test_accuracy','Original test accuracy'),
                         ('retrain_test_accuracy','Exact retrain test accuracy'),
                         ('aegis_false_accept_rate','Attack false acceptance rate')]:
        labels=sorted(set(r['dataset'] for r in rows if metric in r))
        if not labels:continue
        vals=[np.mean([r[metric] for r in rows if r['dataset']==d]) for d in labels]
        fig,ax=plt.subplots(figsize=(max(6,len(labels)*1.2),4))
        ax.bar(labels,vals);ax.set_title(label);ax.tick_params(axis='x',rotation=30)
        ax.set_ylabel('Fraction');ax.set_ylim(0,1)
        fig.tight_layout();fig.savefig(out/f'{metric}.png',dpi=180);plt.close(fig)

def main(argv=None):
    args=parse_args(argv);out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    device=device_config(args.device)
    config_file=out/'run_config.json'
    if args.resume and config_file.exists():
        prior=json.loads(config_file.read_text()).get('args',{})
        stable=('datasets','model','seeds','epochs','retrain_epochs','finetune_epochs',
                'batch_size','lr','forget_count','registry_limit','sisa_shards','mia',
                'mia_examples','adaptive_mutations','skip_finetune','no_amp','no_channels_last')
        changed=[key for key in stable if prior.get(key)!=getattr(args,key)]
        if changed:
            raise RuntimeError('Refusing resume with changed experiment parameters: '+', '.join(changed))
    config_file.write_text(json.dumps({'args':vars(args),'environment':environment()},indent=2))
    print('Environment:',json.dumps(environment(),indent=2),flush=True)
    results=[];attacks=[];failures=[]
    if args.resume:
        print('RESUME enabled: already completed dataset/seed records will be reused',flush=True)
    for name in args.datasets:
        for seed in args.seeds:
            run_dir=out/f'{name}_seed{seed}'
            if args.resume and (run_dir/'details.json').is_file():
                try:
                    obj=json.loads((run_dir/'details.json').read_text())
                    row=obj['metrics']
                    if row.get('dataset')!=name or row.get('seed')!=seed or row.get('epochs')!=args.epochs or row.get('model')!=args.model:
                        raise ValueError('completed run configuration mismatch')
                    scenarios=[]
                    if (run_dir/'attack_cases.csv').exists():
                        with open(run_dir/'attack_cases.csv',newline='') as stream:
                            scenarios=list(csv.DictReader(stream))
                    results.append(row)
                    attacks.extend([{'dataset':name,'seed':seed,**c} for c in scenarios])
                    print(f'SKIP completed dataset={name} seed={seed}',flush=True)
                    continue
                except (KeyError,ValueError,json.JSONDecodeError) as err:
                    raise RuntimeError(f'Corrupted completed run {run_dir}: {err}') from err
            try:
                row,scenarios=run_one(args,name,seed,out,device)
                results.append(row)
                attacks.extend([{'dataset':name,'seed':seed,**c} for c in scenarios])
                write_csv(out/'summary.csv',results);write_csv(out/'attack_summary.csv',attacks)
                (out/'summary.json').write_text(json.dumps(results,indent=2))
                print(f'COMPLETED {name} seed={seed} test_acc={row["retrain_test_accuracy"]:.4f} '
                      f'attack_FAR={row["aegis_false_accept_rate"]:.4f}',flush=True)
            except Exception as exc:
                failures.append({'dataset':name,'seed':seed,'error':str(exc),'traceback':traceback.format_exc()})
                (out/'failures.json').write_text(json.dumps(failures,indent=2))
                print(f'FAILED {name} {seed}: {exc}',file=sys.stderr,flush=True)
                if args.fail_fast:break
            finally:
                gc.collect()
                if device.type=='cuda':torch.cuda.empty_cache()
    # Generate an accurate complete summary even when all runs were resumed.
    if results:
        write_csv(out/'summary.csv',results)
        write_csv(out/'attack_summary.csv',attacks)
        (out/'summary.json').write_text(json.dumps(results,indent=2))
        make_plots(out,results)
    print(f'Finished: {len(results)} successful runs; {len(failures)} failed runs.',flush=True)
    return 1 if failures else 0

if __name__=='__main__':sys.exit(main())
