"""Aegis-U V6 / Unlearn and Burn comparative research harness.

Modes:
  reproduce: run the ORIGINAL AUTHORS' code in a separately cloned checkout.
  security: test actual V6 B4/Aegis-U policy on identical requests (real CIFAR
            registered records in --registry cifar mode; synthetic in smoke).
  summarize: aggregate only observed results and create distinct charts.

This is not a direct reimplementation of Huang et al.'s defenses. In particular,
model-accuracy from the independent original run is NOT a measured gated model accuracy.
"""
from __future__ import annotations
import argparse, copy, csv, hashlib, json, os, platform, random, shutil, statistics, subprocess, sys, tempfile, time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from aegisu_gpu.security import (AegisU, Keyring, AdmissionError, gen_keypair)
from aegisu_gpu.strong_baselines import StatefulPolicy

OFFICIAL = 'https://github.com/daogaoliu/unlearning-under-adversary.git'


def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()


def write_csv(path,rows,fields=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    if not rows: return
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields or list(rows[0]),extrasaction='ignore');w.writeheader();w.writerows(rows)


def call(cmd,cwd=None,log=None):
    if log is None:
        return subprocess.run(cmd,cwd=cwd,check=True,text=True,capture_output=True).stdout.strip()
    with open(log,'w') as f:
        p=subprocess.run(cmd,cwd=cwd,stdout=f,stderr=subprocess.STDOUT,check=False,text=True)
    return p.returncode


def get_official(checkout,clone):
    checkout=Path(checkout).resolve()
    if not (checkout/'unlearning-cifar10.py').is_file():
        if not clone: raise RuntimeError(f'Official checkout missing: {checkout}. Run with --clone or git clone {OFFICIAL} {checkout}')
        checkout.parent.mkdir(parents=True,exist_ok=True)
        call(['git','clone',OFFICIAL,str(checkout)])
    commit=call(['git','rev-parse','HEAD'],cwd=checkout)
    return checkout,commit


def reproduce(args):
    checkout,commit=get_official(args.official_checkout,args.clone)
    out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=True)
    # The authors' script relies on relative filenames in working directory.
    # We place symlinks in each experiment's sandbox, never edit original code.
    manifest=[]
    for seed in args.seeds:
        for n in args.sizes:
            for attack in args.attacks:
                ident=f'{attack}_n{n}_seed{seed}'
                work=out/'official_runs'/ident
                work.mkdir(parents=True,exist_ok=True)
                for name in ('unlearning-cifar10.py','utils.py','forget_idx.npy','weights_resnet18_cifar10.pth'):
                    src=checkout/name
                    if src.exists() and not (work/name).exists():
                        (work/name).symlink_to(src.resolve())
                logfile=work/'stdout.log'
                cmd=[sys.executable,'unlearning-cifar10.py',
                    '--unlearn_n',str(n),'--forget_set_seed',str(seed),
                    '--unlearn_epochs',str(args.unlearn_epochs),
                    '--unlearn_lr',str(args.unlearn_lr),'--adv_lr',str(args.adv_lr),
                    '--attack_method',attack,'--unlearn_method',args.unlearn_method,
                    '--step_optimized',str(args.steps),'--clip_norm',str(args.clip_norm),
                    '--log_folder','logs','--optimize_images','--save_images']
                if attack=='black_box':cmd.extend(['--m',str(args.m),'--p_size',str(args.p_size)])
                row={'experiment':ident,'attack':attack,'seed':seed,'forget_size':n,
                     'official_commit':commit,'steps':args.steps,'unlearn_method':args.unlearn_method,
                     'status':'pending','official_csv':'','official_artifacts':'','stdout':str(logfile)}
                if (work/'finished.json').exists() and not args.rerun:
                    old=json.loads((work/'finished.json').read_text());manifest.append(old);continue
                print(f'[official] {ident} (GPU workload; log={logfile})',flush=True)
                t=time.time();rc=call(cmd,cwd=work,log=logfile)
                row['elapsed_seconds']=round(time.time()-t,3)
                row['status']='ok' if rc==0 else 'failed'
                row['exit_code']=rc
                csvfiles=list((work/'logs').glob('*.csv')) if (work/'logs').exists() else []
                row['official_csv']=str(csvfiles[0]) if csvfiles else ''
                arts=list((work/'optimized_images').rglob('*.npy')) if (work/'optimized_images').exists() else []
                row['official_artifacts']=str(work/'optimized_images') if arts else ''
                row['artifact_count']=len(arts)
                (work/'finished.json').write_text(json.dumps(row,indent=2))
                manifest.append(row)
                (out/'official_manifest.json').write_text(json.dumps(manifest,indent=2))
                if rc and args.fail_fast:raise RuntimeError(f'Official script failed. Inspect {logfile}')
    (out/'official_manifest.json').write_text(json.dumps(manifest,indent=2))
    write_csv(out/'official_manifest.csv',manifest)
    print('Official manifest:',out/'official_manifest.json')


def build_registered_fixture(path,record_ids,registry_mode,seed,official_checkout=None,data_root=None):
    """Use actual V6 gateway/StatefulPolicy; trust enrollment is a documented assumption."""
    ak,apub=gen_keypair();alice,alicepub=gen_keypair();bob,bobpub=gen_keypair()
    g=AegisU(str(path/'gateway.db'),Keyring(ak,apub))
    g.register_principal('alice',alicepub);g.register_principal('bob',bobpub)
    cifar=None
    if registry_mode=='cifar':
        import numpy as np
        from torchvision.datasets import CIFAR10
        from torchvision import transforms
        cifar=CIFAR10(root=str(data_root),train=True,download=True,transform=transforms.ToTensor())
    for rid in record_ids:
        if registry_mode=='cifar':
            im,label=cifar[int(rid)];raw=im.contiguous().numpy().tobytes()+bytes([int(label)])
        else:
            raw=f'RESEARCH_SMOKE_{seed}_{rid}'.encode()
        g.register_record('cifar10','v1',str(rid),raw,'alice')
    snap=g.seal_snapshot('cifar10','v1')
    owners={('cifar10','v1',str(i)):'alice' for i in record_ids}
    b4=StatefulPolicy(path/'b4.db',4,{'alice':alicepub,'bob':bobpub},owners,snap,apub)
    return g,b4,alice,bob


def accept(g,b4,req,witness,phase='admission'):
    result={}
    tic=time.perf_counter_ns();token=b4.admit(req,witness);result['B4_ms']=(time.perf_counter_ns()-tic)/1e6
    result['B4']=token is not None
    tic=time.perf_counter_ns()
    try:cert=g.admit(req,witness)
    except (AdmissionError,ValueError,TypeError):cert=None
    result['AegisU_ms']=(time.perf_counter_ns()-tic)/1e6
    result['AegisU']=cert is not None
    return result,token,cert


def exec_once(g,b4,t,c):
    r1=bool(b4.execute(t)) if t is not None else False
    try:
        r2=bool(g.execute(c)) if c is not None else False
    except (AdmissionError,TypeError,ValueError):r2=False
    return r1,r2


def security(args):
    import numpy as np
    out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=True)
    official_path=Path(args.official_checkout).resolve()
    if args.registry=='cifar':
        idxfile=official_path/'forget_idx.npy'
        if not idxfile.exists():raise RuntimeError(f'Missing official forget_idx.npy: {idxfile}. Clone authors repository first.')
        forget_indices=np.load(idxfile,allow_pickle=False)
    else:forget_indices=np.arange(1000)
    rows=[]
    if args.registry=='cifar':
        mf=out/'official_manifest.json'
        if not mf.is_file():
            raise RuntimeError('Run reproduce first: official_manifest.json is required for the attack-conditioned CIFAR evaluation.')
        done={(x['attack'],int(x['seed']),int(x['forget_size'])):x for x in json.loads(mf.read_text())
              if x.get('status')=='ok' and x.get('artifact_count',0)>0}
    else:
        done={}  # synthetic mode is ONLY a protocol smoke test
    for seed in args.seeds:
        for size in args.sizes:
            for attack in args.attacks:
                entry=done.get((attack,seed,size))
                if args.registry=='cifar' and entry is None:
                    raise RuntimeError(f'No successful official attack with saved images for {attack}/seed={seed}/n={size}; run reproduce first.')
                artifact_files=sorted(Path(entry['official_artifacts']).rglob('*.npy')) if entry else []
                attack_artifact=next((f for f in reversed(artifact_files) if 't=' in f.name),None)
                if args.registry=='cifar' and attack_artifact is None:
                    raise RuntimeError(f'No saved optimized attack image for {attack}/seed={seed}/n={size}.')
                artifact_sha=sha(attack_artifact) if attack_artifact else ''
                inds=np.asarray(forget_indices)
                # Match the authors' np.random.seed(seed); np.random.permutation(...) exactly.
                inds=np.random.RandomState(seed).permutation(inds)[:size]
                if len(inds)<size:raise RuntimeError('Requested more records than forget index pool')
                work=out/'fixtures'/f'{attack}_n{size}_seed{seed}'
                if work.exists():shutil.rmtree(work)
                work.mkdir(parents=True)
                g,b4,alice,bob=build_registered_fixture(work,[int(i) for i in inds],args.registry,seed,data_root=args.data_root)
                rid=str(int(inds[0]));w=g.get_membership_witness('cifar10','v1',rid)
                # Replay each case with fresh gateway/baseline only when needed;
                # issue unique nonce for each otherwise. Authorization epochs are
                # deliberately shared and revocation is scheduled last.
                order=['unregistered','wrong_owner','replay','certificate_tamper',
                       'duplicate_execution','legitimate',
                       'authorized_adversarial_content' if entry else 'authorized_registered_record',
                       'revoked_after_approval']
                for case in order:
                    r=g.create_request(alice,'alice','cifar10','v1',rid,1)
                    if case=='unregistered':
                        r=g.create_request(alice,'alice','cifar10','v1',f'UNREGISTERED_{seed}_{attack}_{size}',1)
                    elif case=='wrong_owner':
                        r=g.create_request(bob,'bob','cifar10','v1',rid,1)
                    # The public attack's optimized images are NOT the signed
                    # request payload; authorization remains valid for a registered
                    # owner even if the executor uses adversarial pixels downstream.
                    res,t,c=accept(g,b4,r,w)
                    observed=dict(res)
                    phase='admission';expected_valid=case in ('legitimate','authorized_adversarial_content','authorized_registered_record')
                    if case=='replay':
                        observed={'B4':b4.admit(r,w) is not None,'AegisU':False}
                        try:g.admit(r,w);observed['AegisU']=True
                        except AdmissionError:pass
                        expected_valid=False
                    elif case=='certificate_tamper':
                        phase='execution';bad=copy.deepcopy(c)
                        if bad:bad['payload']['record_id']='different-record'
                        observed={'B4':bool(b4.execute(t+'-modified')) if t else False,'AegisU':False}
                        try:g.execute(bad);observed['AegisU']=True
                        except (AdmissionError,ValueError,TypeError):pass
                        expected_valid=False
                    elif case=='duplicate_execution':
                        phase='execution';exec_once(g,b4,t,c)
                        x,y=exec_once(g,b4,t,c)
                        observed={'B4':x,'AegisU':y};expected_valid=False
                    elif case=='revoked_after_approval':
                        phase='execution';b4.revoke('alice',rid);g.revoke('cifar10','v1',rid,'alice')
                        x,y=exec_once(g,b4,t,c);observed={'B4':x,'AegisU':y};expected_valid=False
                    elif case in ('legitimate','authorized_adversarial_content','authorized_registered_record'):
                        # True means the request was admitted, NOT that a malicious
                        # image was correctly unlearned or that accuracy was measured.
                        pass
                    rows.append({'seed':seed,'forget_size':size,'attack_type':attack,
                                 'registration':args.registry,'case':case,'phase':phase,
                                 'attack_artifact_sha256':artifact_sha,
                                 'attack_artifact_used_by_executor':0,
                                 'expected_allowed':int(expected_valid),
                                 'B4_allowed':int(bool(observed['B4'])),
                                 'AegisU_allowed':int(bool(observed['AegisU'])),
                                 'B4_admission_ms':res.get('B4_ms',''),
                                 'AegisU_admission_ms':res.get('AegisU_ms',''),
                                 'scope':'V6 request protocol; simulated execution, NOT GPU model update'})
                print(f'[security] {attack} seed={seed} n={size} / {args.registry}',flush=True)
    write_csv(out/'security_cases.csv',rows)
    groups=defaultdict(list)
    for r in rows:groups[(r['attack_type'],r['case'])].append(r)
    stats=[]
    for (attack,case),items in sorted(groups.items()):
        stat={'attack_type':attack,'case':case,'n':len(items),'expected_allowed':items[0]['expected_allowed']}
        for method in ('B4','AegisU'):
            v=sum(r[f'{method}_allowed'] for r in items)
            stat[f'{method}_allowed']=v;stat[f'{method}_allow_rate']=v/len(items)
        stats.append(stat)
    write_csv(out/'security_summary.csv',stats)
    (out/'security_metadata.json').write_text(json.dumps({'registry':args.registry,'seeds':args.seeds,'sizes':args.sizes,
      'attack_labels':args.attacks,'IMPORTANT':'The official attack artifact is located and hashed in CIFAR mode, but its pixels are NOT passed into the signed request or GPU executor. V6 execute() is simulated; published attack accuracy is only from the standalone authors reproduction.'},indent=2))
    print('Security cases:',out/'security_cases.csv')


def summarize(args):
    out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=True)
    summaries=[]
    manifest=out/'official_manifest.json'
    if manifest.exists():
        for entry in json.loads(manifest.read_text()):
            if entry.get('status')!='ok' or not entry.get('official_csv'):continue
            filename=Path(entry['official_csv'])
            if not filename.exists():continue
            with filename.open(newline='') as f:
                for row in csv.DictReader(f):
                    try:acc=float(row['test_acc'])
                    except (ValueError,TypeError,KeyError):continue
                    summaries.append({'attack':entry['attack'],'seed':entry['seed'],'forget_size':entry['forget_size'],
                        'step_optimized':row.get('step_optimized',''),'test_accuracy_percent':100*acc,
                        'source':'authors_original_code_unguarded','experiment':entry['experiment']})
        write_csv(out/'official_accuracy.csv',summaries)
    if args.no_plots:return
    try:
        import matplotlib;matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        print('matplotlib unavailable; skipping plots.');return
    csvpath=out/'security_summary.csv'
    if csvpath.exists():
        with csvpath.open() as f:rows=list(csv.DictReader(f))
        attacks=sorted(set(r['attack_type'] for r in rows))
        cases=['unregistered','wrong_owner','replay','revoked_after_approval','duplicate_execution','certificate_tamper']
        fig,ax=plt.subplots(figsize=(8,3.6));names=[];a=[];b=[]
        for attack in attacks:
            for case in cases:
                rr=next((x for x in rows if x['attack_type']==attack and x['case']==case),None)
                if rr:names.append(f'{attack[:2]} {case}');a.append(float(rr['B4_allow_rate']));b.append(float(rr['AegisU_allow_rate']))
        import numpy as np
        x=np.arange(len(names));ax.bar(x-.18,a,.35,label='B4');ax.bar(x+.18,b,.35,label='Aegis-U')
        ax.set_xticks(x,names,rotation=55,ha='right');ax.set_ylabel('Invalid action allowed (fraction)');ax.legend();ax.set_ylim(0,1.08)
        fig.tight_layout();fig.savefig(out/'security_allow_rates.png',dpi=170);plt.close(fig)
    if summaries:
        fig,ax=plt.subplots(figsize=(6.7,3.6))
        for attack in sorted(set(r['attack'] for r in summaries)):
            data=[r for r in summaries if r['attack']==attack]
            points=defaultdict(list)
            for r in data:
                try:step=int(float(r['step_optimized']))
                except (ValueError,TypeError):continue
                points[step].append(r['test_accuracy_percent'])
            xs=sorted(points)
            ax.plot(xs,[statistics.mean(points[x]) for x in xs],marker='o',label=attack)
        ax.set_xlabel('Author attack optimization step');ax.set_ylabel('Unguarded test accuracy (%)');ax.legend()
        fig.tight_layout();fig.savefig(out/'official_attack_accuracy.png',dpi=170);plt.close(fig)
    print('Aggregated outputs in:',out)


def parser():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    sub=p.add_subparsers(dest='command',required=True)
    for mode in ('reproduce','security','summarize'):
        s=sub.add_parser(mode)
        s.add_argument('--out',default='results/huang2025_comparison')
        if mode!='summarize':
            s.add_argument('--seeds',type=int,nargs='+',default=[42])
            s.add_argument('--sizes',type=int,nargs='+',default=[20])
            s.add_argument('--attacks',nargs='+',choices=['white_box','black_box'],default=['white_box','black_box'])
            s.add_argument('--official-checkout',default='external_attack_benchmark/upstream/unlearning-under-adversary')
        if mode=='reproduce':
            s.add_argument('--clone',action='store_true')
            s.add_argument('--steps',type=int,default=20)
            s.add_argument('--unlearn-epochs',type=int,default=1)
            s.add_argument('--unlearn-lr',type=float,default=.02)
            s.add_argument('--adv-lr',type=float,default=.05)
            s.add_argument('--clip-norm',type=float,default=3.)
            s.add_argument('--unlearn-method',choices=['ga','ga_klr','ga_gdr'],default='ga')
            s.add_argument('--p-size',type=int,default=1)
            s.add_argument('--m',type=int,default=1)
            s.add_argument('--rerun',action='store_true')
            s.add_argument('--fail-fast',action='store_true')
        elif mode=='security':
            s.add_argument('--registry',choices=['synthetic','cifar'],default='synthetic',help='cifar registers real original CIFAR training examples; synthetic is protocol smoke only')
            s.add_argument('--data-root',default='data')
        else:s.add_argument('--no-plots',action='store_true')
    return p

if __name__=='__main__':
    args=parser().parse_args()
    if args.command=='reproduce':reproduce(args)
    elif args.command=='security':security(args)
    else:summarize(args)
