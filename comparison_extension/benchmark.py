"""Matched original V6 vs anonymous authorization GPU publication comparison.

Run: PYTHONPATH=src:. python -m comparison_extension.benchmark --dataset digits --seeds 42 --max-train 80

Privacy: public CSV/JSON contain no requester identity or raw record ID. This
experiment does not establish cryptographic unlinkability. Trusted DB files
contain identifying information and must not be released.
"""
from __future__ import annotations
import argparse, hashlib, io, json, os, secrets, sqlite3, statistics, time
from pathlib import Path
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, sign, verify, AdmissionError
from aegisu_gpu.data import get_data
from anonymous_extension.issuer import PrivateRegistrar, create_private_request
from anonymous_extension.gateway import AnonymousGateway
from anonymous_extension.proof import keypair
from anonymous_extension.gpu_publication import AnonymousPublisher


def monotonic_ms(): return time.perf_counter_ns()/1e6

class LegacyPublisher:
    """ADDITIVE baseline wrapper: original V6 admission; logical publication
    atomically commits with V6 permission/epoch and single-use checks.
    This adapter is not an existing V6 publication implementation.
    """
    def __init__(self, v6, artifact_dir):
        self.v6=v6; self.artifact_dir=Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True,exist_ok=True)
        with v6._db() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS benchmark_publications (
               job TEXT PRIMARY KEY, digest TEXT NOT NULL, committed_at INTEGER NOT NULL);
               CREATE TABLE IF NOT EXISTS benchmark_active (
               singleton INTEGER PRIMARY KEY CHECK(singleton=1), job TEXT NOT NULL,
               digest TEXT NOT NULL, committed_at INTEGER NOT NULL);''')

    def publish(self, certificate, raw, before_transaction=None):
        if set(certificate) != {'payload','signature'} or not verify(
                self.v6.keys.authority_public,certificate['payload'],certificate['signature']):
            raise AdmissionError('bad V6 certificate')
        p=certificate['payload']; job=p['job_id']
        dg=hashlib.sha256(raw).hexdigest()
        dst=self.artifact_dir/(dg+'.pt')
        # Research-only trusted directory; atomic replacement.
        tmp=self.artifact_dir/('.stage-'+secrets.token_hex(16))
        try:
            with open(tmp,'xb') as f:
                f.write(raw); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,dst)
        finally:
            if tmp.exists():tmp.unlink()
        if before_transaction is not None:before_transaction()
        with self.v6._db() as db:
            db.execute('BEGIN IMMEDIATE')
            op=db.execute('SELECT * FROM operations WHERE job_id=?',(job,)).fetchone()
            if op is None or op['status']!='ISSUED' or json.loads(op['certificate'])!=certificate:
                raise AdmissionError('unknown/consumed certificate')
            au=db.execute('SELECT active,epoch FROM permissions WHERE model=? AND version=? AND record_id=? AND principal=?',
                (op['model'],op['version'],op['record_id'],op['principal'])).fetchone()
            if au is None or not au['active'] or au['epoch']!=op['epoch']:
                raise AdmissionError('revoked permission')
            if db.execute('SELECT 1 FROM benchmark_publications WHERE job=?',(job,)).fetchone():
                raise AdmissionError('duplicate publication')
            n=db.execute("UPDATE operations SET status='EXECUTED' WHERE job_id=? AND status='ISSUED'",(job,)).rowcount
            if n!=1: raise AdmissionError('duplicate execution')
            now=int(time.time())
            db.execute('INSERT INTO execution_log VALUES (?,?,?)',(job,op['record_id'],now))
            db.execute('INSERT INTO benchmark_publications VALUES (?,?,?)',(job,dg,now))
            db.execute('''INSERT INTO benchmark_active VALUES (1,?,?,?)
                ON CONFLICT(singleton) DO UPDATE SET job=excluded.job,digest=excluded.digest,committed_at=excluded.committed_at''',(job,dg,now))
        return {'digest':dg,'published':True}


def train_once(train, val, cfg, sample_id):
    import torch
    from aegisu_gpu.data import ExcludeIds
    from torch.utils.data import Subset
    from aegisu_gpu.training import seed_all,device_config,build_learner,fit,evaluate
    clean=ExcludeIds(train,[sample_id])
    if cfg.max_train:
        clean=Subset(clean,range(min(cfg.max_train,len(clean))))
    seed_all(cfg.seed,deterministic=cfg.deterministic)
    dev=device_config(cfg.device)
    kind='cnn' if cfg.dataset=='digits' else 'resnet18'
    model=build_learner(kind,cfg.channels,cfg.classes,cfg.size,dev,dev.type=='cuda')
    history,seconds=fit(model,clean,val,dev,epochs=cfg.epochs,batch_size=cfg.batch_size,
                        workers=0,lr=cfg.lr,seed=cfg.seed,amp=True,channels_last=True)
    metrics=evaluate(model,val,dev)
    obj={'state_dict':{k:v.detach().cpu() for k,v in model.state_dict().items()},
         'architecture':kind,'classes':cfg.classes,'in_channels':cfg.channels,'image_size':cfg.size}
    stream=io.BytesIO();torch.save(obj,stream)
    return stream.getvalue(),{'training_seconds':seconds,'validation_accuracy':metrics['accuracy'],
        'validation_loss':metrics['loss'],'train_samples':len(clean),'excluded_samples':1,
        'device':str(dev)}


def run_pair(cfg,out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    train,val,_,cl,ch,size=get_data(cfg.dataset,cfg.data_root,cfg.seed,download=cfg.download)
    cfg.classes=cl;cfg.channels=ch;cfg.size=size
    sample_id=int(train[0][2]);record='private-record-'+str(sample_id)
    owner_name='private-owner@example.test';model_id='matched-ml-model';version='v1'
    # Both paths receive identical registry state, but distinct isolated ledgers.
    pair=[]
    for mode in ('original','anonymous'):
        target=out/mode;target.mkdir(exist_ok=True)
        authority,authority_pub=gen_keypair();owner,owner_pub=gen_keypair()
        v6=AegisU(str(target/'trusted_legacy.db'),Keyring(authority,authority_pub))
        v6.register_principal(owner_name,owner_pub)
        v6.register_record(model_id,version,record,b'example-registered-input',owner_name)
        v6.seal_snapshot(model_id,version)
        if mode=='original':
            t=monotonic_ms()
            epoch=v6.get_epoch(model_id,version,record,owner_name)
            request=v6.create_request(owner,owner_name,model_id,version,record,epoch)
            witness=v6.get_membership_witness(model_id,version,record)
            certificate=v6.admit(request,witness)
            admission_ms=monotonic_ms()-t
            issue_ms=0.0
            publisher=LegacyPublisher(v6,target/'private_staged_artifacts')
            credential_bytes=len(json.dumps(certificate).encode())
        else:
            issuer,issuer_pub=gen_keypair();gw_key,gw_pub=gen_keypair()
            gw=AnonymousGateway(str(target/'anonymous_gateway.db'),issuer_pub,gw_key,gw_pub)
            registrar=PrivateRegistrar(v6,gw,issuer,issuer_pub,str(target/'trusted_identity.db'))
            s,ephemeral_pub=keypair()
            t=monotonic_ms()
            challenge=registrar.begin_issue(owner_name,model_id,version,record)
            cred=registrar.finish_issue(owner_name,challenge,sign(owner,challenge),ephemeral_pub,ttl=3600)
            issue_ms=monotonic_ms()-t
            t=monotonic_ms()
            request,pok=create_private_request(cred,s)
            certificate=gw.admit(cred,request,pok)
            admission_ms=monotonic_ms()-t
            publisher=AnonymousPublisher(gw,target/'private_staged_artifacts')
            credential_bytes=len(json.dumps(cred).encode())+len(json.dumps(pok).encode())
        # Both invoke EXACTLY the same retraining helper/configuration, independent RNG reset.
        raw,train_metrics=train_once(train,val,cfg,sample_id)
        t=monotonic_ms();result=publisher.publish(certificate,raw)
        publication_ms=monotonic_ms()-t
        if not result['published']:raise RuntimeError('publication not committed')
        # Check no identifier leak into worker-facing anonymous authorization state.
        public_db=target/('anonymous_gateway.db' if mode=='anonymous' else 'trusted_legacy.db')
        scan=public_db.read_bytes()
        literal_identity=owner_name.encode() in scan
        literal_record=record.encode() in scan
        if mode=='anonymous' and (literal_identity or literal_record):
            raise AssertionError('identity leaked to anonymous gateway SQLite file')
        row={'seed':cfg.seed,'mode':mode,'dataset':cfg.dataset,'epochs':cfg.epochs,
             'batch_size':cfg.batch_size,'max_train':cfg.max_train,'device':train_metrics['device'],
             'issuance_ms':round(issue_ms,4),'admission_ms':round(admission_ms,4),
             'authorization_ms':round(issue_ms+admission_ms,4),
             'publication_ms':round(publication_ms,4),
             'credential_bytes':credential_bytes,
             'gateway_contains_identity_literal':literal_identity,
             'gateway_contains_record_literal':literal_record,
             'digest_verified':hashlib.sha256(raw).hexdigest()==result['digest'],
             'published':True,**train_metrics}
        pair.append(row)
        print(f"seed={cfg.seed} mode={mode} train={row['training_seconds']:.3f}s "
              f"auth={row['authorization_ms']:.3f}ms publish={row['publication_ms']:.3f}ms "
              f"accuracy={row['validation_accuracy']:.4f}",flush=True)
    return pair


def write_results(rows,out,config):
    import csv
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    with (out/'paired_raw.csv').open('w',newline='') as fp:
        writer=csv.DictWriter(fp,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    by={mode:[r for r in rows if r['mode']==mode] for mode in ('original','anonymous')}
    fields=('issuance_ms','admission_ms','authorization_ms','publication_ms','training_seconds',
            'validation_accuracy','validation_loss','credential_bytes')
    summary={'config':config,'n_seeds':len(by['original']),'metrics':{},
             'notes':['Logical local SQLite publication; not independently deployed services.',
             'Original baseline publication adapter is NEW; original V6 code remains unmodified.',
             'Privacy measures literal identifier exposure in DB; no unlinkability proof.',
             'Authorization stages not identical; comparisons are end-to-end experimental paths.',
             'Deterministic mode can reduce throughput; GPU kernels may still vary by platform.',
             'Trusted DBs and staged checkpoints are not for public release.']}
    for key in fields:
        a=[r[key] for r in by['original']];b=[r[key] for r in by['anonymous']]
        delta=[y-x for x,y in zip(a,b)]
        summary['metrics'][key]={'original_mean':statistics.mean(a),'anonymous_mean':statistics.mean(b),
                                  'paired_difference_mean':statistics.mean(delta),
                                  'paired_difference_sd':statistics.stdev(delta) if len(delta)>1 else None}
    summary['accuracy_abs_difference_max']=max(abs(x['validation_accuracy']-y['validation_accuracy'])
                                               for x,y in zip(by['original'],by['anonymous']))
    summary['all_published']=all(r['published'] for r in rows)
    summary['anonymous_gateway_identity_literal_exposure']=sum(r['gateway_contains_identity_literal'] for r in by['anonymous'])
    (out/'paired_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--dataset',choices=['digits','mnist','fashion_mnist','cifar10','cifar100'],default='digits')
    p.add_argument('--data-root',default='data');p.add_argument('--download',action='store_true')
    p.add_argument('--device',choices=['auto','cpu','cuda'],default='auto')
    p.add_argument('--epochs',type=int,default=1);p.add_argument('--batch-size',type=int,default=128)
    p.add_argument('--max-train',type=int,default=0)
    p.add_argument('--seeds',type=int,nargs='+',default=[42,43,44,45,46])
    p.add_argument('--lr',type=float,default=.001)
    p.add_argument('--deterministic',action='store_true')
    p.add_argument('--out',default='results/matched_anonymous_comparison')
    args=p.parse_args()
    if args.epochs<1 or args.batch_size<1: p.error('epochs and batch-size must be positive')
    rows=[]
    for seed in args.seeds:
        from copy import copy
        cfg=copy(args);cfg.seed=seed
        target=Path(args.out)/('seed_'+str(seed))
        if target.exists() and any(target.iterdir()):
            p.error(f'{target} already contains files; select new --out or clean it first')
        rows+=run_pair(cfg,target)
        write_results(rows,args.out,vars(args))
    summary=write_results(rows,args.out,vars(args))
    print(json.dumps({'seeds':summary['n_seeds'],'all_published':summary['all_published'],
                      'max_accuracy_difference':summary['accuracy_abs_difference_max']},indent=2))
    print('PUBLIC SHARING: paired_raw.csv and paired_summary.json ONLY. Never share seed_* directories.')

if __name__=='__main__':main()
