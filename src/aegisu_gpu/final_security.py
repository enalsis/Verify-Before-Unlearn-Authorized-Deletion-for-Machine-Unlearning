"""Final research-candidate *real gateway* challenge suite.

Designed for hostile-request measurement, not for proving an adversarial advantage.
Fixtures contain no real personally identifying data. Each trial uses a fresh DB.
"""
from __future__ import annotations
import copy, csv, json, os, random, statistics, tempfile, time, uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .security import (AegisU, AdmissionError, Keyring, gen_keypair,
                       canonical, digest, verify)


def setup(root, n=32, seed=0):
    root=Path(root);root.mkdir(parents=True, exist_ok=True)
    ak, ap = gen_keypair(); alice, alp=gen_keypair();bob,bp=gen_keypair()
    gw=AegisU(str(root / ('gw_'+uuid.uuid4().hex+'.db')),Keyring(ak,ap))
    gw.register_principal('alice',alp);gw.register_principal('bob',bp)
    for i in range(n):
        gw.register_record('target','v1',f'r{i:07d}',f'fixture:{seed}:{i}'.encode(), 'alice' if i%2==0 else 'bob')
    gw.seal_snapshot('target','v1')
    return gw,alice,bob


def run_challenges(root, trials_per_case=20, seed=42):
    """Actual gateway calls: fresh valid requests, adversarial requests, and corrupted evidence."""
    rng=random.Random(seed); out=[]
    for scenario in ('legitimate','unauthorized_owner','forged_signature','tampered_target',
                     'unknown_training_record','invalid_merkle_path','expired', 'future',
                     'stale_epoch','altered_nonce','altered_model','malformed_proof',
                     'replayed_signed_request','revoked_permission','revoked_after_admit'):
        for k in range(trials_per_case):
            with tempfile.TemporaryDirectory(dir=root) as td:
                gw,a,b=setup(td,16, seed*1000+k)
                rid=f'r{0:07d}'; witness=gw.get_membership_witness('target','v1',rid)
                req=gw.create_request(a,'alice','target','v1',rid,1)
                expected=scenario=='legitimate'
                if scenario=='unauthorized_owner':
                    rid=f'r{1:07d}';witness=gw.get_membership_witness('target','v1',rid)
                    req=gw.create_request(a,'alice','target','v1',rid,1)
                elif scenario=='forged_signature':req=gw.create_request(b,'alice','target','v1',rid,1)
                elif scenario=='tampered_target':req['payload']['record_id']=f'r{2:07d}'
                elif scenario=='unknown_training_record':req=gw.create_request(a,'alice','target','v1','never_in_training',1)
                elif scenario=='invalid_merkle_path':
                    witness=copy.deepcopy(witness);witness['path'][0]['hash']='00'*32
                elif scenario=='expired':req=gw.create_request(a,'alice','target','v1',rid,1,issued_at=int(time.time())-10000)
                elif scenario=='future':req=gw.create_request(a,'alice','target','v1',rid,1,issued_at=int(time.time())+10000)
                elif scenario=='stale_epoch':req=gw.create_request(a,'alice','target','v1',rid,4)
                elif scenario=='altered_nonce':req['payload']['nonce']='changed-after-signature'
                elif scenario=='altered_model':req['payload']['model']='not-the-model'
                elif scenario=='malformed_proof':witness={'entry':{'record_id':rid},'path':[]}
                elif scenario=='revoked_permission':gw.revoke('target','v1',rid,'alice')
                elif scenario=='replayed_signed_request':
                    gw.admit(req,witness)
                elif scenario=='revoked_after_admit':
                    cert=gw.admit(req,witness)
                    gw.revoke('target','v1',rid,'alice')
                start=time.perf_counter();accepted=False
                try:
                    if scenario=='revoked_after_admit':gw.execute(cert)
                    else:gw.admit(req,witness)
                    accepted=True
                except (AdmissionError,ValueError,TypeError,KeyError):pass
                elapsed_ms=(time.perf_counter()-start)*1000
                out.append({'scenario':scenario,'trial':k,'legitimate':int(expected),
                            'accepted':int(accepted),'correct':int(accepted==expected),
                            'latency_ms':round(elapsed_ms,5)})
    return out


def concurrent_consumption(root, workers=24):
    with tempfile.TemporaryDirectory(dir=root) as td:
        gw,a,_=setup(td,16)
        rid='r0000000'; w=gw.get_membership_witness('target','v1',rid)
        r=gw.create_request(a,'alice','target','v1',rid,1)
        cert=gw.admit(r,w)
        def invoke(_):
            try:gw.execute(cert);return True
            except AdmissionError:return False
        with ThreadPoolExecutor(max_workers=workers) as pool:results=list(pool.map(invoke,range(workers)))
        with gw._db() as db:
            executions=db.execute('SELECT COUNT(*) FROM execution_log').fetchone()[0]
        return {'attempts':workers,'succeeded':sum(results),'execution_rows':executions,
                'safe':sum(results)==1 and executions==1}


def concurrent_admission(root, workers=24):
    with tempfile.TemporaryDirectory(dir=root) as td:
        gw,a,_=setup(td,16)
        rid='r0000000';w=gw.get_membership_witness('target','v1',rid)
        r=gw.create_request(a,'alice','target','v1',rid,1)
        def invoke(_):
            try:gw.admit(r,w);return True
            except AdmissionError:return False
        with ThreadPoolExecutor(max_workers=workers) as pool:results=list(pool.map(invoke,range(workers)))
        return {'attempts':workers,'issued':sum(results),'safe':sum(results)==1}


def incomplete_registry(root):
    """Missing sample, invalid witness, stale scope, and dishonest source are separated."""
    with tempfile.TemporaryDirectory(dir=root) as td:
        gw,a,_=setup(td,16)
        rid='r0000000'
        absent=gw.create_request(a,'alice','target','v1','not-registered',1)
        missing=False
        try:gw.admit(absent,gw.get_membership_witness('target','v1',rid))
        except AdmissionError:missing=True
        return {'missing_record_rejected':missing,
                'dishonest_ingestion_detectable':False,
                'explanation':'Membership evidence proves registry inclusion, not truthful model training.'}


def scale_benchmark(root, sizes=(32,128,512,2048), requests=16):
    out=[]
    for n in sizes:
        with tempfile.TemporaryDirectory(dir=root) as td:
            t0=time.perf_counter();gw,a,_=setup(td,n)
            registration_ms=(time.perf_counter()-t0)*1000
            rid='r0000000';t0=time.perf_counter()
            proof=gw.get_membership_witness('target','v1',rid)
            proof_ms=(time.perf_counter()-t0)*1000
            delays=[]
            for i in range(requests):
                req=gw.create_request(a,'alice','target','v1',rid,1)
                t0=time.perf_counter();gw.admit(req,proof)
                delays.append((time.perf_counter()-t0)*1000)
            out.append({'records':n,'requests':requests,'registration_ms':registration_ms,
                        'proof_generation_ms':proof_ms,'proof_steps':len(proof['path']),
                        'admission_mean_ms':statistics.mean(delays),
                        'admission_p95_ms':sorted(delays)[max(0,int(.95*len(delays))-1)]})
    return out


def write_csv(path, rows):
    if not rows:return
    with open(path,'w',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=list(rows[0]));wr.writeheader();wr.writerows(rows)


def run_all(output, attack_trials=20, workers=24, scale_sizes=(32,128,512,2048)):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    tmp=output/'tmp';tmp.mkdir(exist_ok=True)
    cases=run_challenges(tmp,attack_trials)
    concurrency={'consume':concurrent_consumption(tmp,workers),
                 'admit':concurrent_admission(tmp,workers)}
    provenance=incomplete_registry(tmp)
    scaling=scale_benchmark(tmp,scale_sizes)
    write_csv(output/'security_challenges.csv',cases)
    write_csv(output/'scaling.csv',scaling)
    nmal=sum(not c['legitimate'] for c in cases)
    nleg=sum(c['legitimate'] for c in cases)
    false_accept=sum(c['accepted'] for c in cases if not c['legitimate'])
    false_reject=sum(not c['accepted'] for c in cases if c['legitimate'])
    report={'attack_cases':nmal,'legitimate_cases':nleg,'false_acceptances':false_accept,
            'false_rejections':false_reject,'attack_rejection_rate':1-false_accept/nmal,
            'legitimate_acceptance_rate':1-false_reject/nleg,
            'concurrency':concurrency,'provenance':provenance,
            'note':'Scripted cases are not independent, and this is not a cryptographic proof.'}
    (output/'validation.json').write_text(json.dumps(report,indent=2))
    return report
