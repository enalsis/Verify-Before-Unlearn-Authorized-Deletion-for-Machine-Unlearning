"""Distributed authorization experiment; research prototype, not production security.

Real V6 B4 and Verify Before Unlearn admission/execution backends.
JWT and macaroon-style test adapters use the SAME B4 admission policy and a
shared, atomic revocation/consumption database. Not upstream products.
"""
from __future__ import annotations
import argparse, base64, csv, hashlib, hmac, json, os, random, sqlite3, statistics, tempfile, time, uuid, multiprocessing, sys
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
from pathlib import Path

from aegisu_gpu.v3_benchmark import build_fixture
from aegisu_gpu.security import (AegisU, Keyring, AdmissionError, canonical,
                                 digest, gen_keypair, sign, verify)
from aegisu_gpu.strong_baselines import StatefulPolicy

METHODS = ('B4','JWT','MacaroonStyle','Verify Before Unlearn')

def url64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')
def unurl64(s): return base64.urlsafe_b64decode(s+'='*((-len(s))%4))

def pct95(xs):
    a=sorted(xs); return a[min(len(a)-1,int(.95*(len(a)-1)))] if a else None

def stat(xs):
    return {'n':len(xs), 'mean_ms':round(statistics.mean(xs),6) if xs else None,
            'median_ms':round(statistics.median(xs),6) if xs else None,
            'p95_ms':round(pct95(xs),6) if xs else None,
            'sd_ms':round(statistics.stdev(xs),6) if len(xs)>1 else 0}

class SignedAdapters:
    """Two credential formats sharing B4 record/owner/provenance admission policy.

    SQLite state is used for global one-use and revocation checks; signatures
    alone do NOT offer those guarantees. These are deliberately *not* claims
    of a fully compliant JWT/OAuth server or a standard Macaroons library.
    """
    def __init__(self, path, b4:StatefulPolicy, signer, pub, secret):
        self.path=b4.path;self.b4=b4;self.signer=signer;self.pub=pub;self.secret=secret
        with self.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS issued (jti TEXT PRIMARY KEY, kind TEXT, token TEXT UNIQUE, b4token TEXT, principal TEXT, record_id TEXT, model TEXT, version TEXT, epoch INT, job TEXT, exp INT, used INT DEFAULT 0)')

    def db(self):
        db=sqlite3.connect(self.path,timeout=30)
        db.execute('PRAGMA busy_timeout=30000')
        return db

    def issue(self, method, req, witness):
        bt=self.b4.admit(req,witness)
        if bt is None:return None
        p=req['payload'];jti=str(uuid.uuid4());job=str(uuid.uuid4())
        claims=dict(jti=jti,sub=p['principal'],record_id=p['record_id'],model=p['model'],version=p['version'],epoch=p['epoch'],job=job,exp=int(time.time())+300,req_hash=digest(canonical(req)))
        if method=='JWT':
            header=url64(canonical({'alg':'EdDSA','typ':'JWT'}));payload=url64(canonical(claims))
            body=f'{header}.{payload}';sig=url64(self.signer.sign(body.encode()))
            tok=body+'.'+sig
        else:
            # HMAC chained caveats, macaroon-style: NOT wire-compatible Macaroons.
            identifier=url64(canonical({'jti':jti,'exp':claims['exp']}))
            caveats=[f'{k}={claims[k]}' for k in ('sub','record_id','model','version','epoch','job','req_hash')]
            mac=hmac.new(self.secret,identifier.encode(),hashlib.sha256).digest()
            for caveat in caveats:mac=hmac.new(mac,caveat.encode(),hashlib.sha256).digest()
            tok=url64(canonical({'id':identifier,'caveats':caveats,'sig':url64(mac)}))
        with self.db() as db:
            db.execute('INSERT INTO issued (jti,kind,token,b4token,principal,record_id,model,version,epoch,job,exp) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                       (jti,method,tok,bt,claims['sub'],claims['record_id'],claims['model'],claims['version'],claims['epoch'],claims['job'],claims['exp']))
            db.commit()
        return tok

    def offline_valid(self, method, token):
        try:
            if method=='JWT':
                a,b,c=token.split('.')
                header=json.loads(unurl64(a));claims=json.loads(unurl64(b))
                if header!={'alg':'EdDSA','typ':'JWT'}:return False
                if not verify_raw(self.pub,(a+'.'+b).encode(),unurl64(c)):return False
                if int(claims['exp'])<int(time.time()):return False
                return True
            obj=json.loads(unurl64(token));identifier=obj['id'];caveats=obj['caveats']
            mac=hmac.new(self.secret,identifier.encode(),hashlib.sha256).digest()
            for caveat in caveats:mac=hmac.new(mac,caveat.encode(),hashlib.sha256).digest()
            return (hmac.compare_digest(url64(mac),obj['sig']) and
                    int(json.loads(unurl64(identifier))['exp'])>=int(time.time()))
        except Exception:return False

    def consume(self, method, token):
        """One SQLite transaction enforces epoch, global single use and B4 state."""
        if not self.offline_valid(method,token):return False
        with self.db() as db:
            try:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT jti,principal,record_id,model,version,epoch,job,exp,used,b4token FROM issued WHERE kind=? AND token=?',(method,token)).fetchone()
                if not row or row[8] or int(time.time())>row[7]:return False
                perm=db.execute('SELECT active,epoch FROM permissions WHERE principal=? AND record_id=?',(row[1],row[2])).fetchone()
                if not perm or not perm[0] or perm[1]!=row[5]:return False
                op=db.execute('SELECT principal,record_id,model,version,epoch,status FROM admitted WHERE request_id=?',(row[9],)).fetchone()
                if (not op or op!=(row[1],row[2],row[3],row[4],row[5],'ISSUED')):return False
                changed=db.execute("UPDATE admitted SET status='EXECUTED' WHERE request_id=? AND status='ISSUED'",(row[9],)).rowcount
                if changed!=1:return False
                changed=db.execute('UPDATE issued SET used=1 WHERE jti=? AND used=0',(row[0],)).rowcount
                if changed!=1:return False
                db.commit();return True
            except (sqlite3.Error,ValueError):
                return False


def verify_raw(pub,data,sig):
    from aegisu_gpu.security import unb64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:Ed25519PublicKey.from_public_bytes(unb64(pub)).verify(sig,data);return True
    except Exception:return False

class Fixture:
    def __init__(self, path):
        self.path=Path(path);self.path.mkdir(parents=True,exist_ok=True)
        self.g,self.bs,(self.alice,self.bob),self.w=build_fixture(self.path)
        self.b4=self.bs['B4']
        key,pub=gen_keypair()
        self.adapters=SignedAdapters(self.path/'credentials.db',self.b4,key,pub,os.urandom(32))
    def req(self):return self.g.create_request(self.alice,'alice','model','v1','r0',1)
    def issue(self,method):
        req=self.req()
        if method=='B4':return self.b4.admit(req,self.w)
        if method=='Verify Before Unlearn':return self.g.admit(req,self.w)
        return self.adapters.issue(method,req,self.w)
    def execute(self,method,token):
        if method=='B4':return bool(self.b4.execute(token))
        if method=='Verify Before Unlearn':
            try:self.g.execute(token);return True
            except (AdmissionError,TypeError,KeyError,ValueError):return False
        return bool(self.adapters.consume(method,token))
    def revoke(self,method):
        if method=='Verify Before Unlearn':self.g.revoke('model','v1','r0','alice')
        else:self.b4.revoke('alice','r0')
    def offline(self,method,token):
        if method=='Verify Before Unlearn':return verify(self.g.keys.authority_public,token['payload'],token['signature'])
        if method in ('JWT','MacaroonStyle'):return self.adapters.offline_valid(method,token)
        return False
    def wrong_job(self,method,token):
        if method=='Verify Before Unlearn':
            tampered=json.loads(json.dumps(token));tampered['payload']['job_id']='different-job';return self.execute(method,tampered)
        if method=='B4':return self.execute(method,token+'-wrong-job')
        if method=='JWT':
            x,y,z=token.split('.');p=json.loads(unurl64(y));p['job']='different-job'
            return self.execute(method,x+'.'+url64(canonical(p))+'.'+z)
        return self.execute(method,token+'modified')

def process_consume(method, token, b4_path, vbu_path, authority_pub, adapter_pub, adapter_secret):
    """Fresh process, independent gateway instance, shared durable policy state."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if method=='Verify Before Unlearn':
        gateway=AegisU(vbu_path,Keyring(Ed25519PrivateKey.generate(),authority_pub))
        try:gateway.execute(token);return True
        except (AdmissionError,ValueError,TypeError,KeyError):return False
    b4=StatefulPolicy(Path(b4_path),4,{}, {},None,None)
    if method=='B4':return bool(b4.execute(token))
    adapter=SignedAdapters(b4_path,b4,Ed25519PrivateKey.generate(),adapter_pub,bytes.fromhex(adapter_secret))
    return adapter.consume(method,token)


def scenario_one(method,scenario,root,seed,repeat,pool=None):
    td=Path(root)/f'{method.replace(" ","_")}_{scenario}_{seed}_{repeat}'
    f=Fixture(td)
    issue_start=time.perf_counter_ns();tok=f.issue(method)
    issue_ms=(time.perf_counter_ns()-issue_start)/1e6
    assert tok is not None
    if scenario=='legitimate':
        t=time.perf_counter_ns();success=f.execute(method,tok)
        return {'accepted':int(success),'remote_queries':int(method=='B4'), 'verify_ms':(time.perf_counter_ns()-t)/1e6,'issue_ms':issue_ms}
    if scenario=='replay':
        first=f.execute(method,tok);second=f.execute(method,tok)
        return {'accepted':int(second),'first_valid':int(first),'issue_ms':issue_ms}
    if scenario=='revoked':
        f.revoke(method);return {'accepted':int(f.execute(method,tok)),'issue_ms':issue_ms}
    if scenario=='wrong_job':return {'accepted':int(f.wrong_job(method,tok)),'issue_ms':issue_ms}
    if scenario=='issuer_down':
        # Issuer process unavailable, but shared policy/state DB remains reachable.
        # This is a fault-injection abstraction; not a real network outage.
        t=time.perf_counter_ns();offline=f.offline(method,tok)
        return {'offline_verify':int(offline),'verify_ms':(time.perf_counter_ns()-t)/1e6,'issue_ms':issue_ms}
    if scenario=='concurrent_replay':
        args=(method,tok,f.b4.path,f.g.db_path,f.g.keys.authority_public,f.adapters.pub,f.adapters.secret.hex())
        if pool is None:
            with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context('spawn')) as ex:
                futures=[ex.submit(process_consume,*args) for _ in range(8)]
                outcomes=[future.result() for future in futures]
        else:
            futures=[pool.submit(process_consume,*args) for _ in range(8)]
            outcomes=[future.result() for future in futures]
        return {'success_count':sum(outcomes),'attempts':8,'issue_ms':issue_ms}
    if scenario=='publication_revocation':
        # Deterministic serial ordering: revoke committed before publish.
        # No GPU publication performed; checks protected authorization event.
        f.revoke(method)
        return {'accepted':int(f.execute(method,tok)),'issue_ms':issue_ms}
    raise ValueError(scenario)

SCENARIOS=('legitimate','replay','revoked','wrong_job','issuer_down','concurrent_replay','publication_revocation')

def run(out,repetitions=10,seed=42):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    rows=[]
    with tempfile.TemporaryDirectory(prefix='vbu_dist_') as root, ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context('spawn')) as pool:
        for i in range(repetitions):
            if i == 0 or (i+1)%10==0 or i+1==repetitions:
                print(f'[distributed-auth] repetition {i+1}/{repetitions}',file=sys.stderr,flush=True)
            order=[(m,s) for m in METHODS for s in SCENARIOS]
            random.Random(seed+i).shuffle(order)
            for method,scenario in order:
                result=scenario_one(method,scenario,root,seed,i,pool)
                rows.append({'repeat':i,'method':method,'scenario':scenario,**result})
    names=['repeat','method','scenario','accepted','first_valid','success_count','attempts','offline_verify','remote_queries','verify_ms','issue_ms']
    with (out/'raw.csv').open('w',newline='') as file:
        w=csv.DictWriter(file,fieldnames=names);w.writeheader();w.writerows(rows)
    summary=[]
    for method in METHODS:
        for scen in SCENARIOS:
            sample=[x for x in rows if x['method']==method and x['scenario']==scen]
            item={'method':method,'scenario':scen,'n':len(sample)}
            for field in ['accepted','success_count','offline_verify']:
                vals=[x[field] for x in sample if field in x]
                if vals:item[field+'_mean']=round(statistics.mean(vals),6)
            for field in ['verify_ms','issue_ms']:
                vals=[x[field] for x in sample if field in x]
                if vals:item.update({field+'_'+k:v for k,v in stat(vals).items()})
            summary.append(item)
    with (out/'summary.csv').open('w',newline='') as file:
        w=csv.DictWriter(file,fieldnames=sorted(set().union(*(x.keys() for x in summary))));w.writeheader();w.writerows(summary)
    (out/'metadata.json').write_text(json.dumps({'seed':seed,'repetitions':repetitions,'methods':METHODS,
        'scenarios':SCENARIOS,'scope':'Local multi-process gateway instances sharing SQLite state; simulated execution, not GPU model publication',
        'implementation':'B4 and VBU use real V6 classes; JWT EdDSA and HMAC chained caveat credentials are research adapters on same B4 policy',
        'limitations':['Independent Python processes on one host; no network or real service outage','No independently deployed gateway process or GPU publication','Shared SQLite offers one-host serializable state, not distributed consensus','MacaroonStyle is not a standards-compliant upstream macaroon library','Authority availability tests only offline cryptographic verification and do not measure actual execution during loss of shared state','VBU cryptographic verify does not imply revocation state checked','VBU simulation logs an execution event rather than unlearning on GPU'],
        'baseline_warning':'Equivalent policy is intended but B4-backed JWT/MacaroonStyle adapters add an extra state store; do not compare admission latencies as pure token-format overhead.'},indent=2))
    return summary

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='results/distributed_authorization');p.add_argument('--repetitions',type=int,default=10);p.add_argument('--seed',type=int,default=42)
    a=p.parse_args();print(json.dumps(run(a.out,a.repetitions,a.seed),indent=2))
if __name__=='__main__':main()
