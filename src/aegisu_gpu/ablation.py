"""Isolated *read-only predicate ablations*, not an alternate secure gateway.

Ablations use the exact same requests and evidence; no production authorization
check is disabled. The oracle omits ONE gate in each counterfactual variant.
These results isolate checks, not complete transactional security.
"""
from __future__ import annotations
import copy, csv, json, tempfile, time
from pathlib import Path
from .final_security import setup
from .security import verify, verify_inclusion

GATES=('signature','membership','authorization','freshness')

def predicates(gw,request,witness,now=None):
    now=int(time.time()) if now is None else now
    r=request['payload']
    with gw._db() as db:
        pub=db.execute('SELECT public_key FROM principals WHERE principal=?',(r['principal'],)).fetchone()
        sig=bool(pub and verify(pub['public_key'],r,request['signature']))
        snap=db.execute('SELECT root FROM snapshots WHERE model=? AND version=?',(r['model'],r['version'])).fetchone()
        rec=db.execute('SELECT commitment,owner FROM records WHERE model=? AND version=? AND record_id=?',(r['model'],r['version'],r['record_id'])).fetchone()
        ent=witness.get('entry',{})
        mem=bool(snap and rec and ent.get('record_id')==r['record_id'] and
                 ent.get('commitment')==rec['commitment'] and ent.get('owner')==rec['owner'] and
                 verify_inclusion(ent,witness.get('path',[]),snap['root']))
        acl=db.execute('SELECT active,epoch FROM permissions WHERE model=? AND version=? AND record_id=? AND principal=?',(r['model'],r['version'],r['record_id'],r['principal'])).fetchone()
        auth=bool(acl and acl['active'] and acl['epoch']==r['epoch'])
    fresh=bool(isinstance(r['issued_at'],int) and now-300<=r['issued_at']<=now+30)
    return dict(zip(GATES,(sig,mem,auth,fresh)))


def run_ablation(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        gw,a,b=setup(td,16)
        w0=gw.get_membership_witness('target','v1','r0000000')
        w1=gw.get_membership_witness('target','v1','r0000001')
        normal=gw.create_request(a,'alice','target','v1','r0000000',1)
        forged=gw.create_request(b,'alice','target','v1','r0000000',1)
        wrong_owner=gw.create_request(a,'alice','target','v1','r0000001',1)
        expired=gw.create_request(a,'alice','target','v1','r0000000',1,issued_at=int(time.time())-5000)
        corrupted=copy.deepcopy(w0);corrupted['path'][0]['hash']='00'*32
        cases=[('legitimate',normal,w0,1),('forged_signature',forged,w0,0),
               ('wrong_owner',wrong_owner,w1,0),('corrupt_proof',normal,corrupted,0),
               ('expired',expired,w0,0)]
        rows=[]
        for label,req,witness,truth in cases:
            checks=predicates(gw,req,witness)
            for variant in ('full',)+tuple('without_'+g for g in GATES):
                enabled=GATES if variant=='full' else tuple(g for g in GATES if variant!='without_'+g)
                admit=int(all(checks[g] for g in enabled))
                rows.append({'case':label,'legitimate':truth,'variant':variant,
                             'accepted':admit,'correct':int(admit==truth),**{g:int(v) for g,v in checks.items()}})
    with open(output/'ablation.csv','w',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=list(rows[0]));wr.writeheader();wr.writerows(rows)
    summary=[]
    for variant in ('full',)+tuple('without_'+g for g in GATES):
        subset=[r for r in rows if r['variant']==variant];mal=[r for r in subset if not r['legitimate']]
        summary.append({'variant':variant,'false_accept_count':sum(r['accepted'] for r in mal),
                        'attack_cases':len(mal),'legitimate_accepted':sum(r['accepted'] for r in subset if r['legitimate'])})
    with open(output/'ablation_summary.csv','w',newline='') as f:
        wr=csv.DictWriter(f,fieldnames=list(summary[0]));wr.writeheader();wr.writerows(summary)
    return summary
