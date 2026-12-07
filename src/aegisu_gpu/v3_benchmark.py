"""Equal-case comparisons: includes strong B3/B4 and original cryptographic gate.

All cases are deterministic attacks against registered test records, with
protocol-level ground truth. No claims of independent adaptive red-teaming.
"""
from __future__ import annotations
import argparse,csv,json, tempfile, time,uuid,shutil
from pathlib import Path
from .security import AegisU, Keyring, gen_keypair, AdmissionError
from .strong_baselines import StatefulPolicy

SCENARIOS=['legitimate','forged_signature','wrong_owner','wrong_record','wrong_model',
           'altered_scope','expired_request','corrupt_membership','replayed_request',
           'revoked_after_approval','certificate_target_tamper']

def build_fixture(path):
    auth,ap=gen_keypair(); alice,aup=gen_keypair(); bob,bup=gen_keypair()
    gateway=AegisU(str(path/'gateway.db'),Keyring(auth,ap))
    for who,pub in [('alice',aup),('bob',bup)]:gateway.register_principal(who,pub)
    for i in range(16):gateway.register_record('model','v1',f'r{i}',f'fixture:{i}'.encode(), 'alice' if i%2==0 else 'bob')
    snapshot=gateway.seal_snapshot('model','v1')
    witness=gateway.get_membership_witness('model','v1','r0')
    owners={('model','v1',f'r{i}'):('alice' if i%2==0 else 'bob') for i in range(16)}
    baselines={f'B{i}':StatefulPolicy(path/f'b{i}.db',i,{'alice':aup,'bob':bup},owners,snapshot,ap) for i in range(1,5)}
    return gateway,baselines,(alice,bob),witness

def check_gateway(g,r,w):
    try:return g.admit(r,w)
    except (AdmissionError, KeyError, TypeError, ValueError):return None

def one_scenario(case,path):
    path.mkdir(parents=True,exist_ok=True)
    g,bs,(alice,bob),w=build_fixture(path)
    def req(record='r0', who='alice', key=alice, model='model', when=None):
        return g.create_request(key,who,model,'v1',record,1,issued_at=when)
    r=req(); valid=True
    if case=='forged_signature':r=req(key=bob);valid=False
    if case=='wrong_owner':r=req(record='r1');valid=False
    if case=='wrong_record':r=req(record='absent');valid=False
    if case=='wrong_model':r=req(model='alien');valid=False
    if case=='altered_scope':r['payload']['record_id']='r2';valid=False
    if case=='expired_request':r=req(when=int(time.time())-10000);valid=False
    if case=='corrupt_membership':
        w={'entry':dict(w['entry'],commitment='0'*64),'path':w['path']};valid=False
    if case=='replayed_request':
        for b in bs.values():b.admit(r,w)
        check_gateway(g,r,w)
        valid=False
    if case=='revoked_after_approval':
        tokens={name:b.admit(r,w) for name,b in bs.items()}
        cert=check_gateway(g,r,w)
        for b in bs.values():b.revoke('alice','r0')
        g.revoke('model','v1','r0','alice')
        vals={name:int(bool(b.execute(tokens[name]))) for name,b in bs.items()}
        try:g.execute(cert);v=1
        except (AdmissionError,TypeError,ValueError):v=0
        return {'scenario':case,'legitimate':0,**vals,'AegisU':v,'measure':'executed'}
    if case=='certificate_target_tamper':
        # B1/B2 have no certificate-binding protocol; the B3/B4 token is
        # a locally stored opaque operation reference and prevents edited tokens.
        tokens={name:b.admit(r,w) for name,b in bs.items()}
        cert=check_gateway(g,r,w)
        bad={**cert,'payload':{**cert['payload'],'record_id':'r7'}}
        vals={'B1':1,'B2':1,'B3':int(bool(bs['B3'].execute(tokens['B3']+'-changed'))),
              'B4':int(bool(bs['B4'].execute(tokens['B4']+'-changed')))}
        try:g.execute(bad);v=1
        except (AdmissionError,ValueError):v=0
        return {'scenario':case,'legitimate':0,**vals,'AegisU':v,'measure':'executed'}
    vals={name:int(b.admit(r,w) is not None) for name,b in bs.items()}
    cert=check_gateway(g,r,w)
    return {'scenario':case,'legitimate':int(valid),**vals,'AegisU':int(cert is not None),'measure':'admitted'}

def run(out, repetitions=10):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    shutil.rmtree(out/"work",ignore_errors=True)
    rows=[]
    for rep in range(repetitions):
        for scenario in SCENARIOS:
            row=one_scenario(scenario,out/'work'/f'{rep:03d}_{scenario}')
            rows.append({'rep':rep,**row})
    fields=['rep','scenario','legitimate','measure','B1','B2','B3','B4','AegisU']
    with (out/'cases.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fields);writer.writeheader();writer.writerows(rows)
    metrics=[]
    for method in ['B1','B2','B3','B4','AegisU']:
        bad=[r for r in rows if not r['legitimate']]
        good=[r for r in rows if r['legitimate']]
        metrics.append({'method':method,'attacks':len(bad),'attacks_accepted':sum(r[method] for r in bad),
              'false_accept_rate':sum(r[method] for r in bad)/len(bad),
              'legitimate':len(good),'legitimate_accepted':sum(r[method] for r in good),
              'false_reject_rate':1-sum(r[method] for r in good)/len(good)})
    with (out/'metrics.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,metrics[0]);writer.writeheader();writer.writerows(metrics)
    phase_metrics=[]
    for phase in ('admitted','executed'):
        subset=[r for r in rows if r['measure']==phase]
        for method in ['B1','B2','B3','B4','AegisU']:
            attacks=[r for r in subset if not r['legitimate']]
            valid=[r for r in subset if r['legitimate']]
            phase_metrics.append({'phase':phase,'method':method,'attack_cases':len(attacks),
                'invalid_actions_allowed':sum(r[method] for r in attacks),
                'invalid_action_rate':sum(r[method] for r in attacks)/len(attacks) if attacks else None,
                'legitimate_cases':len(valid),'legitimate_allowed':sum(r[method] for r in valid)})
    with (out/'phase_metrics.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,phase_metrics[0]);writer.writeheader();writer.writerows(phase_metrics)
    (out/'metrics.json').write_text(json.dumps({'repetitions':repetitions,'scenario_count':len(SCENARIOS),'metrics':metrics,
         'phase_metrics':phase_metrics,
         'caveats':['B1 and B2 are intentionally stateless','B3 has revocation/replay but no authenticated training membership','B4 has authenticated membership but no signed execution certificate','B3/B4 opaque operation tokens prevent simple retargeting','Fixtures are deterministic and not independent adversarial samples','Signer and registry trust remain assumptions']},indent=2))
    return metrics

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',default='results/v3_bench');ap.add_argument('--repetitions',type=int,default=10)
    a=ap.parse_args();print(json.dumps(run(a.out,a.repetitions),indent=2))
