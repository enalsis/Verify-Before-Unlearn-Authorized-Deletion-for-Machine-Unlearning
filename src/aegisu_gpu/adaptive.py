"""Adversarial request mutation benchmark with fresh, non-reused fixtures.

Includes replay, tampering, confused-deputy requests, stale epochs, invalid
membership, impersonation, and mutation-based fuzzing. A stress test, not
proof of resistance to all adaptive adversaries.
"""
from __future__ import annotations
import copy, random, time, uuid
from pathlib import Path
from .security import AegisU,Keyring,AdmissionError,gen_keypair


def benchmark(workdir,seed=42,mutations=100):
    workdir=Path(workdir);workdir.mkdir(parents=True,exist_ok=True)
    authority,authority_pub=gen_keypair();a,ap=gen_keypair();b,bp=gen_keypair()
    gw=AegisU(str(workdir/f'adaptive_{uuid.uuid4().hex}.db'),Keyring(authority,authority_pub))
    gw.register_principal('alice',ap);gw.register_principal('bob',bp)
    for i in range(8):gw.register_record('model','v1',f'item{i}',f'sample{i}'.encode(),'alice' if i%2==0 else 'bob')
    gw.seal_snapshot('model','v1')
    witness=gw.get_membership_witness('model','v1','item0')
    rng=random.Random(seed)
    legitimate=gw.create_request(a,'alice','model','v1','item0',1)
    cases=[]
    def check(case,request,proof,expected):
        try:gw.admit(request,proof);accepted=True
        except (AdmissionError,ValueError,TypeError,KeyError):accepted=False
        cases.append({'scenario':case,'expected_legitimate':int(expected),'accepted':int(accepted),
                      'correct':int(accepted==expected)})
    check('legitimate',legitimate,witness,True)
    for k in range(mutations):
        req=copy.deepcopy(legitimate);proof=copy.deepcopy(witness)
        tactic=k%10
        if tactic==0:req['payload']['record_id']=f'item{rng.choice([1,2,3,5,7])}'
        elif tactic==1:req['payload']['model']='other'
        elif tactic==2:req['payload']['principal']='bob'
        elif tactic==3:req['payload']['version']='v2'
        elif tactic==4:req['payload']['epoch']=rng.randint(2,100)
        elif tactic==5:req['payload']['issued_at']=int(time.time())-100000
        elif tactic==6:req['payload']['nonce']='attacker-'+str(k)
        elif tactic==7:req['signature']='invalid-signature'
        elif tactic==8:proof['entry']['commitment']='0'*64
        else:proof['path'][0]['hash']='0'*64
        check(f'mutation_{tactic}',req,proof,False)
    # replay of a valid, accepted signed request
    check('replay',legitimate,witness,False)
    # correct signature but unauthorized deletion request
    check('wrong_owner_with_valid_signature',gw.create_request(a,'alice','model','v1','item1',1),
          gw.get_membership_witness('model','v1','item1'),False)
    # request accepted then permission revoked prior to consumption
    r=gw.create_request(a,'alice','model','v1','item2',1)
    c=gw.admit(r,gw.get_membership_witness('model','v1','item2'))
    gw.revoke('model','v1','item2','alice')
    try:gw.execute(c);revocation_passed=False
    except AdmissionError:revocation_passed=True
    cases.append({'scenario':'revocation_at_execution','expected_legitimate':0,
                  'accepted':int(not revocation_passed),'correct':int(revocation_passed)})
    return cases
