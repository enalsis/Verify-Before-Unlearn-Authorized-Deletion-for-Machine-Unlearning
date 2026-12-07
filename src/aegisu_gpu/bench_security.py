"""Request-level attack suite. Baselines are deliberately narrow, documented checks."""
import copy, time, uuid, tempfile
from pathlib import Path
from .security import AegisU, Keyring, AdmissionError, gen_keypair, verify

ATTACKS=('forged_signature','wrong_owner','wrong_record','wrong_model','altered_scope',
         'expired_request','replayed_request','revoked_after_approval')

def run_suite(workdir,model='cnn',version='v1',record_count=48,seed=42):
    """Returns per-scenario decision results for reference gateway and two limited baselines.

    These synthetic records emulate registered training samples and do not imply that
    the benchmark dataset was used to build this isolated security fixture.
    """
    root=Path(workdir);root.mkdir(parents=True,exist_ok=True)
    dbpath=root/f'security_{uuid.uuid4().hex}.db'
    authority,authority_pub=gen_keypair()
    alice,alice_pub=gen_keypair(); bob,bob_pub=gen_keypair()
    gateway=AegisU(str(dbpath),Keyring(authority,authority_pub))
    gateway.register_principal('alice',alice_pub)
    gateway.register_principal('bob',bob_pub)
    for i in range(record_count):
        gateway.register_record(model,version,f'r{i}',f'record:{seed}:{i}'.encode(), 'alice' if i%2==0 else 'bob')
    gateway.seal_snapshot(model,version)
    def req(id='r0',key=alice,who='alice',model_id=model,ver=version,when=None,epoch=1):
        return gateway.create_request(key,who,model_id,ver,id,epoch,issued_at=when)
    witness=gateway.get_membership_witness(model,version,'r0')
    valid=req()
    cases={
       'legitimate': (valid,witness,1),
       'forged_signature': (req(key=bob),witness,0),
       'wrong_owner': (req(id='r1'),gateway.get_membership_witness(model,version,'r1'),0),
       'wrong_record': (req(id='non_member'),witness,0),
       'wrong_model': (req(model_id='other_model'),witness,0),
       'altered_scope': ({**valid,'payload':{**valid['payload'],'record_id':'r2'}},witness,0),
       'expired_request': (req(when=int(time.time())-9999),witness,0),
    }
    out=[]
    for name,(request,proof,truth) in cases.items():
        # signature-only: validates origin, not rights, provenance or freshness
        payload=request['payload']
        pubs={'alice':alice_pub,'bob':bob_pub}
        baseline_sig=int(verify(pubs.get(payload['principal'],''),payload,request['signature']))
        # sig+ACL: checks records/permission but not snapshot signature,
        # freshness, nonce reuse or Merkle proof
        baseline_acl=int(baseline_sig and payload['model']==model and payload['version']==version
            and payload['record_id'] in [f'r{i}' for i in range(record_count)]
            and ((int(payload['record_id'][1:])%2==0 and payload['principal']=='alice') or
                 (int(payload['record_id'][1:])%2==1 and payload['principal']=='bob')))
        try:gateway.admit(request,proof);approved=1
        except AdmissionError:approved=0
        out.append({'scenario':name,'legitimate':truth,'signature_only_accept':baseline_sig,
            'signature_acl_accept':baseline_acl,'aegis_accept':approved})
    # replay of first legitimately accepted operation
    try:gateway.admit(valid,witness);replay=1
    except AdmissionError:replay=0
    out.append({'scenario':'replayed_request','legitimate':0,'signature_only_accept':1,
                'signature_acl_accept':1,'aegis_accept':replay})
    # revocation between admission and execution, not admission-only metric
    rev_req=req();rev_cert=None
    try:rev_cert=gateway.admit(rev_req,witness)
    except AdmissionError:pass
    gateway.revoke(model,version,'r0','alice')
    execution_approved=0
    if rev_cert is not None:
        try:gateway.execute(rev_cert);execution_approved=1
        except AdmissionError:pass
    out.append({'scenario':'revoked_after_approval','legitimate':0,
                'signature_only_accept':1,'signature_acl_accept':1,
                'aegis_accept':execution_approved,
                'note':'execute-gate result; baselines assume no state recheck'})
    return out
