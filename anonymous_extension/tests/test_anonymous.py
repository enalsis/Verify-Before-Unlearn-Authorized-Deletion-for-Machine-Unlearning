import copy
import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, sign
from anonymous_extension import AnonymousGateway, PrivateRegistrar, create_private_request, AnonymousAuthorizationError
from anonymous_extension.proof import keypair, prove, verify as verify_pok

@pytest.fixture
def system(tmp_path):
    root, root_pub=gen_keypair()
    alice, alice_pub=gen_keypair()
    bob, bob_pub=gen_keypair()
    registrar_key, registrar_pub=gen_keypair()
    gateway_key, gateway_pub=gen_keypair()
    v6=AegisU(str(tmp_path/'legacy_v6.db'),Keyring(root,root_pub))
    v6.register_principal('alice-private@example.org',alice_pub)
    v6.register_principal('bob-private@example.org',bob_pub)
    v6.register_record('model','v1','record_42_supersecret',b'example','alice-private@example.org')
    v6.seal_snapshot('model','v1')
    gateway=AnonymousGateway(str(tmp_path/'anonymous_gateway.db'),registrar_pub,gateway_key,gateway_pub)
    registrar=PrivateRegistrar(v6,gateway,registrar_key,registrar_pub,str(tmp_path/'identity_registrar.db'))
    def issued(owner='alice-private@example.org',key=alice):
        secret,y=keypair()
        challenge=registrar.begin_issue(owner,'model','v1','record_42_supersecret')
        cred=registrar.finish_issue(owner,challenge,sign(key,challenge),y)
        req,pok=create_private_request(cred,secret)
        return cred,secret,req,pok
    return tmp_path,v6,gateway,registrar,alice,bob,issued

def test_valid_execution(system):
    _,_,gateway,_,_,_,issued=system
    cred,secret,req,pok=issued()
    assert verify_pok(cred,req,pok)
    cert=gateway.admit(cred,req,pok)
    assert gateway.execute(cert).startswith('SIMULATED_')

def test_identity_hidden_from_gateway_transcript_and_storage(system):
    path,_,gateway,_,_,_,issued=system
    cred,secret,req,pok=issued()
    cert=gateway.admit(cred,req,pok)
    text=json.dumps({'credential':cred,'request':req,'pok':pok,'cert':cert})
    storage=(path/'anonymous_gateway.db').read_bytes()
    for term in ('alice-private@example.org','record_42_supersecret','bob-private@example.org'):
        assert term not in text and term.encode() not in storage
    assert b'alice-private@example.org' in (path/'identity_registrar.db').read_bytes()

def test_owner_without_permission_cannot_issue(system):
    _,_,_,reg,alice,bob,_=system
    secret,pub=keypair()
    c=reg.begin_issue('bob-private@example.org','model','v1','record_42_supersecret')
    with pytest.raises(AnonymousAuthorizationError): reg.finish_issue('bob-private@example.org',c,sign(bob,c),pub)

def test_signature_impersonation_cannot_issue(system):
    _,_,_,reg,alice,bob,_=system
    secret,pub=keypair()
    c=reg.begin_issue('alice-private@example.org','model','v1','record_42_supersecret')
    with pytest.raises(AnonymousAuthorizationError): reg.finish_issue('alice-private@example.org',c,sign(bob,c),pub)

def test_duplicate_issuance_challenge_fails(system):
    _,_,_,reg,alice,_,_=system
    secret,pub=keypair()
    c=reg.begin_issue('alice-private@example.org','model','v1','record_42_supersecret')
    reg.finish_issue('alice-private@example.org',c,sign(alice,c),pub)
    with pytest.raises(AnonymousAuthorizationError): reg.finish_issue('alice-private@example.org',c,sign(alice,c),pub)

def test_forged_credential_rejected(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    tampered=copy.deepcopy(cred);tampered['payload']['epoch']=123
    with pytest.raises(AnonymousAuthorizationError):g.admit(tampered,req,pok)

def test_unknown_handle_rejected(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    # Even if signature cryptographically validates, cannot use a separate ledger.
    from aegisu_gpu.security import gen_keypair
    k,pub=gen_keypair()
    alt=AnonymousGateway(str(g.path+'.other'),g.registrar_pub,k,pub)
    with pytest.raises(AnonymousAuthorizationError):alt.admit(cred,req,pok)

def test_invalid_pok_rejected(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    altered=copy.deepcopy(pok);altered['z']='01'
    with pytest.raises(AnonymousAuthorizationError):g.admit(cred,req,altered)

def test_stolen_credential_without_secret_fails(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    other,_=keypair()
    with pytest.raises(ValueError):prove(other,cred,req)

def test_job_and_nonce_binding(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    modified=copy.deepcopy(req);modified['job']='x'*32
    with pytest.raises(AnonymousAuthorizationError):g.admit(cred,modified,pok)

def test_credential_one_use_admission_and_execution(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued()
    cert=g.admit(cred,req,pok)
    with pytest.raises(AnonymousAuthorizationError):g.admit(cred,req,pok)
    g.execute(cert)
    with pytest.raises(AnonymousAuthorizationError):g.execute(cert)

def test_revoked_after_issuance(system):
    _,_,g,reg,_,_,issued=system
    cred,secret,req,pok=issued()
    reg.revoke('alice-private@example.org','model','v1','record_42_supersecret')
    with pytest.raises(AnonymousAuthorizationError):g.admit(cred,req,pok)

def test_revoked_after_admission(system):
    _,_,g,reg,_,_,issued=system
    cred,secret,req,pok=issued();cert=g.admit(cred,req,pok)
    reg.revoke('alice-private@example.org','model','v1','record_42_supersecret')
    with pytest.raises(AnonymousAuthorizationError):g.execute(cert)

def test_parallel_execution_one_winner(system):
    _,_,g,_,_,_,issued=system
    cred,secret,req,pok=issued();cert=g.admit(cred,req,pok)
    def work(_):
        try:g.execute(cert);return True
        except AnonymousAuthorizationError:return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        out=list(pool.map(work,range(8)))
    assert sum(out)==1

def test_multiple_issued_credential_pseudonyms_are_distinct(system):
    _,_,g,_,_,_,issued=system
    a,_,_,_=issued();b,_,_,_=issued()
    for k in ('handle','asset_alias','ephemeral_public'):
        assert a['payload'][k]!=b['payload'][k]

def test_v6_remains_unchanged_and_operable(system):
    _,v6,g,_,alice,_,issued=system
    cred,secret,req,pok=issued()
    cert=g.admit(cred,req,pok);g.execute(cert)
    assert v6.metrics()=={'ISSUED':0,'EXECUTED':0}
    nonce_req=v6.create_request(alice,'alice-private@example.org','model','v1','record_42_supersecret',1)
    proof=v6.get_membership_witness('model','v1','record_42_supersecret')
    legacy_cert=v6.admit(nonce_req,proof)
    assert v6.execute(legacy_cert).startswith('SIMULATED_')
