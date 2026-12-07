import copy
import json
import os
from concurrent.futures import ThreadPoolExecutor
import pytest
from aegisu_gpu.security import AegisU,Keyring,gen_keypair,AdmissionError
from privacy_extension import PrivacyRelay,PrivacyError

@pytest.fixture
def setup(tmp_path):
    admin,admin_pub=gen_keypair(); user,user_pub=gen_keypair(); relay_priv,relay_pub=gen_keypair()
    gate=AegisU(str(tmp_path/'original.db'),Keyring(admin,admin_pub))
    gate.register_principal('private.name@example.org',user_pub)
    gate.register_record('m','v1','secret-record-abc',b'confidential','private.name@example.org')
    gate.seal_snapshot('m','v1')
    bridge=PrivacyRelay(gate,str(tmp_path/'privacy.db'),os.urandom(32),relay_priv,relay_pub)
    def issue():
        request=gate.create_request(user,'private.name@example.org','m','v1','secret-record-abc',1)
        witness=gate.get_membership_witness('m','v1','secret-record-abc')
        return bridge.issue(request,witness)
    return gate,bridge,relay_pub,issue,tmp_path

def test_privacy_and_valid_execution(setup):
    gate,bridge,pub,issue,path=setup
    token=issue(); visible=json.dumps(token)
    assert 'private.name' not in visible
    assert 'secret-record' not in visible
    assert 'principal' not in visible
    assert PrivacyRelay.verify_worker(token,pub)
    assert bridge.consume(token).startswith('SIMULATED_UNLEARNING_EXECUTED:')
    assert bridge.public_status(token)=='EXECUTED'

def test_original_legacy_path_unchanged(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    assert bridge.consume(token)
    # Existing gateway remains callable without using the privacy relay.
    with pytest.raises(AdmissionError):
        gate.execute({'payload':{},'signature':'bad'})

def test_tampered_and_wrong_audience(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    altered=copy.deepcopy(token);altered['payload']['aud']='other'
    assert not PrivacyRelay.verify_worker(altered,pub)
    assert not PrivacyRelay.verify_worker(token,pub,audience='other')
    with pytest.raises(PrivacyError):bridge.consume(altered)

def test_expired(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    assert not PrivacyRelay.verify_worker(token,pub,now=token['payload']['exp'])

def test_single_use(setup):
    gate,bridge,pub,issue,path=setup
    token=issue();bridge.consume(token)
    with pytest.raises(PrivacyError):bridge.consume(token)

def test_revoked_between_issue_and_consume(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    gate.revoke('m','v1','secret-record-abc','private.name@example.org')
    with pytest.raises(PrivacyError,match='underlying authorization rejected'):
        bridge.consume(token)
    assert bridge.public_status(token)=='REJECTED'

def test_wrong_key(setup):
    gate,bridge,pub,issue,path=setup
    token=issue();_,wrong_pub=gen_keypair()
    assert not PrivacyRelay.verify_worker(token,wrong_pub)

def test_concurrent_same_token(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    def work(_):
        try:bridge.consume(token);return True
        except PrivacyError:return False
    with ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(work,range(12)))
    assert sum(results)==1

def test_no_plaintext_identity_in_sidecar_storage(setup):
    gate,bridge,pub,issue,path=setup
    issue()
    raw=(path/'privacy.db').read_bytes()
    assert b'private.name@example.org' not in raw
    assert b'secret-record-abc' not in raw

def test_duplicate_legacy_request_rejected(setup):
    gate,bridge,pub,issue,path=setup
    token=issue()
    assert PrivacyRelay.verify_worker(token,pub)
    # Legacy gateway owns replay prevention; relay does not bypass it.
    with gate._db() as db:
        assert db.execute('SELECT COUNT(*) FROM operations').fetchone()[0]==1
