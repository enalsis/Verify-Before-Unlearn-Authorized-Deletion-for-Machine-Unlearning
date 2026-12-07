"""Tests for identity-free GPU-stage / atomic publication integration."""
import concurrent.futures
import copy
import io
import json
import threading
import pytest
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, sign
from anonymous_extension import AnonymousGateway, PrivateRegistrar, create_private_request
from anonymous_extension.proof import keypair
from anonymous_extension.gpu_publication import AnonymousPublisher, AnonymousPublicationError, PrivateGPUCoordinator

@pytest.fixture
def env(tmp_path):
    admin,admin_pub=gen_keypair();user,user_pub=gen_keypair()
    issuer_key,issuer_pub=gen_keypair();gate_key,gate_pub=gen_keypair()
    old=AegisU(str(tmp_path/'v6.db'),Keyring(admin,admin_pub))
    name='private-user@example.test';rec='sensitive-owner-record'
    old.register_principal(name,user_pub)
    old.register_record('model','v1',rec,b'data',name)
    old.seal_snapshot('model','v1')
    gateway=AnonymousGateway(str(tmp_path/'anon.db'),issuer_pub,gate_key,gate_pub)
    registrar=PrivateRegistrar(old,gateway,issuer_key,issuer_pub,str(tmp_path/'private.db'))
    publisher=AnonymousPublisher(gateway,tmp_path/'staging')
    def issue():
        s,pub=keypair();challenge=registrar.begin_issue(name,'model','v1',rec)
        cred=registrar.finish_issue(name,challenge,sign(user,challenge),pub,ttl=600)
        req,pok=create_private_request(cred,s)
        cert=gateway.admit(cred,req,pok)
        return cert
    return tmp_path, old,gateway,registrar,publisher,issue,name,rec

def test_logical_publish_real_bytes(env):
    path,old,g,reg,pub,issue,name,rec=env
    cert=issue();out=pub.publish(cert,b'test-torch-checkpoint')
    assert pub.get_active()['checkpoint']==b'test-torch-checkpoint'
    assert out['published']
    with pytest.raises(Exception): g.execute(cert)
    for file in (path/'anon.db',path/'staging'/(out['digest']+'.pt')):
        assert name.encode() not in file.read_bytes()
        assert rec.encode() not in file.read_bytes()

def test_replay_cannot_publish_twice(env):
    _,_,_,_,pub,issue,_,_=env
    cert=issue();pub.publish(cert,b'one')
    with pytest.raises(AnonymousPublicationError):pub.publish(cert,b'two')
    assert pub.get_active()['checkpoint']==b'one'

def test_revocation_before_publication_blocks(env):
    path,_,_,reg,pub,issue,name,rec=env
    cert=issue()
    reg.revoke(name,'model','v1',rec)
    with pytest.raises(AnonymousPublicationError):pub.publish(cert,b'new')
    assert pub.get_active() is None

def test_revocation_at_staging_boundary_blocks(env):
    _,_,_,reg,pub,issue,name,rec=env
    cert=issue()
    with pytest.raises(AnonymousPublicationError):
        pub.publish(cert,b'checkpoint',before_transaction=lambda:reg.revoke(name,'model','v1',rec))
    assert pub.get_active() is None

def test_wrong_signature_rejected(env):
    _,_,_,_,pub,issue,_,_=env
    cert=copy.deepcopy(issue())
    cert['payload']['job']='f'*32
    with pytest.raises(AnonymousPublicationError):pub.publish(cert,b'x')
    assert pub.get_active() is None

def test_two_workers_single_winner(env):
    _,_,_,_,pub,issue,_,_=env
    cert=issue()
    def task(_):
        try:pub.publish(cert,b'checkpoint');return True
        except AnonymousPublicationError:return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(task,range(8)))
    assert sum(results)==1

def test_old_gateway_preserved(env):
    _,old,g,reg,pub,issue,name,rec=env
    assert old.metrics()=={'ISSUED':0,'EXECUTED':0}
    pub.publish(issue(),b'checkpoint')
    assert old.metrics()=={'ISSUED':0,'EXECUTED':0}

def test_missing_mapping_fails_closed(env):
    _,_,_,reg,pub,issue,_,_=env
    coordinator=PrivateGPUCoordinator(reg,pub)
    with pytest.raises(AnonymousPublicationError):
        coordinator.run_exact_retraining(issue(),None,None,{})

def test_real_pytorch_training_publishes(env):
    pytest.importorskip('torch')
    from aegisu_gpu.data import get_data
    path,_,_,reg,pub,issue,name,rec=env
    train,val,test,classes,ch,size=get_data('digits','data',seed=42)
    sample=int(train[0][2]); coordinator=PrivateGPUCoordinator(reg,pub)
    result=coordinator.run_exact_retraining(issue(),train,val,
         {('model','v1',rec):sample},model_kind='cnn',in_channels=ch,classes=classes,
         image_size=size,epochs=1,batch_size=256,workers=0,max_train=32,device='cpu')
    assert result['published'] and result['device']=='cpu'
    assert result['excluded_samples']==1
    assert pub.get_active() is not None
