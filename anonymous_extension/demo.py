"""Run PYTHONPATH=src:. python -m anonymous_extension.demo"""
import json,tempfile
from pathlib import Path
from aegisu_gpu.security import AegisU,Keyring,gen_keypair
from . import AnonymousGateway,PrivateRegistrar,create_private_request
from .proof import keypair
from aegisu_gpu.security import sign

def main():
  with tempfile.TemporaryDirectory() as temp:
    p=Path(temp)
    authority,auth_pub=gen_keypair();user,user_pub=gen_keypair()
    registrar_key,registrar_pub=gen_keypair();anon_key,anon_pub=gen_keypair()
    v6=AegisU(str(p/'legacy.db'),Keyring(authority,auth_pub))
    v6.register_principal('alice@example.org',user_pub)
    v6.register_record('private-model','v1','private-record',b'private-data','alice@example.org')
    v6.seal_snapshot('private-model','v1')
    gateway=AnonymousGateway(str(p/'anonymous_gateway.db'),registrar_pub,anon_key,anon_pub)
    issuer=PrivateRegistrar(v6,gateway,registrar_key,registrar_pub,str(p/'trusted_registrar.db'))
    secret,ephem_pub=keypair()
    challenge=issuer.begin_issue('alice@example.org','private-model','v1','private-record')
    cred=issuer.finish_issue('alice@example.org',challenge,sign(user,challenge),ephem_pub)
    request,proof=create_private_request(cred,secret)
    print('Anonymous gateway sees:')
    print(json.dumps({'credential':cred,'request':request,'proof':proof},indent=2)[:900]+'...')
    cert=gateway.admit(cred,request,proof)
    print('Proof accepted; simulated execution:',gateway.execute(cert))
    raw=(p/'anonymous_gateway.db').read_bytes()
    assert b'alice@example.org' not in raw and b'private-record' not in raw
    print('No literal owner identity/record id in anonymous gateway database.')
    print('Original V6 system remains unchanged and callable independently.')
if __name__=='__main__':main()
