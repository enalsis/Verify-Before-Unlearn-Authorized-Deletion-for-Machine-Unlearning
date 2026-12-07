"""Run: PYTHONPATH=src:. python -m privacy_extension.demo"""
import json, os, tempfile
from pathlib import Path
from aegisu_gpu.security import AegisU, Keyring, gen_keypair
from .relay import PrivacyRelay

def main():
    with tempfile.TemporaryDirectory() as td:
        authority_private, authority_public=gen_keypair()
        user_private, user_public=gen_keypair()
        relay_private, relay_public=gen_keypair()
        gateway=AegisU(str(Path(td)/'original_v6.db'),Keyring(authority_private,authority_public))
        gateway.register_principal('alice@example.org',user_public)
        gateway.register_record('demo-model','v1','patient_record_42',b'example private sample','alice@example.org')
        gateway.seal_snapshot('demo-model','v1')
        relay=PrivacyRelay(gateway,str(Path(td)/'privacy_relay.db'),os.urandom(32),relay_private,relay_public)
        request=gateway.create_request(user_private,'alice@example.org','demo-model','v1','patient_record_42',1)
        witness=gateway.get_membership_witness('demo-model','v1','patient_record_42')
        anonymous=relay.issue(request,witness)
        print('GPU worker sees ONLY this public credential:')
        print(json.dumps(anonymous,indent=2))
        print('Worker cryptographic check:',PrivacyRelay.verify_worker(anonymous,relay_public))
        print('Trusted relay consumption:',relay.consume(anonymous))
        print('Note: original trusted gateway still retains requester identity.')

if __name__=='__main__':main()
