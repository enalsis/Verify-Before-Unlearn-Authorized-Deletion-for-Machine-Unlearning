import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, AdmissionError

class TestAegisU(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        sk,pk=gen_keypair()
        self.service=AegisU(os.path.join(self.tmp.name,'db.sqlite'),Keyring(sk,pk))
        self.alice,alice_pub=gen_keypair()
        self.bob,bob_pub=gen_keypair()
        self.service.register_principal('alice',alice_pub)
        self.service.register_principal('bob',bob_pub)
        self.service.register_record('m1','v1','x1',b'image_1','alice')
        self.service.register_record('m1','v1','x2',b'image_2','alice')
        self.service.seal_snapshot('m1','v1')

    def tearDown(self): self.tmp.cleanup()
    def req(self, key=None, principal='alice', record_id='x1', epoch=1, **kwargs):
        return self.service.create_request(key or self.alice,principal,'m1','v1',record_id,epoch,**kwargs)
    def witness(self, rid='x1'):
        return self.service.get_membership_witness('m1','v1',rid)
    def assertRejected(self, req, witness=None):
        with self.assertRaises(AdmissionError): self.service.admit(req,witness or self.witness())

    def test_happy_path_and_replay(self):
        req=self.req()
        cert=self.service.admit(req,self.witness())
        self.assertRejected(req)
        self.assertIn('SIMULATED_UNLEARNING_EXECUTED',self.service.execute(cert))
        with self.assertRaises(AdmissionError): self.service.execute(cert)
        self.assertEqual(self.service.metrics()['EXECUTED'],1)

    def test_forged_signature(self):
        self.assertRejected(self.req(key=self.bob))

    def test_valid_signature_wrong_owner(self):
        self.assertRejected(self.req(key=self.bob,principal='bob'))

    def test_tampered_request(self):
        req=self.req()
        req['payload']['record_id']='x2'
        self.assertRejected(req,self.witness('x2'))

    def test_outside_training_snapshot(self):
        self.assertRejected(self.req(record_id='not_in_training'))

    def test_wrong_membership_proof(self):
        self.assertRejected(self.req(),self.witness('x2'))

    def test_stale_epoch(self):
        self.service.revoke('m1','v1','x1','alice')
        self.assertRejected(self.req())

    def test_revocation_after_admission(self):
        cert=self.service.admit(self.req(),self.witness())
        self.service.revoke('m1','v1','x1','alice')
        with self.assertRaises(AdmissionError): self.service.execute(cert)

    def test_forged_certificate(self):
        cert=self.service.admit(self.req(),self.witness())
        cert['payload']['record_id']='x2'
        with self.assertRaises(AdmissionError): self.service.execute(cert)

    def test_sealed_snapshot_cannot_change(self):
        with self.assertRaises(AdmissionError):
            self.service.register_record('m1','v1','x3',b'new','alice')

    def test_concurrent_consumption_only_once(self):
        cert=self.service.admit(self.req(),self.witness())
        successes=[]
        lock=threading.Lock()
        def run():
            try:
                self.service.execute(cert)
                with lock: successes.append(True)
            except AdmissionError: pass
        threads=[threading.Thread(target=run) for _ in range(12)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(len(successes),1)

    def test_concurrent_admission_same_nonce_only_once(self):
        req=self.req()
        successes=[]
        lock=threading.Lock()
        def run():
            try:
                self.service.admit(req,self.witness())
                with lock:successes.append(True)
            except AdmissionError:pass
        threads=[threading.Thread(target=run) for _ in range(10)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(len(successes),1)

if __name__=='__main__':unittest.main()
