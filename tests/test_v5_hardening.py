import copy, hashlib, json, tempfile, unittest
from pathlib import Path
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, AdmissionError, canonical
from aegisu_gpu.execution import CheckpointPublisher

class V5Hardening(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        authority, pub=gen_keypair(); self.user, userpub=gen_keypair()
        self.gw=AegisU(str(self.root/'gateway.sqlite'),Keyring(authority,pub))
        self.gw.register_principal('owner',userpub)
        self.gw.register_record('model','v1','rec',b'training record','owner')
        self.gw.seal_snapshot('model','v1')
        self.publisher=CheckpointPublisher(self.root/'artifacts',self.gw)
    def tearDown(self):self.temp.cleanup()
    def cert(self):
        request=self.gw.create_request(self.user,'owner','model','v1','rec',1)
        return self.gw.admit(request,self.gw.get_membership_witness('model','v1','rec'))
    def test_recovery_rejects_forged_certificate_even_when_operation_executed(self):
        cert=self.cert()
        payload=b'checkpoint'
        self.publisher.submit(cert,payload)
        forged=copy.deepcopy(cert);forged['signature']='AA=='
        with self.assertRaises(AdmissionError):self.publisher.submit(forged,payload)
    def test_recovery_rejects_mismatched_journal(self):
        cert=self.cert();payload=b'checkpoint'
        self.publisher.submit(cert,payload)
        job=cert['payload']['job_id'];journal=self.publisher.root/(job+'.journal.json')
        data=json.loads(journal.read_text());data['request_hash']='0'*64
        self.publisher._atomic(journal,canonical(data))
        with self.assertRaises(AdmissionError):self.publisher.submit(cert,payload)
    def test_recovery_rejects_corrupt_artifact(self):
        cert=self.cert();payload=b'checkpoint'
        self.publisher.submit(cert,payload)
        digest=hashlib.sha256(payload).hexdigest()
        (self.publisher.root/(digest+'.pt')).write_bytes(b'corrupt')
        with self.assertRaises(AdmissionError):self.publisher.submit(cert,payload)
    def test_boolean_epoch_rejected(self):
        req=self.gw.create_request(self.user,'owner','model','v1','rec',1)
        req['payload']['epoch']=True
        from aegisu_gpu.security import sign
        req['signature']=sign(self.user,req['payload'])
        with self.assertRaises(AdmissionError):self.gw.admit(req,self.gw.get_membership_witness('model','v1','rec'))
    def test_corrupt_membership_witness_rejected(self):
        req=self.gw.create_request(self.user,'owner','model','v1','rec',1)
        with self.assertRaises(AdmissionError):self.gw.admit(req,{'entry':[],'path':[]})
    def test_revoke_prevents_publication(self):
        cert=self.cert();self.gw.revoke('model','v1','rec','owner')
        with self.assertRaises(AdmissionError):self.publisher.submit(cert,b'checkpoint')
        self.assertFalse(self.publisher.verify_active())

    def test_failing_artifact_validator_blocks_consumption(self):
        from aegisu_gpu.execution import CheckpointPublisher
        strict=CheckpointPublisher(self.root/'strict',self.gw,artifact_validator=lambda cert,model: False)
        cert=self.cert()
        with self.assertRaises(AdmissionError):strict.submit(cert,b'invalid checkpoint')
        self.assertEqual(self.gw.metrics()['ISSUED'],1)
        self.assertEqual(self.gw.metrics()['EXECUTED'],0)
    def test_passing_artifact_validator_allows_publication(self):
        from aegisu_gpu.execution import CheckpointPublisher
        strict=CheckpointPublisher(self.root/'strict',self.gw,artifact_validator=lambda cert,model: model==b'validated')
        cert=self.cert();state=strict.submit(cert,b'validated')
        self.assertEqual(state['phase'],'published')
