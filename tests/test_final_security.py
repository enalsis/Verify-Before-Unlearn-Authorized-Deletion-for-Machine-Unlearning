import tempfile, unittest
from aegisu_gpu.final_security import run_challenges,concurrent_admission,concurrent_consumption,scale_benchmark,incomplete_registry

class FinalSecurityTests(unittest.TestCase):
    def test_attacks(self):
        with tempfile.TemporaryDirectory() as d:
            cases=run_challenges(d,2)
            self.assertEqual(len(cases),30)
            self.assertTrue(all(row['correct'] for row in cases))
    def test_concurrency(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(concurrent_admission(d,10)['safe'])
            self.assertTrue(concurrent_consumption(d,10)['safe'])
    def test_registry(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(incomplete_registry(d)['missing_record_rejected'])
    def test_scale(self):
        with tempfile.TemporaryDirectory() as d:
            rows=scale_benchmark(d,(16,32),2)
            self.assertEqual(len(rows),2)
            self.assertGreater(rows[1]['proof_steps'],rows[0]['proof_steps'])
if __name__=='__main__':unittest.main()

class CrashRecoveryTests(unittest.TestCase):
 def test_crash_after_gate_before_journal_update(self):
  import json
  from pathlib import Path
  from aegisu_gpu.security import AegisU,Keyring,gen_keypair,canonical
  from aegisu_gpu.execution import CheckpointPublisher
  with tempfile.TemporaryDirectory() as td:
   auth,ap=gen_keypair();a,alp=gen_keypair()
   gw=AegisU(str(Path(td)/'gateway.db'),Keyring(auth,ap))
   gw.register_principal('alice',alp)
   gw.register_record('model','v1','id',b'example','alice')
   gw.seal_snapshot('model','v1')
   cert=gw.admit(gw.create_request(a,'alice','model','v1','id',1),gw.get_membership_witness('model','v1','id'))
   pub=CheckpointPublisher(Path(td)/'models',gw)
   artifact=b'valid-checkpoint-placeholder'
   digest=__import__('hashlib').sha256(artifact).hexdigest()
   pub._atomic(pub.root/(digest+'.pt'),artifact)
   job=cert['payload']['job_id']
   pub._atomic(pub.root/(job+'.journal.json'),canonical({'job_id':job,'digest':digest,'phase':'staged','request_hash':cert['payload']['request_hash']}))
   gw.execute(cert) # Simulate crash immediately after this transaction.
   state=pub.submit(cert,artifact)
   self.assertEqual(state['phase'],'published')
   self.assertTrue(pub.verify_active())
   self.assertEqual(gw.metrics()['EXECUTED'],1)
