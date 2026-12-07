import tempfile, unittest
from pathlib import Path
import numpy as np
from aegisu_gpu.advanced import shard_indices,mia_auc,run_sharded_unlearning
from aegisu_gpu.adaptive import benchmark
from aegisu_gpu.data import get_data
from aegisu_gpu.training import build_learner,device_config
from aegisu_gpu.security import AegisU,Keyring,gen_keypair,AdmissionError
from aegisu_gpu.execution import CheckpointPublisher

class AdvancedTests(unittest.TestCase):
    def test_shard_partition(self):
        x=shard_indices(list(range(21)),4,42)
        self.assertEqual(sorted(sum(x,[])),list(range(21)))
        self.assertEqual(x,shard_indices(list(range(21)),4,42))
    def test_attack_mutations(self):
        with tempfile.TemporaryDirectory() as td:
            rows=benchmark(td,42,50)
            self.assertEqual(sum(not r['correct'] for r in rows),0)
            self.assertEqual(sum(r['accepted'] for r in rows if not r['expected_legitimate']),0)
    def test_sisa_and_mia(self):
        with tempfile.TemporaryDirectory() as td:
            train,val,test,nc,ch,sz=get_data('digits',td,42)
            from torch.utils.data import Subset
            tr=Subset(train,list(range(60)));v=Subset(val,list(range(40)))
            dev=device_config('cpu')
            a,b,m=run_sharded_unlearning(tr,[int(tr[0][2])],v,dev,'cnn',ch,nc,sz,42,1,.001,32,0,shards=2,amp=False)
            self.assertEqual(m['affected_shards'],1)
            r=mia_auc(b,Subset(tr,list(range(10))),Subset(test,list(range(10))),dev,max_examples=10)
            self.assertGreaterEqual(r['mia_auc'],0.0)
            self.assertLessEqual(r['mia_auc'],1.0)
    def test_checkpoint_publication_and_single_use(self):
        with tempfile.TemporaryDirectory() as td:
            priv,pub=gen_keypair();alice,alicepub=gen_keypair()
            g=AegisU(str(Path(td)/'db.sqlite'),Keyring(priv,pub))
            g.register_principal('alice',alicepub)
            g.register_record('M','v1','id1',b'sample','alice')
            g.seal_snapshot('M','v1')
            req=g.create_request(alice,'alice','M','v1','id1',1)
            cert=g.admit(req,g.get_membership_witness('M','v1','id1'))
            publisher=CheckpointPublisher(Path(td)/'models',g)
            state=publisher.submit(cert,b'model-artifact-bytes')
            self.assertEqual(state['phase'],'published')
            self.assertTrue(publisher.verify_active())
            self.assertEqual(publisher.submit(cert,b'model-artifact-bytes'),state)
            with self.assertRaises(AdmissionError):
                publisher.submit(cert,b'different-artifact')

if __name__=='__main__':unittest.main()
