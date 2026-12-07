import tempfile
import unittest
from pathlib import Path
from aegisu_gpu.security import AegisU,Keyring,gen_keypair,sign,AdmissionError
from comparison_extension.benchmark import LegacyPublisher,run_pair,write_results
from argparse import Namespace

class ComparisonTests(unittest.TestCase):
 def test_legacy_publication_replay_and_revocation(self):
  for revoke in (False,True):
   with self.subTest(revoke=revoke), tempfile.TemporaryDirectory() as t:
    auth,pub=gen_keypair();owner,ownerpub=gen_keypair()
    v=AegisU(str(Path(t)/'legacy.db'),Keyring(auth,pub));v.register_principal('owner',ownerpub)
    v.register_record('model','v1','rec',b'x','owner');v.seal_snapshot('model','v1')
    req=v.create_request(owner,'owner','model','v1','rec',v.get_epoch('model','v1','rec','owner'))
    cert=v.admit(req,v.get_membership_witness('model','v1','rec'))
    publisher=LegacyPublisher(v,Path(t)/'stage')
    if revoke:
     v.revoke('model','v1','rec','owner')
     with self.assertRaises(AdmissionError):publisher.publish(cert,b'checkpoint')
    else:
     self.assertTrue(publisher.publish(cert,b'checkpoint')['published'])
     with self.assertRaises(AdmissionError):publisher.publish(cert,b'checkpoint')
 def test_legacy_revocation_race(self):
  with tempfile.TemporaryDirectory() as t:
   auth,pub=gen_keypair();owner,ownerpub=gen_keypair()
   v=AegisU(str(Path(t)/'legacy.db'),Keyring(auth,pub));v.register_principal('owner',ownerpub)
   v.register_record('m','v','r',b'x','owner');v.seal_snapshot('m','v')
   req=v.create_request(owner,'owner','m','v','r',v.get_epoch('m','v','r','owner'))
   cert=v.admit(req,v.get_membership_witness('m','v','r'))
   publisher=LegacyPublisher(v,Path(t)/'stage')
   with self.assertRaises(AdmissionError):
    publisher.publish(cert,b'cp',before_transaction=lambda:v.revoke('m','v','r','owner'))
 def test_pair_digits_cpu(self):
  with tempfile.TemporaryDirectory() as t:
   cfg=Namespace(dataset='digits',data_root='data',seed=42,download=False,device='cpu',
     epochs=1,batch_size=16,max_train=40,lr=.001,deterministic=True)
   rows=run_pair(cfg,Path(t)/'seed42')
   self.assertEqual(len(rows),2)
   self.assertTrue(all(r['published'] for r in rows))
   self.assertFalse(rows[1]['gateway_contains_identity_literal'])
   self.assertFalse(rows[1]['gateway_contains_record_literal'])
   summary=write_results(rows,Path(t)/'public',{'dataset':'digits'})
   self.assertEqual(summary['anonymous_gateway_identity_literal_exposure'],0)
   self.assertEqual(summary['n_seeds'],1)
if __name__=='__main__':unittest.main()
