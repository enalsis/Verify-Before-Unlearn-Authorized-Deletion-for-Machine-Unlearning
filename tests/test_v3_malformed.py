import unittest
from aegisu_gpu.security import verify, gen_keypair, sign
class MalformedInputTests(unittest.TestCase):
    def test_invalid_base64_does_not_crash(self):
        key,pub=gen_keypair();self.assertFalse(verify(pub,{'x':1},'%%%'))
    def test_valid_signature(self):
        key,pub=gen_keypair();obj={'purpose':'unlearning','nonce':'n1'}
        self.assertTrue(verify(pub,obj,sign(key,obj)))
    def test_modified_signature(self):
        key,pub=gen_keypair();obj={'purpose':'unlearning'}
        self.assertFalse(verify(pub,{'purpose':'another'},sign(key,obj)))
