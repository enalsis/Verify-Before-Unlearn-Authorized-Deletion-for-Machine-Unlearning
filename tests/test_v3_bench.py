import tempfile, unittest
from pathlib import Path
from aegisu_gpu.v3_benchmark import run, one_scenario

class V3BenchmarkTest(unittest.TestCase):
    def test_legitimate_all(self):
        with tempfile.TemporaryDirectory() as d:
            row=one_scenario('legitimate',Path(d));self.assertEqual([row[k] for k in ('B1','B2','B3','B4','AegisU')],[1]*5)
    def test_strong_baselines_replay(self):
        with tempfile.TemporaryDirectory() as d:
            row=one_scenario('replayed_request',Path(d)); self.assertEqual([row[k] for k in ('B3','B4','AegisU')],[0,0,0])
    def test_provenance_distinguishes(self):
        with tempfile.TemporaryDirectory() as d:
            row=one_scenario('corrupt_membership',Path(d));self.assertEqual(row['B3'],1);self.assertEqual(row['B4'],0);self.assertEqual(row['AegisU'],0)
    def test_execution_revoke(self):
        with tempfile.TemporaryDirectory() as d:
            row=one_scenario('revoked_after_approval',Path(d));self.assertEqual([row[k] for k in ('B3','B4','AegisU')],[0,0,0])
    def test_reproducible_report(self):
        with tempfile.TemporaryDirectory() as d:
            rows=run(d,1);self.assertEqual(len(rows),5);self.assertEqual(rows[-1]['false_accept_rate'],0)
