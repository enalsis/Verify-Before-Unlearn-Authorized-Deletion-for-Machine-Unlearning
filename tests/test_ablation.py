import tempfile,unittest
from aegisu_gpu.ablation import run_ablation
class AblationTests(unittest.TestCase):
 def test_ablation_isolates_gates(self):
  with tempfile.TemporaryDirectory() as d:
   x={r['variant']:r for r in run_ablation(d)}
   self.assertEqual(x['full']['false_accept_count'],0)
   for gate in ('signature','membership','authorization','freshness'):
    self.assertEqual(x['without_'+gate]['false_accept_count'],1)
if __name__=='__main__': unittest.main()
