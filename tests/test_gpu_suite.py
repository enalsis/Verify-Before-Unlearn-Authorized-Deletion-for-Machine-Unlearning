import json, tempfile, unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from aegisu_gpu.data import get_data,ExcludeIds
from aegisu_gpu.training import seed_all,device_config,build_learner,fit,evaluate
from aegisu_gpu.bench_security import run_suite
from aegisu_gpu.metrics import attack_statistics
from aegisu_gpu.registry_bridge import register_training_samples,admit_and_consume
from aegisu_gpu.experiment import main

class GPUSuiteTests(unittest.TestCase):
    def test_digits_splits_and_stable_ids(self):
        a,b,c,n,ch,size=get_data('digits','data',seed=42)
        self.assertEqual((n,ch,size),(10,1,8))
        ids=[set(int(ds[i][2]) for i in range(len(ds))) for ds in (a,b,c)]
        self.assertFalse(ids[0]&ids[1]);self.assertFalse(ids[1]&ids[2]);self.assertFalse(ids[0]&ids[2])
        self.assertEqual(sum(map(len,ids)),1797)
    def test_attack_baselines(self):
        with tempfile.TemporaryDirectory() as d:
            rows=run_suite(d)
            stats=attack_statistics(rows)
            self.assertEqual(len(rows),9)
            self.assertEqual(stats['aegis_false_accept_rate'],0)
            self.assertEqual(stats['aegis_false_reject_rate'],0)
            self.assertGreater(stats['signature_only_false_accept_rate'],0)
    def test_training_registration(self):
        with tempfile.TemporaryDirectory() as d:
            train,val,test,n,ch,size=get_data('digits',d)
            gateway,keys,ids,stats=register_training_samples(Path(d)/'x.db',train,'digits','v1',10)
            self.assertEqual(len(ids),10)
            r=admit_and_consume(gateway,keys,'digits','v1',ids[0])
            self.assertIn('job_id',r)
            self.assertEqual(gateway.metrics()['EXECUTED'],1)
            retained=ExcludeIds(train,[ids[0]])
            self.assertEqual(len(retained),len(train)-1)
    def test_cpu_smoke(self):
        with tempfile.TemporaryDirectory() as d:
            code=main(['--datasets','digits','--seeds','42','--epochs','1',
                '--finetune-epochs','1','--batch-size','128','--workers','0',
                '--forget-count','3','--registry-limit','16','--device','cpu',
                '--output',d,'--no-save-weights'])
            self.assertEqual(code,0)
            row=json.loads((Path(d)/'summary.json').read_text())[0]
            self.assertEqual(row['forget_size'],3)
            self.assertIn('retrain_test_accuracy',row)
            self.assertEqual(row['aegis_false_accept_rate'],0)

if __name__=='__main__':unittest.main()
