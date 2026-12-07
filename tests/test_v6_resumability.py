"""Fast targeted tests for the V6 runtime and restart contract."""
import tempfile
import unittest
from pathlib import Path
import torch
from torch.utils.data import Dataset
from aegisu_gpu.training import fit, loader

class TinyDataset(Dataset):
    def __len__(self):return 16
    def __getitem__(self, i):
        return torch.tensor([float(i % 3), float(i % 2)]), i % 2, i

class RuntimeSafetyTest(unittest.TestCase):
    def test_worker_bounds(self):
        with self.assertRaises(ValueError):loader(TinyDataset(),4,8,True,torch.device('cpu'),42)

    def test_checkpoint_resume_no_repeat(self):
        with tempfile.TemporaryDirectory() as dirname:
            ck=Path(dirname)/'test.ckpt'
            torch.manual_seed(42)
            model=torch.nn.Linear(2,2)
            hist, seconds=fit(model,TinyDataset(),TinyDataset(),torch.device('cpu'),
                epochs=2,batch_size=4,workers=0,amp=False,channels_last=False,
                checkpoint_path=ck,stage='tiny',progress=False)
            self.assertTrue(ck.exists())
            self.assertEqual(len(hist),2)
            original={k:v.detach().clone() for k,v in model.state_dict().items()}
            again=torch.nn.Linear(2,2)
            hist2,_=fit(again,TinyDataset(),TinyDataset(),torch.device('cpu'),
                epochs=2,batch_size=4,workers=0,amp=False,channels_last=False,
                checkpoint_path=ck,resume=True,stage='tiny',progress=False)
            self.assertEqual(hist,hist2)
            for key in original:
                self.assertTrue(torch.equal(original[key],again.state_dict()[key]))

    def test_checkpoint_changed_batch_refused(self):
        with tempfile.TemporaryDirectory() as dirname:
            ck=Path(dirname)/'test.ckpt'
            fit(torch.nn.Linear(2,2),TinyDataset(),TinyDataset(),torch.device('cpu'),
                epochs=1,batch_size=4,workers=0,amp=False,channels_last=False,
                checkpoint_path=ck,stage='tiny')
            with self.assertRaisesRegex(RuntimeError,'configuration mismatch'):
                fit(torch.nn.Linear(2,2),TinyDataset(),TinyDataset(),torch.device('cpu'),
                    epochs=1,batch_size=8,workers=0,amp=False,channels_last=False,
                    checkpoint_path=ck,resume=True,stage='tiny')
if __name__=='__main__':unittest.main()
