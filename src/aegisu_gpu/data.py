"""Real datasets and an offline smoke-test dataset, with stable global sample IDs."""
from __future__ import annotations
import numpy as np
import torch
from torch.utils.data import Dataset

DATASETS = ('digits', 'mnist', 'fashion_mnist', 'cifar10', 'cifar100', 'svhn')

class IndexedDataset(Dataset):
    def __init__(self, base, indices=None, transform=None):
        self.base = base
        self.indices = np.arange(len(base), dtype=np.int64) if indices is None else np.asarray(indices, dtype=np.int64)
        self.transform = transform
    def __len__(self): return len(self.indices)
    def __getitem__(self, i):
        idx = int(self.indices[i]); x, y = self.base[idx]
        if self.transform is not None: x = self.transform(x)
        return x, int(y), idx

class DigitsDataset(Dataset):
    def __init__(self, split, seed, val_fraction):
        from sklearn.datasets import load_digits
        from sklearn.model_selection import train_test_split
        digits = load_digits()
        ids = np.arange(len(digits.target))
        trainval, test = train_test_split(ids, test_size=.20, random_state=42, stratify=digits.target)
        train, val = train_test_split(trainval, test_size=val_fraction, random_state=seed, stratify=digits.target[trainval])
        self.indices = {'train':train,'val':val,'test':test}[split]
        self.X = torch.tensor(digits.images / 16.0, dtype=torch.float32).unsqueeze(1)
        self.y = digits.target
    def __len__(self):return len(self.indices)
    def __getitem__(self, i):
        idx = int(self.indices[i]); return self.X[idx], int(self.y[idx]), idx

def get_data(name, root, seed=42, val_fraction=.1, download=False):
    """Returns (train,val,test, num_classes, in_channels, image_size).

    Train/val splits use seeded shuffled indices and *stable original IDs*.
    Image transforms are deterministic by design so exact retrain comparisons
    have reproducible data; extending with stochastic augmentation is optional.
    """
    if name == 'digits':
        return (DigitsDataset('train',seed,val_fraction), DigitsDataset('val',seed,val_fraction),
                DigitsDataset('test',seed,val_fraction), 10, 1, 8)
    from torchvision import datasets, transforms
    tf = transforms.ToTensor()
    if name == 'mnist': cl=datasets.MNIST; args={}; nc=10; ch=1; size=28
    elif name == 'fashion_mnist': cl=datasets.FashionMNIST; args={}; nc=10; ch=1; size=28
    elif name == 'cifar10': cl=datasets.CIFAR10; args={}; nc=10; ch=3; size=32
    elif name == 'cifar100': cl=datasets.CIFAR100; args={}; nc=100; ch=3; size=32
    elif name == 'svhn': cl=datasets.SVHN; args={}; nc=10; ch=3; size=32
    else: raise ValueError(f'unknown dataset: {name}')
    if name == 'svhn':
        trainbase=cl(root,split='train',download=download,transform=tf)
        testbase=cl(root,split='test',download=download,transform=tf)
    else:
        trainbase=cl(root,train=True,download=download,transform=tf)
        testbase=cl(root,train=False,download=download,transform=tf)
    rng=np.random.default_rng(seed)
    indices=rng.permutation(len(trainbase))
    nval=max(1, int(len(indices)*val_fraction))
    valindices,trainindices=indices[:nval],indices[nval:]
    return (IndexedDataset(trainbase,trainindices),IndexedDataset(trainbase,valindices),
            IndexedDataset(testbase),nc,ch,size)

class ExcludeIds(Dataset):
    def __init__(self, ds, remove_ids):
        self.ds=ds
        removed=set(int(v) for v in remove_ids)
        if hasattr(ds, 'indices'):
            self.keep=[i for i,v in enumerate(ds.indices) if int(v) not in removed]
        else:
            self.keep=[i for i in range(len(ds)) if int(ds[i][2]) not in removed]
    def __len__(self):return len(self.keep)
    def __getitem__(self,idx):return self.ds[self.keep[idx]]
