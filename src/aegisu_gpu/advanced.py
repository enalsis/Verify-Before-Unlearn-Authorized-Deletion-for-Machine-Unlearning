"""Additional research baselines: SISA-like deterministic shard retraining and MIA.

SISA here means shard-partitioned independent models with ensemble inference,
not the complete sliced/checkpointed SISA construction of Bourtoule et al.
"""
from __future__ import annotations
import copy, time
from pathlib import Path
import numpy as np
import torch
from torch.utils.data import Subset
from .training import seed_all,build_learner,fit,loader


def shard_indices(dataset, shards, seed):
    if shards < 2 or shards > len(dataset):
        raise ValueError('shards must be 2..N')
    rng=np.random.default_rng(seed)
    return [p.astype(int).tolist() for p in np.array_split(rng.permutation(len(dataset)),shards)]

@torch.no_grad()
def model_scores(model, dataset, device, batch_size=256):
    """Per-example cross entropy and confidence of the true class."""
    dl=loader(dataset,batch_size,0,False,device,42)
    model.eval(); scores=[]; correct=[]
    for x,y,_ in dl:
        logits=model(x.to(device)).float()
        y=y.to(device)
        scores.extend(torch.nn.functional.cross_entropy(logits,y,reduction='none').cpu().tolist())
        correct.extend((logits.argmax(1)==y).cpu().tolist())
    return np.asarray(scores,dtype=float),np.asarray(correct,dtype=bool)


def mia_auc(model, members, nonmembers, device, seed=42, max_examples=1000):
    """Balanced loss-threshold MIA, bootstrap interval, FPR@95%TPR.

    The nonmember examples should be held out from ALL target-model training.
    Membership AUROC alone is not sufficient to demonstrate forgetting.
    """
    from sklearn.metrics import roc_auc_score,roc_curve
    rng=np.random.default_rng(seed)
    n=min(len(members),len(nonmembers),max_examples)
    if n<2:return {'mia_auc':None,'mia_n_per_class':n}
    mi=Subset(members,rng.choice(len(members),n,replace=False).tolist())
    no=Subset(nonmembers,rng.choice(len(nonmembers),n,replace=False).tolist())
    m,_=model_scores(model,mi,device);q,_=model_scores(model,no,device)
    labels=np.r_[np.ones(n),np.zeros(n)];confidence=-np.r_[m,q]
    auc=float(roc_auc_score(labels,confidence))
    fpr,tpr,_=roc_curve(labels,confidence)
    fpr95=float(fpr[np.flatnonzero(tpr>=.95)[0]]) if np.any(tpr>=.95) else 1.
    boot=[]
    for _ in range(200):
        a=rng.integers(0,n,n);b=rng.integers(n,2*n,n)
        boot.append(roc_auc_score(labels[np.r_[a,b]],confidence[np.r_[a,b]]))
    return {'mia_auc':auc,'mia_auc_ci_low':float(np.percentile(boot,2.5)),
            'mia_auc_ci_high':float(np.percentile(boot,97.5)),
            'mia_fpr_at_95_tpr':fpr95,'mia_n_per_class':n}

class ShardEnsemble(torch.nn.Module):
    def __init__(self,models):
        super().__init__();self.models=torch.nn.ModuleList(models)
    def forward(self,x):
        return torch.stack([m(x).float() for m in self.models],dim=0).mean(dim=0)


def run_sharded_unlearning(train_ds, forget_ids, val_ds, device, model_kind,
                            channels,classes,size,seed,epochs,lr,batch_size,workers,
                            shards=4,amp=True,checkpoint_dir=None,resume=False,progress=False):
    """Train shard ensemble, then retrain *only affected shards* from scratch.

    Returns both models and wall-clock times. Does not change/replace original
    full-data model; this is a separate training regime/baseline.
    """
    partitions=shard_indices(train_ds,shards,seed)
    if checkpoint_dir is not None:
        checkpoint_dir=Path(checkpoint_dir);checkpoint_dir.mkdir(parents=True,exist_ok=True)
    train_models=[];updated=[];affected=[];times={'shard_full_seconds':0.,'shard_update_seconds':0.}
    forget_ids=set(map(int,forget_ids))
    for k,part in enumerate(partitions):
        local=Subset(train_ds,part)
        seed_all(seed+100+k)
        model=build_learner(model_kind,channels,classes,size,device,True)
        initialization=copy.deepcopy({n:v.detach().cpu() for n,v in model.state_dict().items()})
        _,seconds=fit(model,local,val_ds,device,epochs=epochs,lr=lr,batch_size=batch_size,
                      workers=workers,seed=seed+100+k,amp=amp,initial_state=initialization,
                      checkpoint_path=(checkpoint_dir/f'shard{k}_original.ckpt' if checkpoint_dir else None),
                      resume=resume,progress=progress,stage=f'shard{k}_original')
        times['shard_full_seconds']+=seconds
        train_models.append(model)
        keep=[j for j in part if int(train_ds[j][2]) not in forget_ids]
        if len(keep)<len(part):
            affected.append(k)
            if not keep:raise ValueError('forgotten set emptied shard')
            seed_all(seed+100+k)
            new=build_learner(model_kind,channels,classes,size,device,True)
            _,seconds=fit(new,Subset(train_ds,keep),val_ds,device,epochs=epochs,lr=lr,
                          batch_size=batch_size,workers=workers,seed=seed+100+k,
                          amp=amp,initial_state=initialization,
                          checkpoint_path=(checkpoint_dir/f'shard{k}_retrain.ckpt' if checkpoint_dir else None),
                          resume=resume,progress=progress,stage=f'shard{k}_retrain')
            times['shard_update_seconds']+=seconds
            updated.append(new)
        else:
            updated.append(model)
    return ShardEnsemble(train_models).to(device),ShardEnsemble(updated).to(device),{
        **times,'shards':shards,'affected_shards':len(affected),
        'shard_retraining_fraction':len(affected)/shards}
