"""Retained-data utility, target forgetting, and reference retrain distance."""
import numpy as np
import torch
from torch.utils.data import Subset
from .training import evaluate,mean_probs

def model_comparison(original,retrained,approx, retained_ds, forget_ds, test_ds,device):
    metrics={}
    for tag,model in [('original',original),('retrain',retrained)]+([('approx',approx)] if approx is not None else []):
        for subset,data in [('retained',retained_ds),('forget',forget_ds),('test',test_ds)]:
            m=evaluate(model,data,device)
            metrics[f'{tag}_{subset}_accuracy']=m['accuracy']
            metrics[f'{tag}_{subset}_loss']=m['loss']
    if approx is not None:
        for label,data in [('retained',retained_ds),('forget',forget_ds),('test',test_ds)]:
            p=mean_probs(approx,data,device);q=mean_probs(retrained,data,device)
            metrics[f'approx_retrain_prob_l1_{label}']=float((p-q).abs().mean().item()) if len(p) else None
    return metrics

def attack_statistics(rows):
    result={}
    for name in ['signature_only','signature_acl','aegis']:
        pred=np.array([int(r[f'{name}_accept']) for r in rows]);truth=np.array([int(r['legitimate']) for r in rows])
        pos=truth==1;neg=~pos
        result[f'{name}_false_accept_rate']=float(np.mean(pred[neg])) if neg.any() else None
        result[f'{name}_false_reject_rate']=float(np.mean(1-pred[pos])) if pos.any() else None
        result[f'{name}_accuracy']=float(np.mean(pred==truth))
    return result
