"""Aggregate independent runs and nonparametric bootstrap confidence intervals."""
from __future__ import annotations
import argparse, csv, json
from collections import defaultdict
from pathlib import Path
import numpy as np

def bootstrap_ci(x, confidence=.95, repeats=2000, seed=0):
    x=np.asarray(x,dtype=float);x=x[np.isfinite(x)]
    if len(x)==0:return (None,None)
    if len(x)==1:return (float(x[0]),float(x[0]))
    rng=np.random.default_rng(seed)
    sampled=rng.choice(x,size=(repeats,len(x)),replace=True).mean(axis=1)
    alpha=(1-confidence)/2
    return tuple(float(v) for v in np.quantile(sampled,[alpha,1-alpha]))

def aggregate(rows):
    fields=['original_test_accuracy','retrain_test_accuracy','approx_test_accuracy',
      'original_forget_accuracy','retrain_forget_accuracy','approx_forget_accuracy',
      'approx_retrain_prob_l1_forget','training_seconds','exact_retrain_seconds',
      'mean_admission_ms','aegis_false_accept_rate','aegis_false_reject_rate',
      'signature_only_false_accept_rate','signature_acl_false_accept_rate','coverage',
      'adaptive_attack_rejection_rate','adaptive_legitimate_acceptance_rate',
      'original_mia_auc','retrain_mia_auc','approx_mia_auc','sisa_updated_mia_auc',
      'sisa_original_test_accuracy','sisa_updated_test_accuracy',
      'sisa_shard_full_seconds','sisa_shard_update_seconds','sisa_shard_retraining_fraction']
    groups=defaultdict(list)
    for row in rows:groups[(row['dataset'],row['model'])].append(row)
    results=[]
    for (dataset,model),runs in sorted(groups.items()):
        out={'dataset':dataset,'model':model,'successful_seeds':len(runs),
             'seeds':sorted([int(r['seed']) for r in runs])}
        for f in fields:
            x=[float(r[f]) for r in runs if r.get(f) not in (None,'')]
            if x:
                low,high=bootstrap_ci(x)
                out[f+'_mean']=float(np.mean(x))
                out[f+'_std']=float(np.std(x,ddof=1)) if len(x)>1 else None
                out[f+'_ci95_low']=low
                out[f+'_ci95_high']=high
        results.append(out)
    return results

def main():
    p=argparse.ArgumentParser();p.add_argument('--results',default='results');args=p.parse_args()
    folder=Path(args.results);summary=folder/'summary.csv'
    if not summary.exists():raise SystemExit(f'Missing {summary}')
    with summary.open() as f:rows=list(csv.DictReader(f))
    out=aggregate(rows)
    (folder/'aggregate.json').write_text(json.dumps(out,indent=2))
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
