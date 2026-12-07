"""Publication-oriented reporting from raw run-level experimental data.
Does not invent missing GPU experiments or formal proof outcomes.
"""
import argparse,json,math
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

p=argparse.ArgumentParser();p.add_argument('--input',required=True);p.add_argument('--security',default='results/final_security');p.add_argument('--output',default='results/final_report');p.add_argument('--seed',type=int,default=734);a=p.parse_args()
out=Path(a.output);out.mkdir(parents=True,exist_ok=True)
df=pd.read_csv(a.input)
security_path=Path(a.security)/'validation.json'
sec=json.loads(security_path.read_text()) if security_path.exists() else None
metrics=['original_test_accuracy','retrain_test_accuracy','approx_test_accuracy','original_mia_auc','retrain_mia_auc','approx_mia_auc','aegis_false_accept_rate','signature_only_false_accept_rate','signature_acl_false_accept_rate','mean_admission_ms','sisa_shard_retraining_fraction']
rows=[]
for ds,g in sorted(df.groupby('dataset')):
 for m in metrics:
  if m in g:
   vals=g[m].dropna().to_numpy(dtype=float)
   if len(vals):rows.append(dict(dataset=ds,metric=m,n=len(vals),mean=float(vals.mean()),std=float(vals.std(ddof=1)) if len(vals)>1 else 0.))
pd.DataFrame(rows).to_csv(out/'dataset_metrics.csv',index=False)
paired=[];rng=np.random.default_rng(a.seed)
for ds,g in sorted(df.groupby('dataset')):
 for lhs,rhs in [('approx_mia_auc','retrain_mia_auc'),('approx_test_accuracy','retrain_test_accuracy'),('original_mia_auc','retrain_mia_auc')]:
  if lhs not in g or rhs not in g:continue
  v=(g[lhs]-g[rhs]).dropna().to_numpy(dtype=float)
  if not len(v):continue
  boots=rng.choice(v,size=(10000,len(v)),replace=True).mean(axis=1)
  lo,hi=np.quantile(boots,[.025,.975])
  paired.append(dict(dataset=ds,comparison=f'{lhs} minus {rhs}',n=len(v),mean_difference=float(v.mean()),bootstrap95_low=float(lo),bootstrap95_high=float(hi)))
pd.DataFrame(paired).to_csv(out/'paired_differences.csv',index=False)
labels=[];values=[]
for dataset,g in sorted(df.groupby('dataset')):
 labels.append(dataset.replace('_',' '));values.append(float(g['mean_admission_ms'].mean()))
plt.figure(figsize=(9,4));plt.bar(labels,values);plt.xticks(rotation=20,ha='right');plt.ylabel('Mean admission latency (ms)');plt.tight_layout();plt.savefig(out/'admission_latency.png',dpi=170);plt.close()
labels=[];original=[];retrain=[];finetune=[]
for dataset,g in sorted(df.groupby('dataset')):
 labels.append(dataset.replace('_',' '));original.append(float(g['original_mia_auc'].mean()));retrain.append(float(g['retrain_mia_auc'].mean()));finetune.append(float(g['approx_mia_auc'].mean()))
x=np.arange(len(labels));w=.25
plt.figure(figsize=(9,4));plt.bar(x-w,original,w,label='Original');plt.bar(x,retrain,w,label='Retrained');plt.bar(x+w,finetune,w,label='Fine-tuned');plt.xticks(x,labels,rotation=20,ha='right');plt.ylabel('Attack AUC');plt.legend();plt.tight_layout();plt.savefig(out/'membership_inference.png',dpi=170);plt.close()
lines=['# Aegis-U: Research-candidate empirical assessment','',f'Raw dataset/seed runs: {len(df)}. Datasets: {df.dataset.nunique()}.',
       'This document reports measurements, not a security proof or a claim of successful unlearning.','',
       '## GPU experiment results','',
       '| Dataset | Original test acc. | Retrained test acc. | Fine-tuned test acc. | Orig. MIA AUC | Retrained MIA AUC | Fine-tuned MIA AUC | Admission ms |','|---|---:|---:|---:|---:|---:|---:|---:|']
for ds,g in sorted(df.groupby('dataset')):
 v=lambda k:float(g[k].mean())
 lines.append(f"| {ds} | {v('original_test_accuracy'):.3f} | {v('retrain_test_accuracy'):.3f} | {v('approx_test_accuracy'):.3f} | {v('original_mia_auc'):.3f} | {v('retrain_mia_auc'):.3f} | {v('approx_mia_auc'):.3f} | {v('mean_admission_ms'):.2f} |")
lines += ['','The membership-inference benchmark is attack-specific. AUC near 0.5 is not a proof that training data was forgotten. The fine-tuned model often has higher test accuracy but worse privacy metrics than exact retraining.','',
          '## Security validation','']
if sec:
 lines += [f"Scripted malicious requests rejected: **{sec['attack_cases']-sec['false_acceptances']}/{sec['attack_cases']}**.",
           f"Legitimate requests accepted: **{sec['legitimate_cases']-sec['false_rejections']}/{sec['legitimate_cases']}**.",
           f"Concurrent execution: {sec['concurrency']['consume']['succeeded']} success out of {sec['concurrency']['consume']['attempts']} racing invocations.",
           f"Concurrent admission: {sec['concurrency']['admit']['issued']} success out of {sec['concurrency']['admit']['attempts']} racing invocations.",
           'The cases are generated from 14 attack templates repeated across fixtures. Repetitions are not independent adversarial evidence.','']
else:lines+=['New security benchmark was not provided.','']
lines += ['## Formal verification status','','The finite-state checker exhaustively searches an abstract model; it does not establish computational cryptographic security.',
          'TLC and Tamarin evidence must be obtained from their actual tools. Do not label an unrun proof as complete.','',
          '## Known limitations and threats to validity','','- Trustworthy registration and authorization are explicit assumptions. A malicious ingestion authority is not detected by Merkle inclusion alone.',
          '- Existing benchmarks use a simulated authorization mapping and preselected attack classes.',
          '- The approximate fine-tuning baseline is not certified unlearning; the shard ensemble is not the complete sliced SISA algorithm.',
          '- Sampling 250 forgotten points across four shards generally affects every shard and therefore removes expected partial-retraining speedups.',
          '- The checkpoint publisher is an illustrative local recovery protocol, not a distributed atomic update or a proof of forgetting.',
          '- Bootstrap confidence intervals across five seeds have considerable uncertainty; pair comparisons by seed and report full methodology.',
          '- Security and model-forgetting contributions should be evaluated separately.','','## Artifacts',
          '`dataset_metrics.csv`, `paired_differences.csv`, `admission_latency.png`, `membership_inference.png`, `security_challenges.csv`, `scaling.csv`, `ablation_summary.csv`, `formal_evidence.json`.']
(out/'RESEARCH_REPORT.md').write_text('\n'.join(lines)+'\n')
print('Report written:',out)
