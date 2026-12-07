"""Visualize actual measured results; no imputed values."""
from __future__ import annotations
import argparse,csv
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',default='results/distributed_authorization')
    out=Path(ap.parse_args().out);rows=list(csv.DictReader(open(out/'raw.csv',newline='')))
    methods=['B4','JWT','MacaroonStyle','Verify Before Unlearn']
    names={'B4':'B4','JWT':'JWT (EdDSA)','MacaroonStyle':'HMAC caveats','Verify Before Unlearn':'Verify Before Unlearn'}
    fig,ax=plt.subplots(figsize=(8,4.2))
    results=[]
    for m in methods:
        r=[x for x in rows if x['method']==m and x['scenario']=='legitimate']
        vals=[float(x['verify_ms']) for x in r]
        results.append(vals)
    ax.boxplot(results,tick_labels=[names[m] for m in methods],showfliers=False)
    ax.set_ylabel('Protected authorization event latency (ms)')
    ax.set_title('End-of-gateway authorization cost (shared local SQLite)')
    ax.grid(axis='y',alpha=.3);fig.tight_layout();fig.savefig(out/'authorization_latency_boxplot.png',dpi=180);plt.close(fig)

    scenarios=['legitimate','replay','revoked','wrong_job','publication_revocation']
    fig,ax=plt.subplots(figsize=(8,3.4))
    vals=[]
    for m in methods:
        vals.append([sum(int(float(r.get('accepted',0))) for r in rows if r['method']==m and r['scenario']==scen)/max(1,sum(1 for r in rows if r['method']==m and r['scenario']==scen)) for scen in scenarios])
    im=ax.imshow(vals,vmin=0,vmax=1,aspect='auto',cmap='viridis')
    ax.set_xticks(range(len(scenarios)),['Valid','Replay','Revoked','Tampered','Revoked\nbefore finish'])
    ax.set_yticks(range(len(methods)),[names[m] for m in methods])
    for i,row in enumerate(vals):
        for j,val in enumerate(row):ax.text(j,i,f'{val:.0%}',ha='center',va='center',color='white' if val<.6 else 'black',fontsize=9)
    ax.set_title('Observed authorization acceptance by scenario')
    fig.colorbar(im,ax=ax,label='Acceptance fraction')
    fig.tight_layout();fig.savefig(out/'acceptance_heatmap.png',dpi=180);plt.close(fig)

if __name__=='__main__':main()
