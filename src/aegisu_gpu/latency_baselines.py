"""Same-fixture, valid-admission timing comparison between B4 and Aegis-U.

This is an admission-only microbenchmark (not end-to-end unlearning). The
certificate signing overhead is intentionally included for Aegis-U.
"""
from __future__ import annotations
import argparse,csv,json,statistics,tempfile,time,random
from pathlib import Path
from .v3_benchmark import build_fixture

def run(out,repetitions=30,warmup=5,seed=42):
    if repetitions<2 or warmup<0:raise ValueError('repetitions >= 2, warmup >= 0 required')
    rng=random.Random(seed)
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    rows=[]
    for repeat in range(repetitions+warmup):
        # All artifacts are fresh per iteration to prevent replay or database reuse.
        with tempfile.TemporaryDirectory(prefix='aegis_latency_') as td:
            g,b,(alice,_),w=build_fixture(Path(td))
            req=g.create_request(alice,'alice','model','v1','r0',1)
            checks=[('B4',lambda:b['B4'].admit(req,w)),('AegisU',lambda:g.admit(req,w))]
            rng.shuffle(checks)
            for method,fn in checks:
                start=time.perf_counter_ns()
                cert=fn()
                elapsed=(time.perf_counter_ns()-start)/1e6
                if cert is None:raise RuntimeError(f'valid {method} request was rejected')
                if repeat>=warmup:rows.append({'repeat':repeat-warmup,'method':method,'latency_ms':elapsed})
    with (out/'paired_latency.csv').open('w',newline='') as stream:
        w=csv.DictWriter(stream,fieldnames=['repeat','method','latency_ms'])
        w.writeheader();w.writerows(rows)
    metrics={}
    for method in ('B4','AegisU'):
        values=[row['latency_ms'] for row in rows if row['method']==method]
        ordered=sorted(values)
        metrics[method]={'n':len(values),'mean_ms':statistics.mean(values),
                         'sd_ms':statistics.stdev(values),
                         'median_ms':statistics.median(values),
                         'p95_ms':ordered[min(len(ordered)-1,int(.95*(len(ordered)-1)))]}
    result={'seed':seed,'repetitions':repetitions,'warmup':warmup,'metrics':metrics,
            'scope':'Local SQLite single-request admission only; not GPU execution or network overhead',
            'caveat':'B4 uses opaque tokens, while Aegis-U signs an execution certificate; not identical services'}
    (out/'summary.json').write_text(json.dumps(result,indent=2))
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--out',default='results/v6_latency')
    ap.add_argument('--repetitions',type=int,default=30)
    ap.add_argument('--warmup',type=int,default=5)
    args=ap.parse_args()
    print(json.dumps(run(args.out,args.repetitions,args.warmup),indent=2))
if __name__=='__main__':main()
