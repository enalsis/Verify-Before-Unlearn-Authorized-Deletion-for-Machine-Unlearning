import argparse, json
from pathlib import Path
from aegisu_gpu.final_security import run_all
p=argparse.ArgumentParser()
p.add_argument('--output',default='results/final_security')
p.add_argument('--attack-trials',type=int,default=20)
p.add_argument('--workers',type=int,default=24)
p.add_argument('--scale-sizes',type=int,nargs='+',default=[32,128,512,2048])
a=p.parse_args()
print(json.dumps(run_all(a.output,a.attack_trials,a.workers,a.scale_sizes),indent=2))
