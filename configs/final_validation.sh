#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
python -m unittest discover -s tests -v
python final_validate.py --output results/final_security --attack-trials 20 --workers 24 --scale-sizes 32 128 512 2048
python -c 'from aegisu_gpu.ablation import run_ablation; print(run_ablation("results/ablation"))'
python formal/run_and_record.py results/formal_evidence.json
if [[ -f results/prior_gpu/summary.csv ]]; then
 python research_report.py --input results/prior_gpu/summary.csv --security results/final_security --output results/final_report
fi
