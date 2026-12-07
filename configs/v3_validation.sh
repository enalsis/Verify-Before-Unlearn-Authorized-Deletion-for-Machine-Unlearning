#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p results/v3_validation
python -m unittest discover -s tests -v 2>&1 | tee results/v3_validation/tests.log
python formal/bounded_model.py 2>&1 | tee results/v3_validation/bounded.log
python -m aegisu_gpu.v3_benchmark --out results/v3_bench --repetitions 12 | tee results/v3_validation/strong_baselines.log
python v3_report.py --csv results/four_dataset_gpu/summary.csv --out results/v3_report | tee results/v3_validation/four_dataset.log
python formal/run_and_record.py 2>&1 | tee results/v3_validation/formal_tools.log
