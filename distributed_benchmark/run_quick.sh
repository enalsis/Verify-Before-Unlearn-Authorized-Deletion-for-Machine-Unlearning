#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="${PWD}/src:${PWD}${PYTHONPATH:+:${PYTHONPATH}}"
python -m pytest -q distributed_benchmark/tests/test_distributed.py
python -m distributed_benchmark.benchmark --repetitions 10 --out results/distributed_authorization
python -m distributed_benchmark.plot --out results/distributed_authorization
