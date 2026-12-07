#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
python -m pytest -q tests
python formal/verify_all.py --out results/formal_v6 --timeout 3600
python formal/diagnose_revocation.py --out results/formal_v6/revocation_diagnostic --timeout 1800
PYTHONPATH=src python -m aegisu_gpu.v3_benchmark --out results/v6_security --repetitions 12
PYTHONPATH=src python -m aegisu_gpu.latency_baselines --out results/v6_latency --repetitions 100 --warmup 20
