#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH=src:.
python -m pytest -q anonymous_extension/tests/test_gpu_publication.py
python -m anonymous_extension.gpu_demo --dataset digits --device cpu --epochs 1 --max-train 64 --out results/anonymous_gpu_publication_smoke
