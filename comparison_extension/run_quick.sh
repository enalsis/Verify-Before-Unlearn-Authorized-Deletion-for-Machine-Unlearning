#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="src:.${PYTHONPATH:+:$PYTHONPATH}"
python -m pytest -q comparison_extension/tests/test_comparison.py
python -m comparison_extension.benchmark --dataset digits --device cpu --epochs 1 --max-train 80 --seeds 42 --deterministic --out results/matched_digits_demo
