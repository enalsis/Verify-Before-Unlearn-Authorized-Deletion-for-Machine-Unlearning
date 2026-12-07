#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python}"
OUT="${OUT:-results/huang2025_comparison}"
"$PYTHON" -u external_attack_benchmark/benchmark.py reproduce --clone \
 --seeds 42 --sizes 20 --attacks white_box black_box --steps 20 --out "$OUT"
"$PYTHON" -u external_attack_benchmark/benchmark.py security --registry cifar \
 --seeds 42 --sizes 20 --attacks white_box black_box --out "$OUT"
"$PYTHON" external_attack_benchmark/benchmark.py summarize --out "$OUT"
echo "RESULTS: $OUT"
