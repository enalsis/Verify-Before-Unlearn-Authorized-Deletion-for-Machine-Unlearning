#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
export OMP_NUM_THREADS=4
export MKL_NUM_THREADS=4
export MALLOC_ARENA_MAX=2
python -u run_gated_gpu.py \
 --datasets mnist fashion_mnist cifar10 cifar100 \
 --seeds 42 43 44 45 46 --model resnet18 \
 --epochs 30 --batch-size 128 --workers 2 --download \
 --registry-limit 0 --device auto --epoch-checkpoints --resume \
 --output results/v6_gated_4datasets
