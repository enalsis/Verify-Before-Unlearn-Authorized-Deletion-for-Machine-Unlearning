#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
export OMP_NUM_THREADS=4
export MKL_NUM_THREADS=4
export MALLOC_ARENA_MAX=2
# Safe default for 24 GiB *system RAM*, RTX 3080 Ti (12 GiB GPU VRAM).
# Lower --batch-size to 64 or --workers to 0 if CUDA/RAM errors appear.
python -u run.py \
  --datasets mnist fashion_mnist cifar10 cifar100 \
  --model resnet18 --seeds 42 43 44 45 46 \
  --epochs 30 --retrain-epochs 30 --finetune-epochs 5 \
  --sisa-shards 4 --mia --mia-examples 1000 --adaptive-mutations 100 \
  --batch-size 128 --workers 2 --forget-count 250 --registry-limit 0 \
  --download --epoch-checkpoints --resume --output results/v6_full_4datasets
python analyze.py --results results/v6_full_4datasets
