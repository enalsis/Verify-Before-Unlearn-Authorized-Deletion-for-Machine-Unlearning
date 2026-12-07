#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="$(dirname "$(dirname "$(realpath "$0")")")/src${PYTHONPATH:+:$PYTHONPATH}"
python run.py --datasets mnist fashion_mnist cifar10 cifar100 svhn \
  --model resnet18 --seeds 42 43 44 45 46 --epochs 30 --retrain-epochs 30 \
  --finetune-epochs 5 --sisa-shards 4 --mia --mia-examples 1000 \
  --adaptive-mutations 100 --batch-size 256 --workers 8 --forget-count 250 \
  --registry-limit 0 --download --output results/full_gpu
python analyze.py --results results/full_gpu
