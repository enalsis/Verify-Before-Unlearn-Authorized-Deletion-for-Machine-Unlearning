#!/usr/bin/env bash
set -euo pipefail
python run.py --datasets digits mnist fashion_mnist cifar10 --seeds 42 \
  --epochs 3 --finetune-epochs 1 --batch-size 256 --workers 4 --forget-count 16 \
  --registry-limit 256 --download --output results/quick
