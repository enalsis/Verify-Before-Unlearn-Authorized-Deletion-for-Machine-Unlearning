#!/usr/bin/env bash
set -euo pipefail
python run.py --datasets mnist fashion_mnist cifar10 cifar100 svhn \
  --model resnet18 --seeds 42 43 44 45 46 --epochs 30 --retrain-epochs 30 \
  --finetune-epochs 5 --batch-size 256 --workers 8 --forget-count 250 \
  --registry-limit 0 --download --output results/paper
