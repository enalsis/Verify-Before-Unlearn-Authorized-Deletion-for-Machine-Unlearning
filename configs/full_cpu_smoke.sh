#!/usr/bin/env bash
set -euo pipefail
python run.py --datasets digits --model cnn --seeds 42 --epochs 1 \
  --retrain-epochs 1 --finetune-epochs 1 --sisa-shards 2 --mia \
  --mia-examples 16 --adaptive-mutations 30 --batch-size 128 --workers 0 \
  --forget-count 4 --registry-limit 64 --output results/full_cpu_smoke
