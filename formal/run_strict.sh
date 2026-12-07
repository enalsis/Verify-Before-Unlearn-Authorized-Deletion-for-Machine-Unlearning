#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python formal/verify_all.py --out results/formal_v4 "$@"
