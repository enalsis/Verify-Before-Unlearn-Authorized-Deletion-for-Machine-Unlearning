#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src:.
python -m pytest -q anonymous_extension/tests privacy_extension/tests
python -m anonymous_extension.demo
python -m anonymous_extension.benchmark --repetitions 10 --out results/anonymous_extension_smoke
