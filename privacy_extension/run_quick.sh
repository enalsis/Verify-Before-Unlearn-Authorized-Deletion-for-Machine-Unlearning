#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="src:."
python -m pytest -q privacy_extension/tests
python -m privacy_extension.demo
