#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="${PWD}/src${PYTHONPATH:+:${PYTHONPATH}}"
python -m pytest -q tests
python formal/verify_all.py --out results/formal_v5 --timeout "${FORMAL_TIMEOUT:-900}"
