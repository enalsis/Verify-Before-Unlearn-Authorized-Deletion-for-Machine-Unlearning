#!/usr/bin/env bash
# Run from any directory. Limit symbolic verification's virtual address space.
set -euo pipefail
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"
python3 formal/diagnose_revocation.py \
  --timeout "${TAMARIN_TIMEOUT:-360}" \
  --memory-gb "${TAMARIN_MEMORY_GB:-10}" \
  --out results/formal_v6/revocation_diagnostic
