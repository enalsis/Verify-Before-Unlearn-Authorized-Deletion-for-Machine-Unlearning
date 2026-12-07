#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python bounded_model.py
if command -v tlc >/dev/null 2>&1; then
  tlc -config AegisUMulti.cfg AegisUMulti.tla
else
  echo 'SKIP TLC: install TLC and run: java -cp tla2tools.jar tlc2.TLC -config AegisUMulti.cfg AegisUMulti.tla'
fi
if command -v tamarin-prover >/dev/null 2>&1; then
  tamarin-prover --prove AegisU_Auth.spthy
else
  echo 'SKIP Tamarin: tamarin-prover not installed; symbolic lemma is UNVERIFIED.'
fi
