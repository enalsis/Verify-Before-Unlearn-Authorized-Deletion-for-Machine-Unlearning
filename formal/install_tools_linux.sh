#!/usr/bin/env bash
# Install formal verification prerequisites on a network-connected Linux machine.
# Does not silently pass when installations fail.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p tools
if ! command -v java >/dev/null; then
  echo 'Java is missing. Install a JRE/JDK (e.g. sudo apt-get install default-jre) before continuing.' >&2
  exit 2
fi
if [[ ! -s tools/tla2tools.jar ]]; then
  curl --fail --location --retry 3 \
    https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar \
    --output tools/tla2tools.jar
fi
if ! command -v tamarin-prover >/dev/null; then
  if command -v nix-env >/dev/null; then
    nix-env -iA nixpkgs.tamarin-prover || nix-env -i tamarin-prover
  else
    echo 'Tamarin is missing. Install Nix and then run: nix-env -i tamarin-prover' >&2
    echo 'See https://tamarin-prover.com/manual/master/book/002_installation.html' >&2
    exit 2
  fi
fi
java -cp tools/tla2tools.jar tlc2.TLC -help >/dev/null 2>&1 || true
command -v tamarin-prover
printf 'Formal tools are installed. Run: bash formal/run_strict.sh\n'
