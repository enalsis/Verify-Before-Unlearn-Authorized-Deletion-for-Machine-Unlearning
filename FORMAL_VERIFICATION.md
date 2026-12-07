# Aegis-U V4: Executable formal verification suite

## Install and execute on your Linux machine

The GPU is irrelevant to model checking and cryptographic protocol proofs: TLC
uses JVM/CPU; Tamarin uses CPU and symbolic-rewriting engines. Run in the repo root:

```bash
sudo apt-get update
sudo apt-get install -y default-jre curl
# Install Nix if needed, following the official Nix installation manual.
# The official Tamarin manual documents: nix-env -i tamarin-prover
bash formal/install_tools_linux.sh
bash formal/run_strict.sh
```

For an existing TLC installation:

```bash
export TLC_JAR=/absolute/path/to/tla2tools.jar
bash formal/run_strict.sh
```

Outputs: `results/formal_v4/verification_results.json` plus four per-tool logs.
**The runner exits code 2 unless all mandatory checks are recorded as passed.**
It does not treat unavailable solvers, timeout, missing lemmas or nonzero exits
as successful verification.

## Model structure

- `AegisUProtocol.tla` — interleaved jobs, independent signature/provenance oracle
  outputs, unauthorized requesters, approval, revocation, post-approval recheck,
  and repeated execution attempts. TLC checks the three core safety invariants,
  plus state typing, in two finite configurations.
- `AegisUProtocol.spthy` — symbolic Dolev-Yao signatures, bound request fields,
  authorization facts, and internal linear tokens, with five lemmas: request
  agreement, execution agreement, admission injectivity, single-use execution,
  and existence of a successful execution trace.
- `bounded_model.py` — independent tiny Python abstract checker, maintained
  from V3 for a sanity check and a deliberate unsafe counterexample.
- `verify_all.py` — strict runner, writes raw logs and checks exact named lemmas.

## Critical assumptions / proof limits

1. The Tamarin model assumes honest registration of record ownership and model
   membership. It does **not** derive training ingestion from model weights.
2. The Tamarin model uses a trusted internal Outstanding-request token; it
   corresponds to an atomically maintained durable nonce record. Security of
   that infrastructure is outside the Dolev-Yao cryptographic proof.
3. TLA+ treats signature and membership validity as fixed boolean inputs. It
   checks model-state transitions, not Ed25519 or SHA-256 cryptography.
4. Revocation/interleaving is modeled in TLC. The Tamarin model currently
   addresses admission-to-execution authenticity and uniqueness, rather than
   a time-varying authorization revocation epoch. A **combined proof spanning
   both models remains a research proof obligation**.
5. A verified solver log proves properties of the stated abstraction within
   its solver/model semantics. It does not prove the live Python service
   implements that abstraction correctly; correspondence and fault testing
   remain separate obligations.
6. The first run must inspect Tamarin output for any partial proof and check
   all lemma statuses. Do not call a timeout or `analysis incomplete` a proof.

No proof execution is asserted solely from having models and a runner.

## Troubleshooting

- `missing_tool` for TLC: set `TLC_JAR` or run `install_tools_linux.sh`.
- `missing_tool` for Tamarin: install via the official Tamarin Linux guide.
- `failed`: read the corresponding log; a syntax error is not a security
  counterexample. Correct and rerun until each lemma is explicitly `verified`.
- `timeout`: increase `--timeout`, e.g. `bash formal/run_strict.sh --timeout 3600`.
- GPU out of memory does not cause any formal-tool failure; solvers run on CPU.

Official sources:
- https://tamarin-prover.com/manual/master/book/002_installation.html
- https://github.com/tlaplus/tlaplus/releases
