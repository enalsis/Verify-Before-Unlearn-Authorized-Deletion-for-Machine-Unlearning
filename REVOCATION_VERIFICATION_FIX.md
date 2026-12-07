# Revocation verification, optimized for 24 GB system RAM

The old `AegisURevocation.spthy` had a repeated `AuthState -> AuthState`
loop in *both* Admit and Execute. The uploaded timeout trace shows Tamarin
continually unfolded this fact in reverse, producing extensive branching.
The original model is retained as `formal/AegisURevocation_legacy.spthy`.

## What changed

The new formal model uses an authorization **per operation/epoch**:

```
Register -> AuthorizationOpen
AuthorizationOpen + signed request -> Approved
AuthorizationOpen -> Revoked   [revoke before approval]
Approved -> Revoked            [revoke after approval]
Approved + valid signed cert -> Completed [execute]
Completed -> Revoked           [revoke after execution]
```

The linear authorization and approval facts are **consumed**, rather than
recreated, so that a fresh authorization epoch is needed for another request.
This still permits arbitrarily many distinct sessions, each with a fresh epoch.
The `no_execution_after_revocation` invariant has an executable non-vacuous
witness (`execution_then_revocation_exists`) and a post-admission revocation
witness (`post_admission_revocation_exists`).

**Scope limitation:** The new theory models one approval per authorization
epoch, corresponding to the existing gated driver, not multiple concurrent
approved requests sharing the same epoch. Ownership/provenance and key
issuance are assumed trustworthy. It does not replace an implementation
refinement proof or a cryptographic proof of training-data correctness.

## Run on Ubuntu / Linux with 24 GB RAM

From the unpacked `Aegis_U_V6` directory:

```bash
bash formal/run_revocation_24gb.sh
```

This launches **one Tamarin lemma at a time**, enforces a 10 GiB hard
virtual-address-space limit, and kills Tamarin's process group on timeout.
For the entire strict proof suite:

```bash
python3 formal/verify_all.py --out results/formal_v6 \
  --timeout 600 --memory-gb 10
```

For diagnostics:

```bash
python3 formal/diagnose_revocation.py \
  --lemmas no_execution_after_revocation \
  --timeout 600 --memory-gb 10 \
  --out results/formal_v6/revocation_diagnostic
```

If you see a memory-limit exit, try 12 GiB, but do not run concurrent
Tamarin processes. Results and per-lemma logs are saved in
`results/formal_v6/revocation_diagnostic/`. A `passed` status requires an
explicit `verified` marker from Tamarin, not merely an exit code of zero.

## Reproducibility and proof status

Tamarin is not installed in the build environment, so the new Tamarin
lemmas **must be executed** on your Linux machine. TLC and Python tests
can be checked here. The runner fails closed when the required tools
are unavailable or any proof times out; no result is fabricated.
