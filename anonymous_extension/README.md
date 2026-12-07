# Verify Before Unlearn — Optional Anonymous Authorization Research Extension

**Existing V6, privacy relay, and cross-process benchmark source files are unchanged.**

This prototype adds a **separate, opt-in anonymous admission gateway** with an
identity-holding credential registrar. The registrar checks original V6 registered
ownership, signature possession, Merkle membership, permissions and epoch, then
issues a signed, one-use, fresh-pseudonym credential. The requester generates a
Fiat–Shamir Schnorr zero-knowledge proof of possession of the corresponding secret
without revealing it. The anonymous gateway verifies the issuer signature and
proof, enforces per-grant expiry, revocation, replay and single use in SQLite,
and issues an identity-free execution certificate. The gateway sees **opaque aliases,
not the owner's principal or original record ID**.

## Run

```bash
cd Aegis_U_V6
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install pytest
bash anonymous_extension/run_quick.sh
PYTHONPATH=src:. python -m anonymous_extension.benchmark \
  --repetitions 1000 --out results/anonymous_extension
```

## Architecture and privacy boundary

* The **trusted registrar** still sees the requester's identity and original record
  ID. Identity is checked there, not at the anonymous admission gateway.
* The requester keeps both Ed25519 signing and Schnorr proof secrets client-side;
  the registrar only receives a signed challenge response and ephemeral public key.
* The **anonymous gateway** receives issuer-signed, fresh per-use pseudonyms,
  proof of secret-key possession, and an opaque scope alias. It does not receive
  real identity, original record ID, or stable long-term public key.
* The **worker-facing certificate** contains only opaque job/grant identifiers,
  epoch, validity bound, and the gateway signature.
* Reissuance uses new secrets/aliases, but unlinkability against metadata,
  collusion, network observation, or compromised registrar is **not proven**.
* The gateway stores per-credential handles and can link events within that grant.
* Grant revocation MUST be performed through `PrivateRegistrar.revoke`; direct
  out-of-band V6 database modifications are not automatically synchronized.
  For production use, make revocation synchronization durable/atomic or fail-closed.
* Proof of possession is implemented using Schnorr / Fiat–Shamir over RFC 7919
  ffdhe2048 (safe-prime subgroup) and issuer Ed25519 signatures. This is
  **not** a standardized anonymous-credential system and is **not** anonymous
  zero-knowledge proof of the underlying identity ACL. Authorization is checked
  by the trusted registrar before issuance.
* Registration and admission are separate trust domains by architecture;
  the demo instantiates them in one process. Isolate in separate services for
  a realistic deployment and deploy service authentication for admin calls.
* The original V6 certificate-gated execution is **not used** in anonymous mode;
  `AnonymousGateway.execute` performs atomic **simulated authorization only**.
  Do not claim that this is a completed GPU execution or publication experiment.
* Implementation is research-grade, not audited or production ready.

## Suggested paper claim

"An optional privacy-preserving authorization path delegates real-identity
verification to a trusted registrar and permits a separate admission gateway to
verify one-time, issuer-signed credentials with a zero-knowledge proof of secret
possession. The gateway need not receive real owner identifiers. Single-use
consumption and epoch-based revocation are enforced in the shared grant ledger.
This does not provide anonymity from the registrar or end-to-end traffic
unlinkability, and is not yet integrated with GPU model publication."

## Files

* `proof.py`: 2048-bit Schnorr proof of possession with challenge bound to job,
  nonce, timestamp, and signed credential.
* `issuer.py`: registrar checks original ACL and Merkle provenance; stores private
  owner-to-credential mapping separately.
* `gateway.py`: no identity ACL; checks proof, signature, one-time grant state.
* `demo.py`: demo with absence-of-literal-identifier checks.
* `benchmark.py`: raw timings and summary; no GPU use.
* `tests/`: security/regression tests.
