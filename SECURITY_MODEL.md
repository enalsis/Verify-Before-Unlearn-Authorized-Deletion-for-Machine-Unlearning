# Aegis-U Security Model and Proof Obligations

## Actors

- Data contributors and delegated deletion requesters (principals).
- Trusted enrollment / ingestion and policy authority.
- Admission gate and its durable ledger (SQLite in prototype).
- Downstream training / unlearning operator.
- Adversary controlling network requests, public records, arbitrary ineligible
  accounts, and arbitrary sample content, but not trusted signing keys or DB writes.

## Trust assumptions

1. Ed25519 signature scheme is existentially unforgeable under chosen-message
   attack and registered keys are bound to the intended principal.
2. SHA-256 is collision-resistant, and signed Merkle roots correspond to
   genuine dataset ingestion (the root is not an attestation of real training).
3. The principal-per-record authorization registry correctly encodes rights;
   user identity is not a claim of legal ownership.
4. SQLite serialized write transactions are correct, crash-safe and not bypassed.
5. The unlearning engine cannot be invoked through unauthorized interfaces.
   **Assumption 5 is NOT satisfied end-to-end by this benchmark**: certificate
   consumption and model retraining are distinct experimental procedures.
6. The adversary cannot replace the authority's public key, change the
   policy DB directly, or steal either the authority or requester's key.

## Assets and goals

- No unauthorized deletions of protected training records.
- Request and model identifiers cannot be switched after approval.
- The same certificate cannot be executed more than once.
- A revoked authority cannot be reused by consuming a previously admitted
  certificate (subject to the linearization point of the execute transaction).
- Legitimate request availability (a liveness/fairness goal) is desirable;
  it is not established by invariant safety checks.

## Abstract invariants

Let R be a request, c an admitted certificate and S a system state.

**Execution soundness**:

    G(Execute(c) -> ValidSignature(c) and BoundTo(c,R)
                   and AuthorizedAtExecution(R,S))

**At-most-once**:

    forall c: ExecutionCount(c) <= 1

**No stale approval**:

    G(Execute(c) -> c.epoch == CurrentEpoch(c.target))

**Snapshot binding**:

    G(Admit(R) -> VerifyMerkle(R.record, R.snapshot_root)
                  and VerifyAuthoritySignature(R.snapshot_root))

**Completeness under availability** (not proved):

    Legitimate(R) and ReachableProvider -> eventually Admitted(R) or Review(R)

## What existing validation proves

- Unit tests exercise actual cryptographic operations and state transitions
  for finite samples.
- `formal/bounded_model.py` exhaustively explores its *small finite abstract*
  state space. It proves the scripted invariants for that abstraction only.
- TLA+ models are specifications, not verified until checked with TLC.
- No symbolic Dolev-Yao / computational proof, verified ingestion provenance,
  legal rights assurance or end-to-end deployment guarantee is provided.

## Attack cases and exclusions

Tested: impersonation, wrong record, wrong model, modification, expiry,
replay and authorization revocation. Untested: stolen keys, malicious trusted
administrators, audit log tampering, side-channel leakage, key rotation races,
credential recovery, network denial-of-service, correct request but unsafe
unlearning algorithm, and multi-provider/legal rights conflicts.

## Proof plan

1. Model signed certificates, epochs and nonces symbolically in Tamarin.
2. State and attempt proofs for authenticity, authorization soundness,
   target binding, injective execution agreement, and replay resistance.
3. Link the symbolic proof to the concrete implementation with refinement
   and contract testing; fail closed on unknown key/version states.
4. Integrate a durable outbox and a pinned model artifact hash, then prove
   that every deployed derived model is attributable to an authorized job.

## Extended experimental research components

- `advanced.py` implements a **shard ensemble** with partial retraining of
  affected shards, and a baseline loss-based membership inference attacker.
  The shard implementation does not implement the full checkpoint-sliced
  published SISA construction.
- `adaptive.py` generates many mutated signed-request scenarios. Mutation
  tests are useful regression coverage but do not establish cryptographic
  security against arbitrary computationally bounded adversaries.
- `execution.py` demonstrates staged checkpoint digest checking, a durable
  local journal, one-time gateway consumption, and atomic pointer publication.
  It does not guarantee a distributed atomic transaction or that the checkpoint
  actually satisfies a forgetting guarantee.
- `formal/AegisU_Auth.spthy` is a candidate Tamarin symbolic authentication
  model and currently states *only* signed request agreement. As of packaging,
  Tamarin and TLC were unavailable here; neither file's proof was certified.

## Outstanding high-impact research work (do not silently claim complete)

Independent review of Tamarin/TLC results, end-to-end model-checker refinement,
trusted training ingestion, resistant key handling and rotation, real legal
rights representation, production crash recovery, privacy-preserving proofs,
and sophisticated attack baselines from published literature. These are not
provided as solved theorems by the package.
