# Aegis-U V3 — Formal security claims, assumptions and limitations

## Scope
The object being authenticated is a **deletion request**. This is not a
certificate that the model has actually forgotten the deleted information.

## Request and trust model
- `r` contains `(principal, model, dataset_version, record_id, permission_epoch,
  nonce, issued_at)` covered by an Ed25519 signature.
- `w` is a Merkle inclusion witness under a signed training-snapshot root.
- The authority's public key and the user's registered public key are trusted.
- Training ingestion must accurately register actual training records; a
  fraudulent ingestion authority is outside the current guarantee.
- Authorization policy correctly represents deletion authority; cryptography
  does not establish legal ownership.
- SQLite remains durable and correctly serializes admission/consumption; key
  compromise and a malicious privileged host are outside the model.

## Formal admission predicate
`Admit(r,w,s) = SignatureValid(r) & SnapshotAuthentic(r) &
MembershipValid(r,w) & Authorized(r,s) & EpochCurrent(r,s) & Fresh(r,s) &
NonceUnused(r,s)`.

## Claimed safety properties (conditional proof obligations)
1. **No unauthorized execution:** every recorded `Execute(job)` is preceded
   by an authorized admission for the same principal, record, model and version.
2. **Post-revocation safety:** execution must be refused if the associated
   authorization becomes inactive or its epoch changes after issuance.
3. **At-most-once:** every operation ID may transition to `EXECUTED` at most once.
4. **Target binding:** changing any signed request target or any signed
   certificate target invalidates verification.
5. **Provenance soundness relative to the registry:** a request for a record
   without a valid authenticated inclusion witness is never admitted.

### Proof sketch, not a mechanized proof
Given (a) Ed25519 EUF-CMA unforgeability, (b) collision/second-preimage
resistance of SHA-256, (c) trusted registry correctness and key ownership,
(d) serialized transactional consumption, and (e) an execution engine that
only accepts valid unconsumed certificates and rechecks epochs, a successful
execution must be backed by a signed, authorized, uniquely consumed request.
This is **not** a complete cryptographic game proof. Precise state models,
attacker capabilities, revocation races, and key-compromise behavior still
require mechanized or manual discharge.

## Evidence levels
- Unit/integration tests: empirical correctness for the tested cases.
- Python bounded checker: exhaustive only for the tiny abstract state domain.
- TLA+: specification included; verified only if TLC output logs demonstrate it.
- Tamarin: candidate symbolic model included; claims must not be labeled
  mechanized until a real Tamarin run succeeds.
- Model forgetting: exact retraining reference and MIA experiments; separate
  from request-authentication security.

## Critical comparative limitation
A conventional **stateful ACL plus authenticated provenance** baseline (B4)
can make the same admission decisions as Aegis-U on a fixed request benchmark.
Aegis-U must distinguish itself through proof-carrying execution binding,
formal invariants, operational auditability or other demonstrated guarantees,
not by omitting ordinary defenses from comparators.

## Threats to validity
Repeated deterministic attack templates are not independent adaptive attacks;
zero accepted attacks does not imply a 0% population FAR. Each dataset uses
synthetic ownership, therefore variation of image classes cannot establish
cross-domain legal authorization. Incomplete/stale/malicious provenance and
cross-service deployment races remain important unresolved threats.

## Benchmark interpretation detail
The V3 challenge suite deliberately includes both **admission-time attacks**
and **execution-time attacks**. `phase_metrics.csv` is the proper phase-specific
summary. `metrics.csv` aggregates the two operational failure types only as a
functional challenge score; it must not be represented as a population-level
false-admission probability. B4 and Aegis-U are tied on the tested challenges.
