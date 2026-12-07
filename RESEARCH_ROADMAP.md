# Aegis-U — Requirements for a genuine final research submission

This is the strongest **tested** release obtainable from the present artifacts,
not a claim that all open problems have been solved.

| Item | Implemented in V3? | Evidence / what remains |
|---|---|---|
| 4-dataset ResNet18 data, 5 seeds | Imported/analyzed | GPU results supplied by user; no GPU rerun |
| Signature and per-record authorization | Yes | Existing tests |
| Cryptographic training-record membership | Yes | Merkle witness and snapshot authority tests; honest ingestion assumed |
| Expiration, replay, epoch revocation | Yes | State-based tests and baseline comparisons |
| One-time execution authorization | Simulated | SQLite transaction and bounded state exploration |
| Strong B3 stateful ACL baseline | Yes | Same-case evaluation |
| Strong B4 ACL + provenance baseline | Yes | Same-case evaluation; may tie Aegis-U |
| Attack taxonomy and ablation | Yes | Deterministic functional attacks, not independent red-teaming |
| Loss-based membership inference | Yes | Evaluation of forgetting downstream only |
| Exact retrain reference | Yes | GPU training results imported |
| Shard ensemble | Yes | Not full sliced SISA; 250 deletions hit all shards |
| Comprehensive loss calibration / LiRA | No | Need shadow models and a well-powered privacy analysis |
| TLA+ TLC result | Not established | Install TLC; run model; retain log and version |
| Tamarin formal proofs | Not established | Complete honest/untrusted parties, epoch and injectivity model; run prover |
| Ingestion attestation | No | Trusted pipeline and signed training manifest needed |
| Independent adaptive red team | No | Budget queries, attacker capabilities and held-out attacks |
| Cross-service deployment atomicity | No | Require durable outbox, idempotent worker and model-publish transaction |
| Published baselines reproduced | No | Reimplement and rerun on exactly matched split/budget |
| Blind review and external replication | No | Independent experimental replication required |

**Do not label any items marked No as complete.** Treating a model checker
artifact as proof without actually running the verifier invalidates the claim.
