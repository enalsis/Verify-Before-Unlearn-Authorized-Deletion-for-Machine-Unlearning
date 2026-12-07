# Remaining scientific/engineering boundaries — V6

| Feature | Status | Required evidence before a stronger claim |
|---|---|---|
| PyTorch memory-aware fitting | Implemented, CPU tested | RTX 3080 Ti + 24 GiB host RAM measurements |
| Per-epoch progress and resumable optimizer/RNG | Implemented, tested | Interruption mid-epoch followed by restart on GPU |
| Existing authentication, provenance, replay and revocation gate | Preserved, regression-tested | External adversarial audit, compromised-key assumptions |
| Full 250-record comparative unlearning | Included | GPU run using V6 config |
| Single-request certificate-gated exact retraining | CPU smoke-tested | 20 matched V6 GPU gated runs |
| Artifact integrity and exclusion metadata | Implemented, smoke-tested | Independent training-data ingestion evidence / third-party attestation |
| B4 vs Aegis-U admission time | Implemented and locally smoke-tested | 100+ repetitions on same target host with confidence intervals |
| TLC | Included; V5 historical logs only | Execute current model configs and preserve logs |
| Core Tamarin | Included; V5 historical logs only | Run and preserve current transcripts |
| Dynamic revocation Tamarin | Individual lemma runner implemented | Every lemma must be *verified*; timeout is incomplete |
| Multi-record, multi-version gated publication | Not implemented as transaction | Separate new design, proofs, concurrent update tests |
| Distributed exactly-once semantics | Not guaranteed | Transactional architecture and failover testing |
| Cryptographic proof of forgetting | Not implemented | SNARK/TEE/other independently validated mechanism |
| Trusted data-ingestion provenance | Assumed, not proved | Data ingestion attestations, threat model and audit |

**Scientific honesty:** No credible implementation can claim absolutely no
remaining security assumptions, no possibility of memory exhaustion, or that a
proof automatically covers its deployed Python code.
