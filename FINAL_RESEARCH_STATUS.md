# Aegis-U V5 Research Candidate: Evidence and Limitations

## Included
- Existing four-dataset GPU benchmark and historical results, unchanged.
- Original admission security gateway, cryptographic evidence and transaction-guarded execution.
- V3 stronger stateful authorization/provenance baselines.
- V4 TLA+/Tamarin models plus user-generated successful logs (in `evidence/user_v4`).
- V5 publisher recovery hardening, checkpoint validator interface, malformed input regression tests, two additional TLC scenarios, SHA-256 proof-input manifest.
- New dynamic-revocation Tamarin specification, **NOT YET PROVED**, included in strict verification run.
- Strict proof runner exits nonzero for missing/failed/time-out checks.

## Not claimed proven
- The newly added dynamic-revocation Tamarin model must be executed and independently validated on your Tamarin installation; earlier V4 results do not cover it.
- Computational unlearning/privacy guarantees or semantic verification of checkpoint content.
- Integrity of data ingested into the training registry without independently attested ingestion.
- Distributed exactly-once publication under machine/node crashes.
- Model-to-production implementation refinement proof.
- Security against arbitrary adaptive attacks or malicious authorized owners.

## Commands
```bash
python -m pytest -q tests
python formal/verify_all.py --out results/formal_v5 --timeout 900
bash configs/v3_validation.sh
```

**Important:** Previous TLC/Tamarin successful logs apply only to their archived V4 model hashes.
New V5 configurations must be executed and are not automatically covered by those results.

## End-to-end integration
`run_gated_gpu.py` performs model training, valid single-record request admission, exact retraining on an ID-filtered retained dataset, checkpoint creation, certificate consumption and crash-recoverable publication. A one-epoch Digits CPU smoke run passed. Multi-record atomically authorized unlearning, independent proof of forgetting and distributed publication still require additional designs; they are **not implied** by this demonstration.
