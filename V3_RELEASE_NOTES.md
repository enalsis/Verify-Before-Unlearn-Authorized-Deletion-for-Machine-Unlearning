# Aegis-U V3 release notes — November 2026

## What changed relative to V2
- Separate B3 stateful-ACL and B4 stateful-ACL-plus-signed-provenance policies.
- Shared 11-scenario functional benchmark, including admission and execution
  attacks, with results separated by decision phase.
- Four-dataset report generated from the user's latest 20 completed GPU runs.
- No SVHN data included in the V3 four-dataset report.
- Malformed base64 signatures now fail closed rather than raising a decoder
  exception in the shared signature verifier.
- Tests added for new comparator behavior and malformed cryptographic inputs.
- Reproducible `configs/v3_validation.sh` and security-claim/roadmap documents.

## Evidence from the executed environment
- 34 automated tests passed.
- Bounded model: 42 reachable states and 57 transitions, no safety-invariant
  violations under its idealized assumptions; deliberately unsafe model yields
  a revocation counterexample.
- New challenge benchmark: 11 templates x 12 repetitions = 132 cases, including
  120 malicious/invalid and 12 legitimate. **B4 ties Aegis-U** on the challenge
  suite; see `results/v3_bench/phase_metrics.csv`.
- The four-dataset GPU report uses 20 **previously uploaded** runs, not newly
  executed GPU training.
- TLC and Tamarin are unavailable here and **not proved**.

## What remains outstanding (must not be called complete)
- Full independently checked Tamarin/TLC proof, formal reduction, realistic
  ingestion attestation, outside adaptive red-team evaluation, competitive
  published baselines, legal authorization trust, cross-service atomicity.
- Privacy attacks beyond a loss-based membership-inference baseline, full
  sliced-SISA, and downstream unlearning guarantees are not completed.

**Conclusion:** V3 is a reproducible, improved research candidate. It is not
certified production security software or a finished formal-methods proof.
