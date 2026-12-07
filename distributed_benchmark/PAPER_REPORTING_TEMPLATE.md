# Suggested results reporting: no invented evidence

Report the security outcomes from `summary.csv` as a distinct **cross-process authorization microbenchmark**. Distinguish those results from the prior B4-vs-Verify Before Unlearn **admission-only** study and from the separate GPU model-unlearning study.

Main paper table columns:

| Scenario | B4 | JWT-format | HMAC caveats | Verify Before Unlearn |
| --- | --- | --- | --- | --- |
| Valid operations accepted | measured | measured | measured | measured |
| Post-revocation operations accepted | measured | measured | measured | measured |
| Concurrent successful uses (out of 8) | measured | measured | measured | measured |
| Modified job token accepted | measured | measured | measured | measured |
| Offline cryptographic verification possible | no (opaque) | yes | yes | yes |
| Median verification + state-check latency | measured | measured | measured | measured |

Do **not** claim that offline signature verification proves continued authorization; replay and revocation require shared state and consistent serialization. Do **not** call the single-host SQLite trial a network-distributed publication benchmark. Do not claim superiority if the comparators match.

Potential next extension: a real networked gateway + durable publication transaction involving a queued GPU job and adversarial revocation, with a protocol design (and corresponding formal model) for publication linearization.
