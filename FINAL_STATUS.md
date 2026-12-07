# Aegis-U V2: verification and completion ledger

| Component | Implementation | Verification status |
|---|---|---|
| Ed25519 request validation | Actual gateway | Unit-tested |
| Training-record Merkle commitments | Actual gateway | Unit-tested; honest ingestion assumed |
| ACL and epoch revocation | Actual gateway | Unit-tested |
| Replay and tamper resistance | Actual gateway | Scripted attacks; no security reduction |
| Single-use certificate | SQLite gateway | Tested in 24-way races |
| Concurrent admission | SQLite gateway | Tested in 24-way races |
| Publication crash-window recovery | Local checkpoint publisher | Simulated crash test |
| Four-check ablations | Read-only predicate counterfactual | Unit-tested |
| Provenance failures | Missing/corrupt witness and missing record | Tested; malicious ingestion not detectable |
| Attack challenge suite | 14 malicious templates, 20 fixtures each | 280/280 rejected in this runtime |
| Valid user requests | 20 fixtures | 20/20 accepted in this runtime |
| Registry size variation | 32,128,512,2048 records | Measured on CPU |
| GPU datasets | MNIST, Fashion-MNIST, CIFAR-10, CIFAR-100, SVHN | 25 prior user-provided CUDA runs analyzed; not rerun here |
| Utility and unlearning comparisons | Original, retrain, fine-tune, shard ensemble | Existing experiments preserved |
| Membership inference | Loss-based AUROC | Existing experiments preserved; not a forgetting proof |
| Per-dataset paired differences and report | Python reporting script | Generated from 25 user runs |
| Abstract protocol invariants | Exhaustive bounded Python checker | 42 states, 57 transitions; negative control found |
| TLA+ model | Spec included | TLC not run in environment |
| Tamarin model | Candidate specification included | Tool unavailable; **not proven** |
| Production HSM/trusted ingestion | Not provided | Out of scope |
| Full distributed atomicity | Not provided | Out of scope |
| Full SISA sliced algorithm | Not provided | Shard ensemble only |
| Independent adaptive red-team audit | Not provided | Further work |

Research claims must be limited to the verified column, and cannot treat tool absence as a passing proof.
