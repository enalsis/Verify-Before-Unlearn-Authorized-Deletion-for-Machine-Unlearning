# Verify Before Unlearn — cross-process authorization benchmark

## Purpose and honesty boundary

This research extension directly addresses the reviewer critique by testing **whether the signed, execution-bound credential has measurable advantages against strong, stateful, policy-equivalent alternatives**. It does **not** assume an advantage in advance.

It incorporates the **real V6 `AegisU` authorization gateway**, the **real V6 B4** implementation, and two *new prototype credential adapters* layered on **B4's actual request-admission policy**:

- **B4**: stateful opaque token, ACL, provenance, expiry, replay and epoch checks.
- **JWT**: Ed25519-signed JWT-format claims with `jti`, job, model, record, epoch, expiry and request digest. Lightweight standards-inspired token format, **not a full OAuth or OIDC provider**.
- **MacaroonStyle**: HMAC chained caveat capability with the same claims. An experimental **macaroon-style** implementation, **not a standards-compliant or independently audited Macaroons implementation**.
- **Verify Before Unlearn**: the existing signed execution certificate verified by the V6 gateway.

The JWT and macaroon-style adapters perform **atomic B4-state and credential-state consumption in one SQLite transaction**, with the same B4 permission/epoch checks. Importantly, none of the methods is deliberately handicapped on revocation or replay.

## Requirements

Python 3.10+, `cryptography`, `pytest`, `matplotlib` and the V6 package requirements. For the existing GPU package, use its already-installed CUDA PyTorch. **This specific authorization benchmark runs on CPU** and needs no GPU; your GPU can remain available for subsequent real execution experiments.

## Run

From `Aegis_U_V6/`:

```bash
source .venv/bin/activate  # if your venv exists
python -m pip install -r requirements.txt
python -m pip install pytest matplotlib
bash distributed_benchmark/run_quick.sh
```

Longer run:

```bash
PYTHONPATH=src:. python -m distributed_benchmark.benchmark \
  --repetitions 100 --seed 42 --out results/distributed_authorization
PYTHONPATH=src:. python -m distributed_benchmark.plot \
  --out results/distributed_authorization
```

Package results:

```bash
zip -r vbu_distributed_results.zip results/distributed_authorization
```

Upload that ZIP to this conversation for statistical analysis.

## Scenarios

1. Legitimate certificate consumption: success and latency.
2. Replay of an already-consumed approval: reject.
3. Revocation after issuance: reject.
4. Tampered or mismatched job token: reject.
5. Issuing-authority unavailable **for offline signature verification only**: check whether credential can be verified without issuer lookup. This does **not** test successful model execution during a true network outage.
6. Eight concurrent attempts from **four independent Python worker processes** sharing the durable SQLite state: exactly one may succeed.
7. Revocation committed before protected event: reject. This is a **deterministic ordering test**, not a concurrent publication linearizability proof.

## Output

- `raw.csv` — each run, each method, each scenario, latency and outcomes
- `summary.csv` — grouped means and latency summary
- `metadata.json` — configuration and limits
- `authorization_latency_boxplot.png` — per-method authorization time distributions
- `acceptance_heatmap.png` — acceptance per scenario

## Essential limitations for the paper

- **All gateways run as distinct local Python processes, but share one local SQLite file**, not independent network hosts. This tests cross-process concurrency, not true geographically distributed consistency.
- **No GPU unlearning or real model publication occurs** in this experiment; the execution gateways perform the V6 simulated protected authorization event.
- The signed certificate and signed JWT both support local signature checks, but **neither can guarantee revocation or single-use without consistent shared state**.
- B4's opaque token cannot be authenticated by signature alone, but B4 can still validate it by consulting its shared DB. A signing-key check alone is **not equivalent** to successful execution authorization.
- True issuer-service outage is **not** simulated; the code tests offline credential-signature verification only.
- The JWT and macaroon-style adapters have a stateful compatibility layer that adds overhead; **do not interpret their measured admission latency as a fair token-encoding head-to-head**. The existing 1,000-pair B4-vs-Verify Before Unlearn admission experiment remains the cleaner direct admission comparison.
- These experiments may show **equivalent security**, not an advantage. Do not invent improvement claims from design features alone.

## Suggested paper interpretation

A cross-process test can establish whether a design enforces the expected single-use and epoch safety properties under a shared transactional authorization state. However, because all alternatives can implement similar guarantees, this benchmark **does not establish new cryptographic primitives or an inherent security advantage** for Verify Before Unlearn. The research contribution may remain a domain-specific architecture with formally analyzed request-to-execution semantics, subject to the limitations above.
