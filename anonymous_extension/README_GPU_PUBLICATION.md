# Optional anonymous GPU model publication

This extension adds `anonymous_extension/gpu_publication.py` and `gpu_demo.py` **without changing any original V6 or anonymous-authorization files**. Keep both old paths intact.

## What now really runs

1. Trusted registrar authenticates the owner's request and proves record registration/ACL using the original V6 code.
2. Anonymous gateway verifies a one-use signed credential + Schnorr knowledge proof, then issues a pseudonymous job-bound certificate.
3. Trusted coordinator resolves the **private** record-to-training-sample mapping in the private registrar domain; the public gateway never sees the real identity, registered record ID, or private key.
4. PyTorch runs **actual exact retraining from scratch**, excluding that one authorized training sample from the training split. Demo supports `digits`, `mnist`, `fashion_mnist`, `cifar10`, `cifar100`. CUDA is enabled through PyTorch when requested.
5. Checkpoint is written to a **nonpublic staging directory** with a content-addressed name. At final publication, one SQLite `BEGIN IMMEDIATE` transaction checks current epoch/status, atomically consumes the certificate, records a publication event, and updates the active model pointer. **Only** `AnonymousPublisher.get_active()` exposes the active checkpoint. A revocation that commits *before* this transaction blocks publication.
6. Public summary and gateway ledger do not include literal principal or record ID.

**Important**: this is a trusted-coordinator application demo, not an adversary-proof or fully networked design. The training dataset, identity-to-sample mapping and private registrar must be protected. A worker can infer information from which samples it receives; anonymizing names does not defeat side channels, membership inference, model inversion, or collusion with the registrar. The current one-time credential is anonymous to the separate gateway but not to the registrar. Publication is *logical* and linearizable under one shared SQLite database; filesystem staging is private and may contain unreferenced files after failed publication. No complete ACID filesystem/database transaction, remote-revocation synchronization or privacy proof is claimed. A signed approval does not prove that any submitted checkpoint actually forgot the data. The included runner performs actual retraining and excludes the registered sample; it is not a general artifact-validating service.

## Installation

From the `Aegis_U_V6` project directory:

```bash
python -m pip install -r requirements.txt
python -m pip install pytest
# Ensure your PyTorch installation supports CUDA (check below), if using GPU.
python -c 'import torch; print(torch.__version__, torch.cuda.is_available())'
```

## Quick functional test (CPU, offline)

```bash
PYTHONPATH=src:. python -m pytest -q anonymous_extension/tests/test_gpu_publication.py
PYTHONPATH=src:. python -m anonymous_extension.gpu_demo \
  --dataset digits --epochs 1 --device cpu --max-train 64 \
  --out results/anonymous_gpu_publication_smoke
```

## Real CIFAR-10 GPU experiment

```bash
PYTHONPATH=src:. python -m anonymous_extension.gpu_demo \
  --dataset cifar10 --data-root data --download \
  --device cuda --epochs 1 --batch-size 128 \
  --out results/anonymous_gpu_publication_cifar10
```

This uses ResNet-18 and a **one-record exact-retraining** job. Increase `--epochs` for a rigorous run, but note that the anonymous credential expires after **3600 seconds** in the current demo; expiry will reject model publication even if training succeeds. For multi-hour retraining, a secure renewal/re-authorization design is required, not an unsafe bypass of expiry.

The demo's default single registered sample is for a functional integration test, **not** a realistic full data ownership registry; the trusted registrar validates it against the registry and an out-of-band trusted sample map. Replace with your actual registered training-data mapping for research deployment. This does not benchmark your prior multi-record unlearning experiments.

## Files produced

- `trusted_legacy.db` and `trusted_identity.db`: private, **sensitive**; DO NOT publish/upload.
- `anonymous_gateway.db`: pseudonymous grant state, publication pointer and audit events.
- `private_staged_artifacts/<digest>.pt`: trained model artifact, **private** staging.
- `public_summary.json`: numeric job result with opaque job ID and checkpoint digest.

Do not upload the private databases or checkpoints if they may expose sensitive training data. For analysis, share only the anonymized `public_summary.json` and tests.

## Tests performed here

- Nine new publication tests: successful publication of bytes; replay rejection; revocation before publication; revocation after staging but before publication commit; forged job binding; eight-worker concurrent single-use; preservation of legacy V6 gateway; missing private sample mapping; real CPU PyTorch training and publication.
- New and prior tests: **98 passed** in the local environment.
- Real offline `digits` PyTorch retraining/publication smoke test passed; CUDA GPU exercise requires your GPU.

## Security model clarification

- `AnonymousGateway.execute()` from the earlier extension remains a **simulated execution event** and is unchanged. Use `AnonymousPublisher.publish()` for the new actual model publication path. Do not call both with the same certificate.
- The *publication linearization point* is the SQLite commit in `publish`. Revocation after commit cannot retroactively prevent that publication. A concurrent revocation and publication is ordered by SQLite's write lock.
- No claim of full requester anonymity or complete end-to-end GDPR erasure follows from these tests.
