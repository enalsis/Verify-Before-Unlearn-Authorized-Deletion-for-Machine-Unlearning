# Aegis-U V6 — memory-aware reproducible research candidate

V6 consolidates V5 and adds restartable, instrumented training; a complete-result
GPU launch profile for **24 GiB system RAM / RTX 3080 Ti 12 GiB VRAM**;
certificate-gated exact retraining; a same-fixture B4-vs-Aegis-U latency
microbenchmark; and separately auditable Tamarin dynamic-revocation lemmas.

**It is not a production-certified deletion service or a complete symbolic
proof of dynamic revocation.** Tamarin extension proof success must be established
by executing the model and inspecting the logs. Authenticated provenance
requires trusted initial data ingestion. No guarantee can prevent all GPU/host
OOM failures when memory is shared with other processes.

## Supported research experiments

1. Four datasets: MNIST, Fashion-MNIST, CIFAR-10, CIFAR-100 (SVHN excluded).
2. Five seeds: 42–46; ResNet-18; 30 epochs; 250 record deletion comparison.
3. Original / exact retrain / fine-tuning / 4-shard baseline; MIA and scripted attacks.
4. Strong B1/B2/B3/B4 policies and Aegis-U side-by-side decision comparison.
5. Fully executed **one authorized record per model version**: certificate-gated
   fresh exact retraining and publication. This is distinct from the 250-record
   comparison pipeline; do not conflate their evaluation results.
6. TLA+/TLC finite-state checks; Tamarin base symbolic model; isolated dynamic
   revocation diagnostic; certificate recovery and concurrency tests.

## Installation

Use a Python version compatible with your installed CUDA-enabled PyTorch.
Install the CUDA/PyTorch build from https://pytorch.org/get-started/locally/,
then `pip install -r requirements.txt` (torch/torchvision must be compatible).
You can use a virtual environment; do not run training as root.

## Recommended 24 GiB RAM settings

- Batch size **128**, worker processes **2**, AMP enabled, channels-last enabled.
- For repeated worker crashes use `--workers 0`. For CUDA OOM lower batch to **64**;
  because that changes experiment configuration, use a fresh output directory.
- `persistent_workers=False` prevents keeping worker copies alive after each epoch.
- Epoch checkpoint files include optimizer and RNG states; they can be large.
  Ensure disk free space is sufficient. Files are local **trusted** artifacts,
  not safe inputs from arbitrary strangers.
- On a shared machine check `free -h`, `df -h`, and `nvidia-smi` before a full run.
  Do not launch two heavyweight GPU training programs simultaneously.
- The program intentionally serializes dataset/seed experiments.

## Run full 4-dataset GPU study

```bash
bash configs/v6_24gb_4dataset.sh
```

The launch profile saves an epoch checkpoint after every epoch and prints
`EPOCH stage=...` progress. Run the same script again after an interruption:
completed dataset/seed pairs are skipped and incomplete original/retrain stages
resume (subject to the matching experiment configuration). The `summary.csv`
and `summary.json` files are reconstructed from completed runs.

## Run actual authorized unlearning / publication

```bash
bash configs/v6_gated_24gb.sh
```

For a very small smoke test without downloaded image datasets:

```bash
PYTHONPATH=src python -u run_gated_gpu.py --datasets digits --model cnn \
  --epochs 1 --batch-size 64 --workers 0 --registry-limit 32 \
  --epoch-checkpoints --resume --output results/v6_smoke
```

This gated driver is single-request exact retraining, not 250 separate
certificate-checked retraining operations. It cannot securely recover an
already-consumed certificate journal by deleting its database: such cases fail
closed and require audited manual recovery.

## Matched authorization latency: B4 vs Aegis-U

```bash
PYTHONPATH=src python -m aegisu_gpu.latency_baselines \
  --out results/v6_latency --repetitions 100 --warmup 20
```

This compares **admission latency** only, not network latency, GPU execution,
or equally rich output artifacts. Record the CPU, OS, storage and filesystem.

## Security and formal verification

```bash
PYTHONPATH=src python -m pytest -q tests
python formal/verify_all.py --out results/formal_v6 --timeout 3600
python formal/diagnose_revocation.py --timeout 1800 \
  --out results/formal_v6/revocation_diagnostic
```

TLC requires Java + included or specified TLC JAR. Tamarin requires an installed
`tamarin-prover` executable. Do not mark any proof verified if it timed out.
`diagnose_revocation.py` produces per-lemma transcript files and a SHA-256
model hash so proof-search bottlenecks can be isolated without weakening the
security lemma. The existing V4/5 logs remain **historical**, not proofs of
changed V6 code or a revised formal theory.

## Interpretation and explicit scope

- Security rates are from repeated scripted challenges, not proof against
  independent unknown adversaries.
- B4 may tie with Aegis-U on false acceptance; admit this in the paper.
- A near-chance MIA AUC does not constitute a cryptographic forgetting proof.
- Merkle membership establishes committed registry membership, **not** that
  the registered sample was honestly included in actual training.
- A verified formal model only proves its stated assumptions and transitions.
- SQLite and filesystem publication are not an atomic distributed transaction.
- Single-record gated execution does not implement multi-request batch
  authorization; all deletion-workload comparisons must be labeled correctly.
- Full four-dataset GPU and Tamarin checks must be run on your machine.

See `RESEARCH_LIMITATIONS_V6.md` and `V6_VALIDATION.json` for exact claims.
