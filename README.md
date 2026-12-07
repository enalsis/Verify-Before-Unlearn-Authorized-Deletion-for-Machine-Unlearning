# Verify-Before-Unlearn: GPU-enabled reproducible research package

This package implements **pre-unlearning request authentication** backed by
signed dataset commitments and per-record authorization, and evaluates its
security and downstream utility on multiple image datasets.

**Important:** The repository is research software, not production security
infrastructure; only the bounded finite-state model was executed in this
workspace. TLA+ and Tamarin files are provided as proof candidates and require
independent model-checker runs; successful model checking is not a computational
security proof. No GPU training was performed in this workspace.

## Contents

| Component | Implementation / entrypoint | Notes |
|---|---|---|
| Ed25519 signed requests | `src/aegisu_gpu/security.py` | identity authentication |
| Merkle record commitments | `security.py`, `registry_bridge.py` | depends on honest training registry |
| Authorization + epoch revocation | `security.py` | record-level policy |
| Single-use certificate | `security.py` | SQLite serialized writes |
| Recoverable publication demo | `execution.py` | journal + digest, not distributed ACID |
| Signature-only / ACL baselines | `bench_security.py` | deliberately limited baselines |
| Adaptive mutation attacks | `adaptive.py` | 10 mutations, replay, owner mismatch, revocation |
| Exact reference retraining | `experiment.py`, `training.py` | retrain full retained dataset |
| Approximate unlearning | `experiment.py` | retained-data fine-tuning |
| Shard model retraining | `advanced.py` | independent shards; NOT full sliced SISA |
| Membership inference | `advanced.py` | balanced loss-based AUROC + bootstrap CI |
| Metrics and analysis | `metrics.py`, `analyze.py` | retained/forget/test metrics |
| Small-state formal checker | `formal/bounded_model.py` | exhaustive small abstraction |
| TLA+ state machine | `formal/AegisUMulti.tla` | TLC needs separate installation/run |
| Tamarin symbolic candidate | `formal/AegisU_Auth.spthy` | must check syntactic validity / proofs with Tamarin |
| Unit/integration tests | `tests/` | automated CPU validation |

## Datasets and models

`digits`, `mnist`, `fashion_mnist`, `cifar10`, `cifar100`, `svhn`.
Neural classifiers: compact CNN, ResNet-18. Training supports CUDA, AMP,
channels-last, TF32, pinned-memory loaders, multiple workers, multiple seeds,
and deterministic modes. Dataset downloads require network access on your GPU
machine.

## Setup on NVIDIA GPU

1. Python >= 3.10 (3.11 preferred), NVIDIA drivers and CUDA-compatible PyTorch.
2. Install PyTorch + torchvision using the **official selector** at
   https://pytorch.org/get-started/locally/ (do not blindly install a CUDA wheel).
3. `pip install -r requirements.txt`
4. `python -c "import torch; print(torch.cuda.is_available(),torch.cuda.get_device_name(0) if torch.cuda.is_available() else '')"`
5. `python -m unittest discover -s tests -v` (Linux/macOS: `PYTHONPATH=src python -m unittest discover -s tests -v`).

The runner sets no automatic GPU memory limit. Reduce batch size to 64 or 128
for cards with limited VRAM. Running 5 datasets x 5 seeds with exact retraining
and sharded retraining entails many full training jobs; budget GPU time accordingly.

## Run: functional smoke test

```bash
bash configs/full_cpu_smoke.sh
python analyze.py --results results/full_cpu_smoke
```

## Run: multi-dataset research benchmark

```bash
bash configs/full_gpu.sh
```

For a single GPU trial:

```bash
python run.py --datasets cifar10 --model resnet18 --seeds 42 43 44 \
  --epochs 30 --retrain-epochs 30 --finetune-epochs 5 \
  --sisa-shards 4 --mia --mia-examples 1000 \
  --adaptive-mutations 100 --forget-count 250 --registry-limit 0 \
  --batch-size 128 --workers 4 --download --output results/cifar10
python analyze.py --results results/cifar10
```

Add `--no-save-weights` for less disk usage. Use `--skip-finetune` to omit
approximate unlearning; use `--sisa-shards 0` to omit shard retraining. If
reproducibility is critical, use `--deterministic --no-amp` and record the GPU
model, PyTorch/CUDA versions, and driver.

## Outputs

- `results/<name>/summary.csv`: metrics per dataset/seed.
- `attack_summary.csv`: per-scenario attack comparisons.
- `<dataset>_seed<seed>/adaptive_attack_cases.csv`: mutation outcomes.
- `details.json`: seed, data sizes, accuracy, loss, environment, training history.
- `original.pt`, `exact_retrain.pt`, `finetune.pt`: model checkpoints unless disabled.
- `aggregate.json` plus figures: aggregated data with uncertainty across seeds.
- Formal state-checker result printed as JSON by `python formal/bounded_model.py`.

### What the empirical metrics mean

A low *false acceptance rate* applies only to tested attack scenarios.
A high *membership-inference AUROC* means the loss score separates held-in
and held-out data; 0.5 is random guessing. For forgetting, compare the
unlearned model with an exact-retraining reference on identical examples.
MIA here is a baseline attack, **not** a proof that the data has been erased.
A single forgotten point (or small number of points) yields wide uncertainty.

`shard_update_seconds` measures retraining of affected shards, while
`shard_full_seconds` measures training all original shard models. The
shard-ensemble regime is distinct from exact full-model retraining, so
report utility differences rather than treating them as the same model.

## Formal methods

```bash
python formal/bounded_model.py
bash formal/run_formal.sh
```

`run_formal.sh` executes bounded checking and conditionally invokes TLC and
Tamarin when present. You must inspect and discharge proof obligations before
asserting symbolic protocol security. The Tamarin candidate models signature
agreement only and does **not** model epoch revocation or injective replay
protection yet. See `SECURITY_MODEL.md` for assumptions and research limitations.

## Reproduction caveats

- Registry ownership in benchmarks is **synthetic**, not a claim of true legal
  ownership. Registered membership is not cryptographic evidence of actual
  consumption in training without attested ingestion.
- The checkpoint publication demo uses staged artifacts and a journal but is
  not an atomic cross-database / filesystem transaction. Model artifacts are
  assumed correct; the gateway does not prove successful forgetting.
- The fitted original model, approximate fine-tuning, and exact retraining
  are distinct experiments. The prototype's training orchestrator does not
  automatically publish the retrained weights through the gate.
- Current attacks are deterministic mutation tests; adaptive gradient-based
  optimization against an internal heuristic detector is not applicable to
  the cryptographic verifier and is not claimed.
- Checkpoints can be large. Log all failed experiment cases; a run is not
  validated if `failures.json` is nonempty.

---

## V2: final research-candidate extension (added in this package)

**This is a reproducible research candidate; it is not a fully proven, publication-certified system.** The original GPU training code and all five-dataset runs are preserved. The `results/prior_gpu/` folder contains the user's previously run GPU outputs, not fresh model training from this CPU environment.

### One-command validation of the security extension

```bash
bash configs/final_validation.sh
```

This executes the Python test suite, 300 real gateway challenge requests (280 attacks and 20 legitimate), 24-worker concurrent admission/execution stress tests, cryptographic provenance and request validity checks, read-only single-gate ablations, a registry scaling benchmark with 32 to 2048 records, the abstract finite-state checker, a formal-tool availability audit, and a research report built from the prior five-dataset GPU runs.

Files generated:

- `results/final_security/security_challenges.csv`, `validation.json`, `scaling.csv`
- `results/ablation/ablation.csv`, `ablation_summary.csv`
- `results/formal_evidence.json` (records pass/fail/unavailable **without silently treating missing tools as passing**)
- `results/final_report/RESEARCH_REPORT.md`, `dataset_metrics.csv`, `paired_differences.csv`, and plots

### Repeat all GPU datasets from scratch (optional, computationally expensive)

```bash
bash configs/full_gpu.sh
```

All original training and forgetting code is preserved. Repeat with the same configuration and seeds for a replication rather than a new experimental condition. It requires dataset download access and a working CUDA PyTorch installation. The final security suite is CPU-side; cryptographic request checks are not neural-network operations and do not benefit materially from GPU.

### Mechanized formal verification

Run the bundled checker and audit:

```bash
PYTHONPATH=src python formal/run_and_record.py results/formal_evidence.json
```

To run TLC, install Java + TLC and set `TLC_JAR=/absolute/path/to/tlc.jar`. To attempt the supplied candidate Tamarin model, install `tamarin-prover`. Any failed proof or syntax error will be recorded as **failed**, not passed. The Tamarin specification has not been independently completed or proven here. This package includes a *candidate* symbolic model, not established universal computational security.

### Security ablation interpretation

The ablation suite makes **read-only counterfactual decisions** from checks extracted from the actual gateway's underlying cryptographic evidence and SQLite registry. It is not an insecure gateway deployed for unlearning. Each variant deliberately omits one gate; it demonstrates functional necessity under matched attack fixtures, not proof of a cryptographic security theorem.

### Assumptions and non-goals

- Registration integrity is assumed. Merkle proofs cannot prove that the provider honestly trained on the registered dataset.
- Real-world legal deletion rights are not verified by software. The ACL represents a simulated trusted policy decision.
- The 280 attack instances are scripted and correlated; no claim of universal resistance or fully adaptive white-box attack robustness is made.
- The shard ensemble is not complete sliced SISA, and fine-tuning is not a certified unlearning method.
- An executed certificate permits a downstream operation but does not prove successful forgetting.
- The checkpoint publisher supports recovery for the post-consumption/pre-journal crash window. It is not a distributed transaction and cannot guarantee policy-correct cross-service publication.
- Training seeds, datasets, CUDA device, batch sizes, and metrics for the GPU experiment are recorded in `results/prior_gpu/run_config.json` and `results/prior_gpu/summary.csv`.

**Recommended scope for a paper:** prove pre-unlearning admission soundness under authenticated provenance/authorization assumptions. Report model forgetting strictly as contextual downstream validation, never conflate it with request legitimacy.

---

## V3: strengthened research comparator package (four datasets, no SVHN)

**The new release explicitly avoids overstating novelty.** A real stateful ACL
baseline and a provenance-enhanced baseline are included to isolate where the
full gateway adds value. Read `RESEARCH_SECURITY_CLAIMS.md` and
`RESEARCH_ROADMAP.md` before preparing a paper.

```bash
bash configs/v3_validation.sh
```

This runs the unit tests, small-state checker, B1–B4 challenge comparisons,
four-dataset statistics, and formal-tool audit. Dataset-specific raw results
come from the *latest* uploaded 20-run GPU CSV and intentionally exclude SVHN.

Security benchmark output: `results/v3_bench/cases.csv`, `metrics.csv`,
`metrics.json`. Four-dataset report: `results/v3_report/FOUR_DATASET_REPORT.md`.
The B4 admission baseline is expected to tie the full gateway on some or all
scripted request conditions. This is a meaningful control, not a failed test.

Formal candidate specifications are provided, but the presence of `.tla` and
`.spthy` files is not evidence of completed formal verification. Run and retain
TLC and Tamarin transcripts separately on a machine with these tools installed.

For NVIDIA GPU retraining of **only four datasets**, edit or run the following
configuration (this is a new experiment, not required to reproduce the
imported 20-run results):

```bash
python run.py --datasets mnist fashion_mnist cifar10 cifar100 \
  --model resnet18 --seeds 42 43 44 45 46 --epochs 30 --retrain-epochs 30 \
  --finetune-epochs 5 --batch-size 128 --workers 4 --forget-count 250 \
  --registry-limit 0 --mia --mia-examples 1000 --adaptive-mutations 100 \
  --sisa-shards 4 --download --output results/four_dataset_rerun
```

## V4 strict formal verification extension

The complete V4 specification and strict verification runner are documented in
`FORMAL_VERIFICATION.md`. Execute `bash formal/run_strict.sh`. Unlike the V3
runner, the V4 command fails when TLC/Tamarin are absent or any named lemma
is not verified. It reports raw proof output under `results/formal_v4/`.
