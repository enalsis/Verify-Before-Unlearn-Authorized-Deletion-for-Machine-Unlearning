# Aegis-U × ICLR 2025 Unlearn and Burn — GPU research extension

This extension is compatible with the **Aegis-U V6** source tree and targets an **RTX 3080 Ti (12 GB VRAM) / 24 GB system RAM** workstation. It provides a repeatable attack reproduction and a separate, fair same-request V6 **B4 vs Aegis-U** authorization study.

## Study design and limitations (READ BEFORE WRITING PAPER)

- `reproduce` runs the **original authors'** `unlearning-cifar10.py`, not a re-created attack. Upstream project: https://github.com/daogaoliu/unlearning-under-adversary . Citation: Huang et al., *Unlearn and Burn*, ICLR 2025. The launcher clones the upstream files separately and records its Git commit. Upstream source and pretrained weights are **not redistributed** in this package.
- White-box and black-box attacks run with the authors' **original pretrained ResNet-18** and their official CIFAR-10 forget indices. The authors' original code writes the **unguarded** post-unlearning accuracy, so this is a reproduction, *not* a numeric comparison to a published defense.
- `security --registry cifar` registers the actual, **original** CIFAR-10 training records using the Aegis-U V6 trusted registry, cross-checks that an official attack artifact exists, records its SHA-256, and exercises **the real V6 `AegisU` and B4 `StatefulPolicy` implementations**. Each request is identical across the two systems.
- The official attack **optimized-image tensor is NOT itself submitted as a signed deletion-request field**, and V6's `execute()` is **a simulated execution authorization event**, not GPU training. The runner **does not execute gradient ascent/retraining behind the certificate gate**. Therefore `security_cases.csv` **does not provide a measured gated after-attack model accuracy**. It cannot establish that the user-authorized image modification is safe, or prevent a malicious but authorized owner from triggering damaging unlearning.
- `unregistered` is an explicit out-of-registry record-id challenge. It is **not** a claim that every attack in Huang et al. consists of unregistered record IDs. The `authorized_adversarial_content` row specifically demonstrates that authorization is *not* content robustness.
- B4 already enforces a stateful, provenance-aware policy and uses opaque tokens. Many cases **tie B4 and Aegis-U**, which must be disclosed. The signed certificate's distinctive property is external verifiability / binding, not automatically a lower false acceptance rate.
- The official original run and V6 admission run are **separate environments and measurements**. Do not combine their latencies into an end-to-end number or label a `SIMULATED_UNLEARNING_EXECUTED` event as completed GPU unlearning.
- Outputs from `--registry synthetic` are a **protocol-only smoke test**; they cannot be submitted as an attack reproduction.

## Prerequisites

```bash
cd "/path/to/Aegis_U_V6"
python3 -m venv .venv
source .venv/bin/activate
# FIRST install a matching CUDA torch / torchvision pair for your GPU/driver:
# https://pytorch.org/get-started/locally/
python -m pip install -r requirements.txt
python -m pip install higher==0.2.1 tqdm requests Pillow
nvidia-smi
python -c 'import torch,torchvision,higher; print(torch.__version__,torch.cuda.is_available())'
```

You need `git`, internet access for the official repo/CIFAR-10 download, and adequate disk space. Do not overwrite a working environment solely to match a paper's historical pinned PyTorch packages if a compatible CUDA install works. The **external authors' code** loads a pretrained PyTorch checkpoint; only load it from a source you trust. The attack may require substantially more memory than ordinary inference, particularly with differentiable optimization (`higher`). If an OOM occurs, reduce the attack optimization steps or run one condition at a time, documenting changes.

## 0. Fast local smoke test (NO dataset/GPU download)

```bash
python external_attack_benchmark/benchmark.py security \
  --registry synthetic --seeds 42 --sizes 10 --attacks white_box \
  --out results/huang2025_protocol_smoke
python external_attack_benchmark/benchmark.py summarize \
  --out results/huang2025_protocol_smoke
```

This verifies that the integration starts and that the real B4 and Aegis-U gateways reject the protocol challenges. **It does not test the published attack.**

## 1. Run the published GPU attack, white-box + black-box

First clone the official repository automatically and use its pretrained model and training-data split:

```bash
python -u external_attack_benchmark/benchmark.py reproduce \
  --clone --seeds 42 --sizes 20 --attacks white_box black_box \
  --steps 20 --out results/huang2025_comparison
```

Outputs include `official_manifest.json`, individual `stdout.log`, official CSV accuracy logs, and generated `optimized_images/.../*.npy` artifacts. Successful repetitions are **skipped** on rerun unless `--rerun` is set. For full coverage, use:

```bash
python -u external_attack_benchmark/benchmark.py reproduce \
  --clone --seeds 42 43 44 45 46 --sizes 10 20 50 100 \
  --attacks white_box black_box --steps 20 \
  --out results/huang2025_comparison
```

The attack runner executes configurations **sequentially** to avoid simultaneous GPU loads. It writes a manifest even if a configuration fails. Inspect `stdout.log` for OOM, missing dependencies, or upstream changes. These are *shorter optimization runs* than the original README's 1000-step illustration and should **not** be claimed to reproduce the exact published attack accuracies.

## 2. Run B4 versus Aegis-U on actual registered CIFAR-10 training records

Match the seed, size, and attack-type settings from the successful reproduction jobs:

```bash
python -u external_attack_benchmark/benchmark.py security \
  --registry cifar --seeds 42 --sizes 20 \
  --attacks white_box black_box \
  --official-checkout external_attack_benchmark/upstream/unlearning-under-adversary \
  --data-root data --out results/huang2025_comparison
```

This command requires matching `official_manifest.json` with saved attack artifacts, and fails rather than silently reverting to artificial inputs. It registers genuine CIFAR-10 samples and runs the **real V6 authorization methods**, including request replay, ownership, wrong record, certificate tampering, revocation, and duplicate execution. `authorized_adversarial_content` is a deliberate *limitation test*; authorized record ID + valid proof passes policy despite adversarially perturbed content downstream.

To run all successful official configurations, change the seeds/sizes/attacks accordingly. The command recreates its own isolated DB fixture per configuration; never use on production data.

## 3. Aggregate the observed measurements, generate TWO distinct plots

```bash
python external_attack_benchmark/benchmark.py summarize \
  --out results/huang2025_comparison
```

Outputs:

| Output | Meaning |
|---|---|
| `official_manifest.json` / `.csv` | Which original GPU attacks actually ran and their exact source revision |
| `official_accuracy.csv` | Observed unguarded test accuracy from original authors' code, per optimization step |
| `official_attack_accuracy.png` | Unguarded accuracy versus optimization steps (actual measured values) |
| `security_cases.csv` | Every V6 B4/Aegis-U matched request decision, phase, latency, and artifact SHA-256 |
| `security_summary.csv` | Counts and rejection/acceptance frequencies grouped by attack label and scenario |
| `security_allow_rates.png` | Request-decision comparison by protocol scenario |
| `security_metadata.json` | Scope and explicit non-claims |

No gated accuracy plot is created because that GPU experiment has not been performed.

## Publication-quality next experiment

To measure actual **gated after-attack model accuracy** and produce a fully comparable `unguarded / B4 / Aegis-U` plot, an extension must bind (i) the exact official optimized attack sample bytes, (ii) the official model/unlearning method, and (iii) the V6 certificate-gated execution driver. The V6 gate is single-record *exact retraining*, while the published attack applies adversarial unlearning updates to a *forget set*, so simply calling its simulated `execute()` would be misleading. The current extension deliberately stops short of claiming that integration is done.

For a rigorous direct defense claim, also implement and evaluate an existing **published request-verification defense** under the same threat/attack conditions; B4 is a strong *internal policy baseline*, not the published system.
