# Verify Before Unlearn — Matched Anonymous GPU Publication Evaluation

**Optional additive extension. No original files are modified.**

## Purpose

Compare (1) the original identity-bearing V6 authorization + an additive *baseline publication adapter* and (2) anonymous registrar/zero-knowledge credential verification + the existing anonymous publication path. Both use the **same underlying PyTorch `fit()` helper**, selected dataset split, excluded stable sample ID, architecture, epochs, batch size, and seed. Each path independently retrains from scratch.

The new original-path `LegacyPublisher` is essential for a publication-to-publication comparison. It is not a feature shipped by the original V6 implementation, and should be described as an adapter.

## Installation

Place `comparison_extension/` alongside `anonymous_extension/` in the V6 project directory. The original code under `src/` is unchanged. Use your existing V6 environment and install dependencies from `requirements.txt` plus `pytest`.

## Quick CPU test

```bash
PYTHONPATH=src:. python -m pytest -q comparison_extension/tests/test_comparison.py
PYTHONPATH=src:. python -m comparison_extension.benchmark --dataset digits --device cpu --epochs 1 --max-train 80 --seeds 42 --deterministic --out results/matched_digits_42
```

## Matched CUDA CIFAR-10 experiment (5 seeds)

```bash
PYTHONPATH=src:. python -m comparison_extension.benchmark \
  --dataset cifar10 --data-root data --download \
  --device cuda --epochs 1 --batch-size 128 --seeds 42 43 44 45 46 \
  --deterministic --out results/matched_cifar10_5seeds
```

For comparison with your older 30-epoch experiments, repeat with `--epochs 30`; this is much more computationally expensive because BOTH paths train separately for every seed. Avoid `--max-train` for full datasets. Use `--deterministic` for tighter reproducibility; timing includes real training and may be hardware-dependent.

## Public outputs (safe after normal disclosure review)

- `paired_raw.csv` — seed-wise original/anonymous admission, issuance, publication, training, validation and credential size.
- `paired_summary.json` — means, paired differences, accuracy parity, and caveats.

`seed_*/` directories contain **trusted identity databases, private record mappings, credentials in ledger, and checkpoint weights**. Do not publish them. The identifiers in the synthetic demo are placeholders, but replace them with actual identities at your own privacy risk.

## Important limitations

- Gateway-local privacy only: literal owner/record identifiers are absent from anonymous DB file; the trusted registrar still knows the mapping. This is NOT proof of cryptographic anonymity or unlinkability.
- This checks stored data, not network traces, logging infrastructure, checkpoints against metadata inference, or collusion.
- Shared local SQLite makes atomic publication possible; does not establish network-distributed correctness or consensus.
- Original-path admission and anonymous-path issuance have different component breakdowns; compare `authorization_ms = issuance_ms + admission_ms` for a conservative total, not isolated `admission_ms` alone.
- No forgetting proof; retraining excludes one stable ID but accuracy alone does not prove privacy.
- Single timing measurement per seed is not a stable microbenchmark; repeat independently for precise overhead claims.
- Training time excludes model serialization and publication; publication time includes staging and ledger commit, so sizes and I/O matter.
- `--deterministic` enforces deterministic algorithms where possible; framework / platform support may differ.
