# Aegis-U V5: Consolidated research candidate

This package includes the GPU study, authentication gateway, provenance registry, strong baselines, formal models, V4 proof evidence, and upgraded validation.

Run `python -m pytest -q tests` and `python formal/verify_all.py --out results/formal_v5`.

Tamarin installation: `bash formal/install_tools_linux.sh` (requires Java, Nix/Tamarin, internet for missing packages). Included TLC jar allows TLC runs immediately if Java exists.

The prior verified proofs are preserved in `evidence/user_v4` with their own logs; re-run all proofs for current source.

This is a research prototype, not a production-certified security system. See `FINAL_RESEARCH_STATUS.md`.

New strict formal check includes `AegisURevocation.spthy`, with a linear revocable authorization state. This specification is new and not supported by prior V4 Tamarin logs.

`CheckpointPublisher(..., artifact_validator=callback)` can enforce an external checkpoint validation condition before authorizing publication. A callback returning `True` does not establish semantic unlearning by itself.

## Actual gated GPU execution (single deletion per model version)

```bash
PYTHONPATH=src python run_gated_gpu.py --datasets mnist fashion_mnist cifar10 cifar100 --seeds 42 43 44 45 46 --model resnet18 --epochs 30 --batch-size 256 --workers 8 --registry-limit 0 --download --device auto --output results/gated_full_gpu
```

The existing `run.py`/`configs/full_gpu.sh` route remains a *research comparison benchmark* whose `admit_and_consume` counts are simulated, before neural unlearning. The new `run_gated_gpu.py` is the actual single-request, certificate-controlled exact-retraining and checkpoint-publication path. Multi-record deletion needs independently authorized batch semantics; this driver deliberately accepts one record per model version. Avoid mixing these two modes when reporting evidence.

CPU smoke test:
```bash
PYTHONPATH=src python run_gated_gpu.py --datasets digits --model cnn --seeds 42 --epochs 1 --batch-size 128 --workers 0 --registry-limit 60 --device cpu --output results/my_smoke
```

The CPU smoke test's registry coverage is deliberately partial; for full data provenance use `--registry-limit 0`. Model training accuracy in the one-epoch CPU smoke test is not intended for publication.
