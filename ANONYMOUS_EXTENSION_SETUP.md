# Verify Before Unlearn: Optional anonymous requester authorization

This version adds `anonymous_extension/` **without modifying any existing source file**.
It does not replace the existing privacy relay, B4 benchmark, or V6 gateway.

## Quick run

```bash
cd Aegis_U_V6
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install pytest
bash anonymous_extension/run_quick.sh
```

## Full latency benchmark

```bash
PYTHONPATH=src:. python -m anonymous_extension.benchmark \
  --repetitions 1000 --out results/anonymous_extension
zip -r anonymous_extension_results.zip results/anonymous_extension/
```

The benchmark does not require a GPU. Output: anonymous_raw.csv and
anonymous_summary.json. The reported times include credential issuance, proof
generation, admission verification and atomic simulated execution consumption.
They are not directly comparable to the old B4 vs. VBU admission-only numbers.

## Security and privacy meaning

* The trusted registrar verifies original V6 ownership, Ed25519 signature,
  current permission and signed Merkle snapshot and retains an identity mapping.
* The client maintains its long-term Ed25519 private key and new proof secret.
* The independent anonymous gateway only receives a fresh one-use signed grant
  with opaque aliases plus a Schnorr proof of secret knowledge, not a person's
  name, record ID, or long-term public key.
* The gateway enforces epoch/revocation, expiration, one-use admission and
  one-use execution in SQLite. No actual GPU unlearning is called.
* It **does not** offer anonymity from the registrar; it does not prove
  network unlinkability, metadata anonymity or traffic indistinguishability.
* Revocation must be synchronized with the gateway grant ledger: use
  `PrivateRegistrar.revoke()` for the demo, not an out-of-band V6 DB update.
  A deployed multi-service system needs authenticated admin calls and durable
  fail-closed synchronization. The demo runs the components in one process.
* Schnorr proof of possession is not itself a complete anonymous-credential
  system with selective-disclosure proof of ACL. The issuer checked ACL before
  granting the credential. This is research-grade code, not audited.

For details and recommended paper claims, see anonymous_extension/README.md.
