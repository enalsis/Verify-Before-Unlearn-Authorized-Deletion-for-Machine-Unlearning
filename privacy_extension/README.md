# Verify Before Unlearn — Opt-in Requester-Privacy Relay (V6 Add-on)

## Objective and exact privacy boundary

**This extension is entirely additive.** No existing V6 source, authorization API, baseline, formal model, or GPU script is modified. The original implementation remains the default.

The optional trusted privacy relay calls the **unchanged V6 `admit`** method, then wraps its identity-bearing legacy certificate in a fresh **identity-free Ed25519-signed worker credential**. The worker credential carries only a random job handle, audience, issuance/expiration times, and execution scope. The original signed certificate is **AES-256-GCM-encrypted at rest** inside the privacy relay. Downstream workers can check the relay signature and audience without seeing the original owner name, record ID, or original Merkle witness. The trusted relay verifies and atomically claims the privacy credential, then calls the **unchanged V6 `execute`** to apply its existing revocation and single-use rules.

**This does NOT provide zero-knowledge authentication, issuer anonymity, or a proof of requester unlinkability.** The original trusted V6 gateway and registrar **still know the requester identity and data record**, and the original V6 database retains them. An actual GPU worker may infer identity from raw training data, job metadata, record references, network information, or side-channel information. The protected worker's `verify_worker(...)` method confirms a signature only; it is **not permission to execute without `consume`**. The existing `execute` method reports **SIMULATED** model action; the add-on is not connected to an atomic GPU publication transaction.

## Installation

From `Aegis_U_V6`, in the virtual environment you already use:

```bash
python -m pip install -r requirements.txt
python -m pip install pytest
```

## One-command test and demo

```bash
bash privacy_extension/run_quick.sh
```

Or run separately:

```bash
PYTHONPATH=src:. python -m pytest -q privacy_extension/tests
PYTHONPATH=src:. python -m privacy_extension.demo
```

The demo shows the exact GPU-facing credential; it will not contain the real requester ID or raw record ID.

## New benchmark (CPU, no dataset download)

```bash
PYTHONPATH=src:. python -m privacy_extension.benchmark \
  --repetitions 1000 --out results/privacy_extension
```

Output:
- `results/privacy_extension/privacy_raw.csv`
- `results/privacy_extension/privacy_summary.json`

The benchmark separates relay issuing cost, signature-only worker verification, and stateful consumption; it is **not** directly comparable with the old B4 timing study unless environments/workloads are matched.

## API and trust requirements

```python
from aegisu_gpu.security import AegisU, Keyring, gen_keypair
from privacy_extension import PrivacyRelay
import os

relay_private, relay_public = gen_keypair()
relay = PrivacyRelay(
    existing_gateway,
    store='/secure/path/privacy_relay.sqlite',
    encryption_key=os.urandom(32),  # demonstration only: use persistent KMS secret
    relay_signing_key=relay_private,
    relay_public=relay_public,
)
private_credential = relay.issue(existing_signed_request, existing_merkle_witness)
# Send private_credential ONLY to the worker; not legacy request/witness.
assert PrivacyRelay.verify_worker(private_credential, relay_public)
# Trusted relay consumption, with original V6 revocation checks:
relay.consume(private_credential)
```

**Operational requirements:** persist the 32-byte AES key using a KMS or secret manager, use access-controlled directories, avoid logging raw requests or legacy certificates, authenticate worker-to-relay communication, and use TLS. `os.urandom(32)` on each restart is **not** a working persistent key strategy. Securely back up the relay's state. This research prototype makes a single-winner claim in SQLite, but an interruption after that claim can require operator reconciliation; do not treat it as guaranteed atomic cross-store or checkpoint publication.

## What remains to achieve stronger privacy

To hide the owner from the **admission gateway itself**, implement a separately specified zero-knowledge proof-of-authorized-ownership or an anonymous-credential system with privacy-preserving revocation and a fresh unlinkable nullifier. This requires changes to the authorization *interface and formal models*, even if supplied as an opt-in parallel module; a worker credential alone is not enough. To conceal unlearning *intent*, study cover traffic or functional-encryption approaches; this add-on does not conceal that a job exists.

## Evaluate the privacy extension

Tests cover (i) valid issuing and consumption, (ii) no literal owner or raw record identifier in the worker credential, (iii) certificate signature tamper, (iv) wrong audience, (v) expiry, (vi) key substitution, (vii) replay, (viii) concurrent replay, (ix) revocation after admission, and (x) no plaintext owner or raw record ID in relay SQLite bytes. They do not establish unlinkability from broader metadata or resistance to compromised trusted components.
