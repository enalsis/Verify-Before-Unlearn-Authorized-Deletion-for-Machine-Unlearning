"""Opt-in identity-minimizing execution credentials wrapping the unchanged V6 gateway.

Trust boundary: the issuer/relay and original V6 authorization database see identities.
Downstream workers receive ONLY an independently verifiable, job-scoped credential.
Encrypted original certificates are kept in relay's SQLite storage under AES-GCM;
store the encryption key outside the output/results folder and restrict file access.

Important: token validation is not execution authorization. Execution always calls
V6's original stateful `execute`, which rechecks revocation and single-use state.
"""
from __future__ import annotations
import base64
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aegisu_gpu.security import canonical, sign, verify, AdmissionError

class PrivacyError(Exception):
    pass

class PrivacyRelay:
    """Trusted privacy bridge; original V6 API and data store are not modified."""
    def __init__(self, gateway, store: str, encryption_key: bytes,
                 relay_signing_key: Ed25519PrivateKey,
                 relay_public: str, audience: str = 'vbu-gpu-worker'):
        if len(encryption_key) != 32:
            raise ValueError('AES-256-GCM key must be 32 bytes')
        if not audience or not isinstance(audience,str):
            raise ValueError('invalid audience')
        self.gateway = gateway
        self.store = str(store)
        self.cipher = AESGCM(encryption_key)
        self.signing_key = relay_signing_key
        self.public_key = relay_public
        self.audience = audience
        Path(store).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS private_jobs (
                id TEXT PRIMARY KEY,
                encrypted_legacy_cert BLOB NOT NULL,
                encryption_nonce BLOB NOT NULL,
                public_credential TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN
                   ('ISSUED','CLAIMED','EXECUTED','REJECTED')),
                created_at INTEGER NOT NULL);
            ''')

    @contextmanager
    def _db(self):
        cx = sqlite3.connect(self.store, timeout=30, isolation_level=None)
        cx.row_factory = sqlite3.Row
        cx.execute('PRAGMA busy_timeout = 30000')
        try:
            yield cx
            if cx.in_transaction:
                cx.commit()
        except BaseException:
            if cx.in_transaction:
                cx.rollback()
            raise
        finally:
            cx.close()

    def issue(self, original_request: dict, membership_witness: dict,
              ttl_seconds: int = 300) -> dict:
        """Original trusted V6 authorization; return sanitized worker credential."""
        if not isinstance(ttl_seconds,int) or ttl_seconds < 1 or ttl_seconds > 3600:
            raise PrivacyError('invalid TTL')
        original_certificate = self.gateway.admit(original_request, membership_witness)
        now = int(time.time())
        job = secrets.token_urlsafe(24)
        token_payload = {
            'kind': 'vbu-privacy-v1',
            'job': job,
            'aud': self.audience,
            'iat': now,
            'exp': now + ttl_seconds,
            'scope': 'single-unlearning-execution',
        }
        token = {'payload':token_payload,
                 'signature':sign(self.signing_key,token_payload)}
        sealed = canonical(original_certificate)
        nonce = os.urandom(12)
        ciphertext = self.cipher.encrypt(nonce, sealed, job.encode())
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('''INSERT INTO private_jobs
                (id,encrypted_legacy_cert,encryption_nonce,public_credential,status,created_at)
                VALUES (?,?,?,?,?,?)''',
                (job,ciphertext,nonce,json.dumps(token,sort_keys=True), 'ISSUED',now))
            db.commit()
        return token

    @staticmethod
    def verify_worker(token: dict, public_key: str, *,
                      audience: str = 'vbu-gpu-worker', now: int | None = None) -> bool:
        """Signature-only verifier usable without V6 database or real requester ID.

        NOT an authorization-to-run check; must be followed by relay.consume().
        """
        try:
            if set(token) != {'payload','signature'}: return False
            p = token['payload']
            if set(p) != {'kind','job','aud','iat','exp','scope'}: return False
            if p['kind'] != 'vbu-privacy-v1' or p['aud'] != audience: return False
            if p['scope'] != 'single-unlearning-execution': return False
            if not isinstance(p['job'],str) or len(p['job']) < 25: return False
            if type(p['iat']) is not int or type(p['exp']) is not int: return False
            current = int(time.time()) if now is None else now
            if current < p['iat'] - 30 or current >= p['exp']: return False
            return verify(public_key,p,token['signature'])
        except (TypeError,ValueError,KeyError):
            return False

    def consume(self, token: dict) -> str:
        """Claim only once, then recheck real V6 authorization and consume original cert.

        Results are SIMULATED_UNLEARNING_EXECUTED from original gateway; this is
        not an actual GPU deletion or atomic model-publication transaction.
        """
        if not self.verify_worker(token,self.public_key,audience=self.audience):
            raise PrivacyError('invalid or expired credential')
        job=token['payload']['job']
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM private_jobs WHERE id=?',(job,)).fetchone()
            if row is None or row['status'] != 'ISSUED':
                raise PrivacyError('unknown, already claimed or consumed credential')
            if row['public_credential'] != json.dumps(token,sort_keys=True):
                raise PrivacyError('credential substitution')
            # DB-backed single-winner claim across separate processes.
            db.execute('UPDATE private_jobs SET status=? WHERE id=? AND status=?',('CLAIMED',job,'ISSUED'))
            db.commit()
        try:
            certificate=json.loads(self.cipher.decrypt(row['encryption_nonce'],
                                row['encrypted_legacy_cert'],job.encode()))
            result=self.gateway.execute(certificate)
        except (AdmissionError, ValueError, TypeError, KeyError) as exc:
            with self._db() as db:
                db.execute("UPDATE private_jobs SET status='REJECTED' WHERE id=? AND status='CLAIMED'",(job,))
            raise PrivacyError('underlying authorization rejected') from exc
        with self._db() as db:
            db.execute("UPDATE private_jobs SET status='EXECUTED' WHERE id=? AND status='CLAIMED'",(job,))
        return result

    def public_status(self, token: dict) -> str | None:
        job=token.get('payload',{}).get('job')
        with self._db() as db:
            row=db.execute('SELECT status FROM private_jobs WHERE id=?',(job,)).fetchone()
        return row['status'] if row else None
