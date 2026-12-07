"""Aegis-U: research prototype of pre-unlearning request admission.

Requires Python 3.10+, cryptography. This is not a production security system.
"""
from __future__ import annotations
import base64
import binascii
import hashlib
import json
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def sign(key: Ed25519PrivateKey, obj: dict) -> str:
    return b64(key.sign(canonical(obj)))


def verify(pub_b64: str, obj: dict, signature: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(unb64(pub_b64)).verify(unb64(signature), canonical(obj))
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


def gen_keypair() -> tuple[Ed25519PrivateKey, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, b64(public)


def leaf_hash(entry: dict) -> str:
    return digest(b"leaf:\x00" + canonical(entry))


def branch_hash(left: str, right: str) -> str:
    return digest(b"node:\x00" + bytes.fromhex(left) + bytes.fromhex(right))


def merkle_root(entries: list[dict]) -> str:
    if not entries:
        raise ValueError("empty snapshot")
    level = [leaf_hash(e) for e in entries]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [branch_hash(level[i], level[i+1]) for i in range(0, len(level), 2)]
    return level[0]


def inclusion_proof(entries: list[dict], index: int) -> list[dict]:
    if not (0 <= index < len(entries)):
        raise IndexError(index)
    level = [leaf_hash(e) for e in entries]
    proof = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = index ^ 1
        proof.append({"side": "left" if sibling < index else "right", "hash": level[sibling]})
        level = [branch_hash(level[i], level[i+1]) for i in range(0, len(level), 2)]
        index //= 2
    return proof


def verify_inclusion(entry: dict, proof: list[dict], root: str) -> bool:
    try:
        current = leaf_hash(entry)
        for step in proof:
            if step["side"] == "left":
                current = branch_hash(step["hash"], current)
            elif step["side"] == "right":
                current = branch_hash(current, step["hash"])
            else:
                return False
        return current == root
    except (KeyError, TypeError, ValueError):
        return False


class AdmissionError(Exception):
    pass


@dataclass
class Keyring:
    authority_private: Ed25519PrivateKey
    authority_public: str


class AegisU:
    """Provider-controlled authenticated registry and admission gateway.

    A demo keeps the authority signing key in-process. A real service should put
    it in a KMS/HSM and separate administrative authority from request ingress.
    """
    def __init__(self, db_path: str, keys: Keyring):
        self.db_path, self.keys = db_path, keys
        self._init_db()

    @contextmanager
    def _db(self):
        cx = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        try:
            cx.row_factory = sqlite3.Row
            cx.execute("PRAGMA busy_timeout = 30000")
            cx.execute("PRAGMA foreign_keys = ON")
            yield cx
            if cx.in_transaction:
                cx.commit()
        except BaseException:
            if cx.in_transaction:
                cx.rollback()
            raise
        finally:
            cx.close()

    def _init_db(self):
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS principals(
                principal TEXT PRIMARY KEY, public_key TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS records(
                model TEXT NOT NULL, version TEXT NOT NULL,
                record_id TEXT NOT NULL, commitment TEXT NOT NULL,
                owner TEXT NOT NULL, PRIMARY KEY(model,version,record_id));
            CREATE TABLE IF NOT EXISTS snapshots(
                model TEXT NOT NULL, version TEXT NOT NULL,
                root TEXT NOT NULL, authority_sig TEXT NOT NULL,
                PRIMARY KEY(model,version));
            CREATE TABLE IF NOT EXISTS permissions(
                model TEXT NOT NULL, version TEXT NOT NULL, record_id TEXT NOT NULL,
                principal TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
                epoch INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY(model,version,record_id,principal));
            CREATE TABLE IF NOT EXISTS operations(
                job_id TEXT PRIMARY KEY, request_hash TEXT UNIQUE NOT NULL,
                model TEXT NOT NULL, version TEXT NOT NULL, record_id TEXT NOT NULL,
                principal TEXT NOT NULL, nonce TEXT NOT NULL,
                epoch INTEGER NOT NULL, certificate TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('ISSUED','EXECUTED')),
                UNIQUE(principal, nonce));
            CREATE TABLE IF NOT EXISTS execution_log(
                job_id TEXT PRIMARY KEY, record_id TEXT NOT NULL, executed_at INTEGER NOT NULL,
                FOREIGN KEY(job_id) REFERENCES operations(job_id));
            """)

    def register_principal(self, principal: str, public_key: str):
        with self._db() as db:
            db.execute("INSERT INTO principals VALUES (?,?)", (principal, public_key))

    def register_record(self, model: str, version: str, record_id: str,
                        data: bytes, owner: str, salt: bytes | None = None) -> dict:
        salt = salt or os.urandom(32)
        if len(salt) < 16:
            raise ValueError("salt too short")
        commitment = digest(canonical({"record_id": record_id, "data_hash": digest(data), "salt": b64(salt)}))
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM snapshots WHERE model=? AND version=?", (model,version)).fetchone():
                raise AdmissionError("snapshot sealed")
            if not db.execute("SELECT 1 FROM principals WHERE principal=?", (owner,)).fetchone():
                raise AdmissionError("owner must be registered")
            db.execute("INSERT INTO records VALUES (?,?,?,?,?)", (model, version, record_id, commitment, owner))
            db.execute("INSERT INTO permissions VALUES (?,?,?,?,1,1)", (model,version,record_id,owner))
            db.commit()
        return {"record_id": record_id, "salt": b64(salt), "commitment": commitment}

    def seal_snapshot(self, model: str, version: str) -> dict:
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            entries = self._entries(db, model, version)
            root = merkle_root(entries)
            payload = {"model": model, "version": version, "root": root, "count": len(entries)}
            sig = sign(self.keys.authority_private, payload)
            db.execute("INSERT INTO snapshots VALUES (?,?,?,?)", (model,version,root,sig))
            db.commit()
        return {**payload, "signature": sig}

    @staticmethod
    def _entries(db, model, version):
        rows = db.execute("SELECT record_id,commitment,owner FROM records WHERE model=? AND version=? ORDER BY record_id", (model,version)).fetchall()
        return [{"record_id":r["record_id"], "commitment":r["commitment"], "owner":r["owner"]} for r in rows]

    def get_membership_witness(self, model: str, version: str, record_id: str) -> dict:
        with self._db() as db:
            entries = self._entries(db, model, version)
            index = next((i for i,e in enumerate(entries) if e["record_id"] == record_id), None)
            if index is None:
                raise AdmissionError("record not registered")
            return {"entry": entries[index], "path": inclusion_proof(entries,index)}

    def get_epoch(self, model, version, record_id, principal):
        with self._db() as db:
            row = db.execute("SELECT epoch FROM permissions WHERE model=? AND version=? AND record_id=? AND principal=? AND active=1", (model,version,record_id,principal)).fetchone()
            if row is None:
                raise AdmissionError("no active authorization")
            return row["epoch"]

    def revoke(self, model, version, record_id, principal):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("UPDATE permissions SET active=0,epoch=epoch+1 WHERE model=? AND version=? AND record_id=? AND principal=? AND active=1", (model,version,record_id,principal)).rowcount
            if not count:
                raise AdmissionError("active permission not found")
            db.commit()

    @staticmethod
    def create_request(private: Ed25519PrivateKey, principal: str, model: str,
                       version: str, record_id: str, epoch: int,
                       nonce: str | None = None, issued_at: int | None = None) -> dict:
        payload = {"principal":principal,"model":model,"version":version,
                   "record_id":record_id,"epoch":epoch,
                   "nonce":nonce or str(uuid.uuid4()),
                   "issued_at": issued_at if issued_at is not None else int(time.time())}
        return {"payload":payload,"signature":sign(private,payload)}

    def admit(self, request: dict, witness: dict, max_age: int = 300) -> dict:
        """Atomic admission; rejects invalid evidence or stale policy epoch."""
        try:
            r = request["payload"]
            principal, model, version, record_id, epoch = (r[k] for k in ("principal","model","version","record_id","epoch"))
            nonce, issued_at = r["nonce"],r["issued_at"]
            if not isinstance(nonce,str) or not nonce or type(issued_at) is not int or type(epoch) is not int or epoch < 0 or max_age <= 0:
                raise AdmissionError("invalid request fields")
            if set(r) != {"principal","model","version","record_id","epoch","nonce","issued_at"}:
                raise AdmissionError("unknown request fields")
        except (KeyError,TypeError) as ex:
            raise AdmissionError("malformed request") from ex
        now = int(time.time())
        if issued_at > now + 30 or now - issued_at > max_age:
            raise AdmissionError("request outside freshness window")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            p = db.execute("SELECT public_key FROM principals WHERE principal=?", (principal,)).fetchone()
            if p is None or not verify(p["public_key"], r, request.get("signature", "")):
                raise AdmissionError("invalid requester signature")
            s = db.execute("SELECT root,authority_sig FROM snapshots WHERE model=? AND version=?", (model,version)).fetchone()
            if s is None:
                raise AdmissionError("unknown training snapshot")
            count = db.execute("SELECT COUNT(*) n FROM records WHERE model=? AND version=?", (model,version)).fetchone()["n"]
            snap_msg = {"model":model,"version":version,"root":s["root"],"count":count}
            if not verify(self.keys.authority_public, snap_msg, s["authority_sig"]):
                raise AdmissionError("invalid snapshot authority signature")
            if not isinstance(witness,dict):
                raise AdmissionError("malformed membership witness")
            entry = witness.get("entry",{})
            if not isinstance(entry,dict) or not isinstance(witness.get("path",[]),list):
                raise AdmissionError("malformed membership witness")
            if entry.get("record_id") != record_id or not verify_inclusion(entry,witness.get("path",[]),s["root"]):
                raise AdmissionError("invalid training membership witness")
            stored = db.execute("SELECT commitment,owner FROM records WHERE model=? AND version=? AND record_id=?",(model,version,record_id)).fetchone()
            if stored is None or stored["commitment"] != entry.get("commitment") or stored["owner"] != entry.get("owner"):
                raise AdmissionError("unrecognized training record")
            auth = db.execute("SELECT active,epoch FROM permissions WHERE model=? AND version=? AND record_id=? AND principal=?", (model,version,record_id,principal)).fetchone()
            if auth is None or not auth["active"] or auth["epoch"] != epoch:
                raise AdmissionError("not authorized at current policy epoch")
            job = str(uuid.uuid4())
            request_hash = digest(canonical(request))
            certificate_payload = {"job_id":job,"request_hash":request_hash,
                "principal":principal,"model":model,"version":version,
                "record_id":record_id,"epoch":epoch}
            certificate = {"payload":certificate_payload,
                           "signature":sign(self.keys.authority_private,certificate_payload)}
            try:
                db.execute("INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?,'ISSUED')",
                    (job,request_hash,model,version,record_id,principal,nonce,epoch,json.dumps(certificate,sort_keys=True)))
            except sqlite3.IntegrityError as ex:
                raise AdmissionError("duplicate or replayed request") from ex
            db.commit()
            return certificate

    def execute(self, cert: dict) -> str:
        """Protected SIMULATED action. In one transaction consume certificate and log an event.

        A genuine unlearning engine must be integrated via a durable job queue/outbox
        and idempotent workers, not an arbitrary callback after certificate consumption.
        """
        try:
            payload=cert["payload"]
            job=payload["job_id"]
        except (KeyError,TypeError) as ex:
            raise AdmissionError("malformed certificate") from ex
        if not verify(self.keys.authority_public,payload,cert.get("signature","")):
            raise AdmissionError("invalid authority certificate")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            op=db.execute("SELECT * FROM operations WHERE job_id=?", (job,)).fetchone()
            if op is None or op["status"] != "ISSUED" or json.loads(op["certificate"]) != cert:
                raise AdmissionError("certificate invalid, unknown or already consumed")
            auth=db.execute("SELECT active,epoch FROM permissions WHERE model=? AND version=? AND record_id=? AND principal=?",(op["model"],op["version"],op["record_id"],op["principal"])).fetchone()
            if auth is None or not auth["active"] or auth["epoch"] != op["epoch"]:
                raise AdmissionError("authorization changed since admission")
            db.execute("UPDATE operations SET status='EXECUTED' WHERE job_id=? AND status='ISSUED'", (job,))
            db.execute("INSERT INTO execution_log VALUES (?,?,?)", (job,op["record_id"],int(time.time())))
            db.commit()
        return f"SIMULATED_UNLEARNING_EXECUTED:{job}"

    def metrics(self) -> dict:
        with self._db() as db:
            return {s:db.execute("SELECT COUNT(*) n FROM operations WHERE status=?",(s,)).fetchone()["n"] for s in ("ISSUED","EXECUTED")}
