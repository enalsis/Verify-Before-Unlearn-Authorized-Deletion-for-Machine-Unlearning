"""Optional anonymous, authorization-gated *logical* model publication.

No existing V6 files or existing anonymous gateway code are modified.
Only a private coordinator can resolve a grant handle to the real record and
map that record to a sample ID. GPU workers train on already filtered data.
The publication pointer, epoch validation and one-use consumption commit in
ONE SQLite transaction, giving a consistent logical publication boundary.
Model bytes are immutable staged files, visible only via the gated manifest.

IMPORTANT: This is local SQLite-backed research infrastructure, not a
networked distributed protocol, a proof of forgetting, or a production-ready
identity anonymity guarantee. Staging directory must not be served publicly.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path

from aegisu_gpu.security import verify, canonical
from .gateway import AnonymousAuthorizationError


class AnonymousPublicationError(AnonymousAuthorizationError):
    pass


class AnonymousPublisher:
    """Publication DB lives in exactly the same SQLite ledger as the gateway.

    The *only* public model visibility mechanism in this demo is get_active().
    No consumer should discover or load staged artifacts by walking files.
    """

    def __init__(self, gateway, artifact_dir):
        self.gateway = gateway
        self.artifact_dir = Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        with self.gateway._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS anonymous_publications (
                    job TEXT PRIMARY KEY,
                    handle TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    committed_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS anonymous_active_model (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    job TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    committed_at INTEGER NOT NULL
                );
            """)

    def _validate_certificate(self, certificate):
        try:
            if set(certificate) != {'payload', 'signature'}:
                raise ValueError('certificate fields')
            p = certificate['payload']
            if set(p) != {'kind', 'handle', 'job', 'epoch', 'exp', 'aud'}:
                raise ValueError('certificate payload fields')
            if p['kind'] != 'vbu-anon-execution-v1' or p['aud'] != 'vbu-anon-worker':
                raise ValueError('certificate audience')
            if not isinstance(p['job'], str) or len(p['job']) > 200 or len(p['job']) < 20:
                raise ValueError('job')
            if not isinstance(p['handle'], str) or len(p['handle']) > 200:
                raise ValueError('handle')
            if type(p['epoch']) is not int or type(p['exp']) is not int:
                raise ValueError('epoch or expiration type')
            if not verify(self.gateway.gateway_pub, p, certificate['signature']):
                raise ValueError('invalid signature')
            if time.time() >= p['exp']:
                raise ValueError('certificate expired')
            return p
        except (ValueError, TypeError, KeyError) as exc:
            raise AnonymousPublicationError('invalid anonymous publication certificate') from exc

    def _stage(self, checkpoint_bytes):
        if not isinstance(checkpoint_bytes, bytes) or not checkpoint_bytes:
            raise AnonymousPublicationError('checkpoint must be nonempty bytes')
        digest = hashlib.sha256(checkpoint_bytes).hexdigest()
        dest = self.artifact_dir / (digest + '.pt')
        if not dest.exists():
            temp = self.artifact_dir / ('.stage-' + uuid.uuid4().hex)
            try:
                with open(temp, 'xb') as f:
                    f.write(checkpoint_bytes)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp, dest)
                fd = os.open(str(self.artifact_dir), os.O_RDONLY)
                try: os.fsync(fd)
                finally: os.close(fd)
            finally:
                if temp.exists(): temp.unlink()
        # Validate content by digest; do not unpickle untrusted models here.
        if hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
            raise AnonymousPublicationError('staged checkpoint corrupted')
        return digest

    def publish(self, certificate, checkpoint_bytes, before_transaction=None):
        """Commit logical publication atomically with final revocation check.

        before_transaction is a deterministic testing hook, called after model
        staging but before the write transaction, to test revocation races.
        Never execute a long GPU operation inside the SQLite transaction.
        """
        p = self._validate_certificate(certificate)
        digest = self._stage(checkpoint_bytes)
        if before_transaction is not None:
            before_transaction()
        with self.gateway._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM grants WHERE handle=?', (p['handle'],)).fetchone()
            if (row is None or row['status'] != 'ADMITTED' or
                    row['job'] != p['job'] or row['epoch'] != p['epoch'] or
                    row['expires'] != p['exp'] or time.time() >= p['exp']):
                raise AnonymousPublicationError('revoked, stale, consumed or mismatched grant')
            if db.execute('SELECT 1 FROM anonymous_publications WHERE job=?', (p['job'],)).fetchone():
                raise AnonymousPublicationError('duplicate publication')
            now = int(time.time())
            count = db.execute(
                "UPDATE grants SET status='EXECUTED',updated_at=? WHERE handle=? AND status='ADMITTED' AND epoch=? AND job=?",
                (now, p['handle'], p['epoch'], p['job'])
            ).rowcount
            if count != 1:
                raise AnonymousPublicationError('certificate already used')
            db.execute('INSERT INTO execution_events VALUES (?,?,?)', (p['job'], p['handle'], now))
            db.execute('INSERT INTO anonymous_publications VALUES (?,?,?,?)', (p['job'], p['handle'], digest, now))
            db.execute('''INSERT INTO anonymous_active_model VALUES (1,?,?,?)
                          ON CONFLICT(singleton) DO UPDATE SET
                          job=excluded.job,digest=excluded.digest,committed_at=excluded.committed_at''',
                       (p['job'], digest, now))
        # This return contains no real requester or record ID.
        return {'job': p['job'], 'digest': digest, 'published': True,
                'visibility': 'SQLite-authorized pointer'}

    def get_active(self):
        """The only supported read path for an active, published checkpoint."""
        with self.gateway._db() as db:
            row = db.execute('SELECT job,digest,committed_at FROM anonymous_active_model WHERE singleton=1').fetchone()
        if row is None:
            return None
        path = self.artifact_dir / (row['digest'] + '.pt')
        try:
            payload = path.read_bytes()
        except FileNotFoundError as exc:
            raise AnonymousPublicationError('published checkpoint unavailable') from exc
        if hashlib.sha256(payload).hexdigest() != row['digest']:
            raise AnonymousPublicationError('published checkpoint digest mismatch')
        return {'job': row['job'], 'digest': row['digest'], 'committed_at': row['committed_at'], 'checkpoint': payload}


class PrivateGPUCoordinator:
    """Trusted resolver and GPU runner; never sends identity to gateway/worker.

    resolve_handle() uses the private registrar database only. The dataset
    adapter contains sample indices but no owner's name or raw registry ID.
    """
    def __init__(self, private_registrar, publisher):
        self.registrar = private_registrar
        self.publisher = publisher

    def resolve_handle(self, certificate):
        p = self.publisher._validate_certificate(certificate)
        with self.registrar._db() as db:
            row = db.execute('''SELECT model,version,record_id FROM credential_mapping
                                WHERE handle=?''', (p['handle'],)).fetchone()
        if row is None:
            raise AnonymousPublicationError('unknown grant in trusted registrar')
        return row['model'], row['version'], row['record_id']

    def run_exact_retraining(self, certificate, train_ds, val_ds, private_sample_index,
                             model_kind='cnn', in_channels=1, classes=10, image_size=8,
                             epochs=1, batch_size=128, workers=0, lr=.001,
                             seed=42, device='auto', max_train=None,
                             before_publish=None):
        """Train from scratch on training data excluding the authorized record.

        Trusted private_sample_index maps (model,version,record_id) -> stable
        dataset sample ID; it must never be given to anonymous gateway/worker.
        This prototype supports one target record per credential.
        """
        import torch
        from torch.utils.data import Subset
        from aegisu_gpu.data import ExcludeIds
        from aegisu_gpu.training import (seed_all, device_config, build_learner,
                                          fit, evaluate)

        model_id, version, private_record = self.resolve_handle(certificate)
        sample = private_sample_index.get((model_id, version, private_record))
        if sample is None:
            raise AnonymousPublicationError('trusted record-to-sample mapping missing')
        if hasattr(train_ds, 'indices'):
            sample_ids = {int(x) for x in train_ds.indices}
        else:
            sample_ids = {int(train_ds[i][2]) for i in range(len(train_ds))}
        if int(sample) not in sample_ids:
            raise AnonymousPublicationError('authorized sample is absent from training split')
        clean_train = ExcludeIds(train_ds, [int(sample)])
        if max_train is not None:
            if max_train <= 0: raise ValueError('max_train must be positive')
            clean_train = Subset(clean_train, range(min(int(max_train),len(clean_train))))
        seed_all(seed)
        dev = device_config(device)
        model = build_learner(model_kind, in_channels, classes, image_size, dev, dev.type=='cuda')
        history, duration = fit(model,clean_train,val_ds,dev,epochs=epochs,batch_size=batch_size,
                                lr=lr,workers=workers,seed=seed,amp=True,channels_last=True)
        score = evaluate(model,val_ds,dev)
        # Only non-identifying values in the published checkpoint.
        checkpoint = io.BytesIO()
        torch.save({'state_dict': {k:v.detach().cpu() for k,v in model.state_dict().items()},
                    'architecture':model_kind,'classes':classes,'in_channels':in_channels,
                    'image_size':image_size}, checkpoint)
        publication = self.publisher.publish(certificate,checkpoint.getvalue(),
                                             before_transaction=before_publish)
        return {'job':publication['job'], 'digest':publication['digest'],
                'published':True,'device':str(dev),'train_samples':len(clean_train),
                'excluded_samples':1,'epochs':epochs,'training_seconds':duration,
                'validation_accuracy':score['accuracy']}
