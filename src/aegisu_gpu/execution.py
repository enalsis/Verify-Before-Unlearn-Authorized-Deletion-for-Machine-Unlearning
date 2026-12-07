"""Recoverable checkpoint publication boundary for certificate-gated unlearning.

The artifact builder runs BEFORE certificate consumption and must not publish a
new active model. After successful execution authorization an immutable model
artifact is atomically installed, then a pointer manifest is replaced.

Important: across SQLite and filesystem this is not a distributed ACID
transaction. A journal permits retry; a crash between gateway consumption and
publication requires recovery; if authorization changes after gateway check,
policy must define whether pending publication is still permitted.
"""
from __future__ import annotations
import hashlib,json,os,uuid,sqlite3
from pathlib import Path
from .security import AdmissionError,canonical

class CheckpointPublisher:
    def __init__(self,root,gateway,artifact_validator=None):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.gateway=gateway
        # A validator may enforce external unlearning/retention evidence BEFORE
        # irreversible certificate consumption. The validator is not itself a
        # mathematical forgetting proof and must be independently trusted.
        self.artifact_validator=artifact_validator
    @staticmethod
    def _atomic(path,data):
        temp=path.with_name(path.name+'.tmp.'+uuid.uuid4().hex)
        with open(temp,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(temp,path)
        # Persist the directory entry on POSIX for power-loss resilience.
        if hasattr(os, "O_DIRECTORY"):
            fd=os.open(str(path.parent),os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
    def submit(self,certificate,checkpoint_bytes):
        """Stage an immutable checkpoint, authorize using the protected gate,
        then publish its digest. Caller must ensure checkpoint actually forgets.
        """
        # Validate the supplied signed certificate against the durable gateway
        # record even on recovery/idempotent replay. The old prototype skipped
        # this step after a crash, which could publish for an unrelated cert.
        try:
            payload=certificate['payload']
            job=payload['job_id']
            if not isinstance(job,str) or len(job)>64 or not job or any(c not in '0123456789abcdef-' for c in job.lower()):
                raise AdmissionError('invalid job id')
        except (TypeError,KeyError) as exc:
            raise AdmissionError('malformed certificate') from exc
        from .security import verify
        if not verify(self.gateway.keys.authority_public,payload,certificate.get('signature','')):
            raise AdmissionError('invalid certificate signature')
        with self.gateway._db() as db:
            operation=db.execute('SELECT certificate,status FROM operations WHERE job_id=?',(job,)).fetchone()
        if operation is None or json.loads(operation['certificate'])!=certificate:
            raise AdmissionError('certificate not bound to durable operation')
        if not isinstance(checkpoint_bytes,bytes):raise TypeError('expected serialized checkpoint bytes')
        if self.artifact_validator is not None:
            try:
                valid = self.artifact_validator(certificate,checkpoint_bytes)
            except Exception as exc:
                raise AdmissionError('artifact validation errored') from exc
            if valid is not True:
                raise AdmissionError('checkpoint rejected by configured artifact validator')
        journal=self.root/f'{job}.journal.json'
        artifact_digest=hashlib.sha256(checkpoint_bytes).hexdigest()
        artifact=self.root/f'{artifact_digest}.pt'
        if journal.exists():
            state=json.loads(journal.read_text())
            if state['digest']!=artifact_digest:raise AdmissionError('job artifact mismatch')
            if state['job_id']!=job or state['request_hash']!=payload['request_hash']:
                raise AdmissionError('journal authorization mismatch')
            if state['phase']=='published':
                if operation['status']!='EXECUTED' or not self.verify_job_artifact(job,state):
                    raise AdmissionError('published state fails integrity checks')
                return state
            if state['phase']=='consumed':
                if operation['status']!='EXECUTED':
                    raise AdmissionError('journal claims consumption without gateway commit')
                self._publish(job,state,artifact)
                return json.loads(journal.read_text())
        else:
            self._atomic(artifact,checkpoint_bytes)
            state={'job_id':job,'digest':artifact_digest,'phase':'staged',
                   'request_hash':certificate['payload']['request_hash']}
            self._atomic(journal,canonical(state))
        # Recover the crash window after the gateway committed but before
        # the journal advanced to 'consumed'. The operation state is durable.
        with self.gateway._db() as db:
            row=db.execute('SELECT status FROM operations WHERE job_id=?', (job,)).fetchone()
        if row is not None and row['status']=='EXECUTED':
            state['phase']='consumed'
            self._atomic(journal,canonical(state))
            self._publish(job,state,artifact)
            return json.loads(journal.read_text())
        # A real deployment must keep the gate and publication behind one
        # access-controlled service boundary; this is a local research demo.
        self.gateway.execute(certificate)
        state['phase']='consumed';self._atomic(journal,canonical(state))
        self._publish(job,state,artifact)
        return json.loads(journal.read_text())
    def _publish(self,job,state,artifact):
        if not artifact.exists() or hashlib.sha256(artifact.read_bytes()).hexdigest()!=state['digest']:
            raise AdmissionError('missing or corrupt staged checkpoint')
        self._atomic(self.root/'active.json',canonical({'job_id':job,'checkpoint':artifact.name,'digest':state['digest']}))
        state['phase']='published'
        self._atomic(self.root/f'{job}.journal.json',canonical(state))
    def verify_active(self):
        active=self.root/'active.json'
        if not active.exists():return False
        obj=json.loads(active.read_text());target=self.root/obj['checkpoint']
        return target.exists() and hashlib.sha256(target.read_bytes()).hexdigest()==obj['digest']

    def verify_active_for_job(self, job, state):
        """Ensure the published manifest and journal refer to the same artifact."""
        active=self.root/'active.json'
        if not active.exists():return False
        try:
            manifest=json.loads(active.read_text())
            return (manifest.get('job_id')==job and
                    manifest.get('checkpoint')==state['digest']+'.pt' and
                    manifest.get('digest')==state['digest'] and self.verify_active())
        except (ValueError,KeyError,OSError):return False

    def verify_job_artifact(self, job, state):
        try:
            path=self.root/(state['digest']+'.pt')
            return (state['job_id']==job and path.is_file() and
                    hashlib.sha256(path.read_bytes()).hexdigest()==state['digest'])
        except (OSError,KeyError,TypeError):return False
