"""Independent anonymous admission gateway: does NOT receive identity or ACL table.

Only an opaque one-use grant, registrar signature, Schnorr knowledge proof,
and shared revocation/consumption state are processed. Protected GPU execution
is NOT implemented: `execute` is an atomic simulated authorization event.
"""
from __future__ import annotations
import json, secrets, sqlite3, time
from pathlib import Path
from contextlib import contextmanager
from aegisu_gpu.security import canonical, sign, verify
from .proof import verify as verify_pok

class AnonymousAuthorizationError(Exception): pass

class AnonymousGateway:
    def __init__(self, ledger_db: str, registrar_pub: str, signing_key, gateway_pub: str):
        self.path=str(ledger_db);self.registrar_pub=registrar_pub
        self.signing_key=signing_key;self.gateway_pub=gateway_pub
        Path(ledger_db).parent.mkdir(parents=True,exist_ok=True)
        with self._db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS grants (
                 handle TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
                 expires INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN
                 ('AVAILABLE','ADMITTED','EXECUTED','REVOKED')),
                 job TEXT UNIQUE, updated_at INTEGER NOT NULL);
              CREATE TABLE IF NOT EXISTS replay_nonces (
                 nonce TEXT PRIMARY KEY, handle TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS execution_events (
                 job TEXT PRIMARY KEY, handle TEXT NOT NULL, executed_at INTEGER NOT NULL);
              """)

    @contextmanager
    def _db(self):
        db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA busy_timeout=30000')
        try:
            yield db
            if db.in_transaction: db.commit()
        except BaseException:
            if db.in_transaction:db.rollback()
            raise
        finally:db.close()

    def register_handle(self,handle,epoch,expires):
        """Called only by trusted registrar on a private admin channel."""
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO grants VALUES (?,?,?,?,?,?)',
                       (handle,epoch,expires,'AVAILABLE',None,int(time.time())))

    def revoke_handles(self,handles):
        """Fail-closed policy change; controlled by registrar only, not public HTTP."""
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            for handle in handles:
                db.execute("UPDATE grants SET status='REVOKED',epoch=epoch+1,updated_at=? WHERE handle=?",
                           (int(time.time()),handle))

    def admit(self,credential,request,pok):
        """Gateway sees no principal, public identity key or real record ID."""
        try:
            if set(credential)!={'payload','signature'}: raise ValueError('credential fields')
            cp=credential['payload']
            if set(cp)!={'kind','handle','asset_alias','ephemeral_public','epoch','exp','aud'}:
                raise ValueError('credential fields')
            if set(request)!={'kind','handle','job','nonce','timestamp','aud'}:
                raise ValueError('request fields')
            if cp['kind']!='vbu-anon-grant-v1' or cp['aud']!='vbu-anon-admission':
                raise ValueError('incorrect credential type')
            if request['kind']!='vbu-anon-request-v1' or request['aud']!='vbu-anon-admission':
                raise ValueError('incorrect request type')
            if request['handle']!=cp['handle']:
                raise ValueError('handle mismatch')
            if not all(isinstance(cp[k],str) and len(cp[k])>=20 for k in ('handle','asset_alias')):
                raise ValueError('unsafe aliases')
            if not all(isinstance(request[k],str) and len(request[k])>=20 for k in ('job','nonce')):
                raise ValueError('invalid job/nonce')
            if type(cp['epoch']) is not int or type(cp['exp']) is not int or type(request['timestamp']) is not int:
                raise ValueError('invalid times')
            now=int(time.time())
            if now >= cp['exp'] or abs(now-request['timestamp'])>60:
                raise ValueError('expired or stale')
            if not verify(self.registrar_pub,cp,credential['signature']):
                raise ValueError('registrar signature invalid')
            if not verify_pok(credential,request,pok):
                raise ValueError('invalid zero-knowledge knowledge proof')
        except (ValueError,TypeError,KeyError) as ex:
            raise AnonymousAuthorizationError('invalid anonymous authorization request') from ex
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM grants WHERE handle=?',(cp['handle'],)).fetchone()
            if (row is None or row['status']!='AVAILABLE' or row['epoch']!=cp['epoch']
                    or row['expires']!=cp['exp']):
                raise AnonymousAuthorizationError('unregistered, used or revoked grant')
            if db.execute('SELECT 1 FROM replay_nonces WHERE nonce=?',(request['nonce'],)).fetchone():
                raise AnonymousAuthorizationError('replayed nonce')
            db.execute('INSERT INTO replay_nonces VALUES (?,?)',(request['nonce'],cp['handle']))
            db.execute("UPDATE grants SET status='ADMITTED',job=?,updated_at=? WHERE handle=? AND status='AVAILABLE'",
                       (request['job'],int(time.time()),cp['handle']))
        payload={'kind':'vbu-anon-execution-v1','handle':cp['handle'],'job':request['job'],
                 'epoch':cp['epoch'],'exp':cp['exp'],'aud':'vbu-anon-worker'}
        return {'payload':payload,'signature':sign(self.signing_key,payload)}

    def execute(self,cert):
        """Simulated execution checkpoint. NOT a GPU unlearning/publication transaction."""
        try:
            if set(cert)!={'payload','signature'}:raise ValueError()
            p=cert['payload']
            if set(p)!={'kind','handle','job','epoch','exp','aud'}: raise ValueError()
            if p['kind']!='vbu-anon-execution-v1' or p['aud']!='vbu-anon-worker':raise ValueError()
            if not verify(self.gateway_pub,p,cert['signature']):raise ValueError()
            if int(time.time())>=p['exp']:raise ValueError()
        except (ValueError,KeyError,TypeError) as ex:
            raise AnonymousAuthorizationError('invalid worker certificate') from ex
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM grants WHERE handle=?',(p['handle'],)).fetchone()
            if (row is None or row['status']!='ADMITTED' or row['job']!=p['job']
                    or row['epoch']!=p['epoch'] or row['expires']!=p['exp']):
                raise AnonymousAuthorizationError('revoked, consumed or mismatched certificate')
            db.execute("UPDATE grants SET status='EXECUTED',updated_at=? WHERE handle=? AND status='ADMITTED'",
                       (int(time.time()),p['handle']))
            db.execute('INSERT INTO execution_events VALUES (?,?,?)',
                       (p['job'],p['handle'],int(time.time())))
        return 'SIMULATED_ANONYMOUS_EXECUTION:'+p['job']
