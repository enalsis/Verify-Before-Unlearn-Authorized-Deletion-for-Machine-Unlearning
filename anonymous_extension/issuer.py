"""Trusted privacy registrar, separate from anonymous admission gateway.

The registrar sees the real identity, verifies original V6 ACL/provenance and
issues a fresh one-use pseudonymous grant. The admission gateway never handles
personal names or long-term requester public keys. Local in-process demo only:
real deployments must separate services, keys and authenticated admin channels.
"""
from __future__ import annotations
import secrets, sqlite3, time
from pathlib import Path
from contextlib import contextmanager
from aegisu_gpu.security import canonical, sign, verify, verify_inclusion
from .proof import prove
from .gateway import AnonymousAuthorizationError

class PrivateRegistrar:
    def __init__(self, original_v6, gateway, issuer_key, issuer_public, private_store):
        self.v6=original_v6;self.gateway=gateway
        self.issuer_key=issuer_key;self.issuer_public=issuer_public
        self.path=str(private_store)
        Path(private_store).parent.mkdir(parents=True,exist_ok=True)
        with self._db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS credential_mapping (
               handle TEXT PRIMARY KEY, principal TEXT NOT NULL,
               model TEXT NOT NULL, version TEXT NOT NULL, record_id TEXT NOT NULL,
               issued_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS pending_challenges (
              nonce TEXT PRIMARY KEY, principal TEXT NOT NULL, model TEXT NOT NULL,
              version TEXT NOT NULL, record_id TEXT NOT NULL, issued_at INTEGER NOT NULL,
              consumed INTEGER NOT NULL DEFAULT 0);""")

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

    def begin_issue(self, principal, model, version, record_id):
        # The registrar issues a challenge; clients sign it locally.
        now=int(time.time())
        nonce=secrets.token_urlsafe(32)
        challenge={'kind':'vbu-credential-issue-v1','nonce':nonce,
                   'scope':[model,version,record_id],'timestamp':now}
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO pending_challenges VALUES (?,?,?,?,?,?,0)',
                       (nonce,principal,model,version,record_id,now))
        return challenge

    def finish_issue(self, principal, challenge, signature, ephemeral_public, ttl=300):
        # No client private key is received by this function.
        if type(ttl) is not int or not (1<=ttl<=3600):
            raise AnonymousAuthorizationError('invalid TTL')
        if not isinstance(challenge,dict) or set(challenge)!={'kind','nonce','scope','timestamp'}:
            raise AnonymousAuthorizationError('malformed challenge')
        if not isinstance(ephemeral_public,str) or len(ephemeral_public)>512:
            raise AnonymousAuthorizationError('invalid ephemeral key')
        try:
            from .proof import _valid_group
            if not _valid_group(int(ephemeral_public,16)):
                raise ValueError()
        except (ValueError,TypeError) as exc:
            raise AnonymousAuthorizationError('invalid ephemeral group element') from exc
        now=int(time.time())
        if (challenge['kind']!='vbu-credential-issue-v1' or
                type(challenge['timestamp']) is not int or
                not (0<=now-challenge['timestamp']<=60)):
            raise AnonymousAuthorizationError('expired or incorrect challenge')
        with self._db() as db:
            row=db.execute('SELECT * FROM pending_challenges WHERE nonce=?',
                           (challenge['nonce'],)).fetchone()
        if (row is None or row['consumed'] or row['principal']!=principal or
                [row['model'],row['version'],row['record_id']]!=challenge['scope'] or
                row['issued_at']!=challenge['timestamp']):
            raise AnonymousAuthorizationError('unknown, mismatched or used challenge')
        model,version,record_id=challenge['scope']
        with self.v6._db() as db:
            key=db.execute('SELECT public_key FROM principals WHERE principal=?',(principal,)).fetchone()
            permission=db.execute('''SELECT active,epoch FROM permissions WHERE
                model=? AND version=? AND record_id=? AND principal=?''',
                (model,version,record_id,principal)).fetchone()
            record=db.execute('''SELECT owner,commitment FROM records WHERE
                model=? AND version=? AND record_id=?''',(model,version,record_id)).fetchone()
            snapshot=db.execute('SELECT root,authority_sig FROM snapshots WHERE model=? AND version=?',(model,version)).fetchone()
            count=db.execute('SELECT COUNT(*) AS n FROM records WHERE model=? AND version=?',(model,version)).fetchone()
        if (key is None or not verify(key['public_key'],challenge,signature)
                or permission is None or permission['active']!=1 or
                record is None or record['owner']!=principal or snapshot is None):
            raise AnonymousAuthorizationError('identity, ownership, or authorization rejected')
        if not verify(self.v6.keys.authority_public,{'model':model,'version':version,
                   'root':snapshot['root'],'count':count['n']},snapshot['authority_sig']):
            raise AnonymousAuthorizationError('invalid snapshot authority signature')
        witness=self.v6.get_membership_witness(model,version,record_id)
        if witness['entry']['commitment']!=record['commitment'] or not verify_inclusion(
                witness['entry'],witness['path'],snapshot['root']):
            raise AnonymousAuthorizationError('training-data provenance invalid')
        handle=secrets.token_urlsafe(32);asset_alias=secrets.token_urlsafe(32)
        payload={'kind':'vbu-anon-grant-v1','handle':handle,'asset_alias':asset_alias,
                 'ephemeral_public':ephemeral_public,'epoch':permission['epoch'],
                 'exp':now+ttl,'aud':'vbu-anon-admission'}
        credential={'payload':payload,'signature':sign(self.issuer_key,payload)}
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            count=db.execute('''UPDATE pending_challenges SET consumed=1 WHERE nonce=?
                                AND consumed=0''',(challenge['nonce'],)).rowcount
            if count != 1:
                raise AnonymousAuthorizationError('challenge was already consumed')
            db.execute('INSERT INTO credential_mapping VALUES (?,?,?,?,?,?)',
                       (handle,principal,model,version,record_id,now))
        self.gateway.register_handle(handle,permission['epoch'],payload['exp'])
        return credential

    def revoke(self,principal,model,version,record_id):
        """Revoke gateway aliases FIRST, then original V6 permission.

        This minimizes any window in which an old alias can be used. A real
        distributed implementation needs durable, atomic/fail-closed sync.
        """
        with self._db() as db:
            rows=db.execute("""SELECT handle FROM credential_mapping WHERE
                     principal=? AND model=? AND version=? AND record_id=?""",
                     (principal,model,version,record_id)).fetchall()
        self.gateway.revoke_handles([r['handle'] for r in rows])
        self.v6.revoke(model,version,record_id,principal)


def create_private_request(credential,secret,job=None,nonce=None):
    p=credential['payload']
    request={'kind':'vbu-anon-request-v1','handle':p['handle'],
             'job':job or secrets.token_urlsafe(32),
             'nonce':nonce or secrets.token_urlsafe(32),
             'timestamp':int(time.time()),'aud':'vbu-anon-admission'}
    return request,prove(secret,credential,request)
