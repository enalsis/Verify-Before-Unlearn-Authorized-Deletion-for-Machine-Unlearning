"""Exhaustive finite-state verification of Aegis-U's *abstract* protocol.

This enumerates all reachable states and checks three invariants. Cryptographic
unforgeability and correctness of the real Python implementation are assumptions,
NOT results proved by this checker. A deliberately unsafe variant is included to
verify that the checker can find a concrete authorization-revocation violation.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, replace
import json

@dataclass(frozen=True)
class State:
    permission_active: bool = True
    epoch: int = 1
    submitted: bool = False
    authentic: bool = False
    membership: bool = False
    requested_epoch: int = 1
    approved: bool = False
    certificate_epoch: int = 0
    certificate_target: int = 0
    target: int = 0
    executed: bool = False
    execution_count: int = 0
    violation: bool = False


def steps(s: State, unsafe_skip_revalidation=False):
    out=[]
    # Independent attacker-chosen flags; identity and membership cannot be
    # inferred from distribution. Target in {0,1} binds signed request to record.
    if not s.submitted:
        for auth in (False, True):
            for member in (False, True):
                for target in (0,1):
                    for epoch in (1,2):
                        out.append((f'submit(auth={auth},member={member},target={target},epoch={epoch})',
                            replace(s,submitted=True,authentic=auth,membership=member,
                                    target=target,requested_epoch=epoch)))
    if s.submitted and not s.approved and not s.executed:
        if (s.authentic and s.membership and s.permission_active and
            s.requested_epoch == s.epoch):
            out.append(('admit',replace(s,approved=True,certificate_epoch=s.epoch,
                                        certificate_target=s.target)))
    if s.permission_active:
        out.append(('revoke',replace(s,permission_active=False,epoch=s.epoch+1)))
    if s.approved and not s.executed:
        authorized_now=(s.permission_active and s.certificate_epoch == s.epoch)
        if authorized_now or unsafe_skip_revalidation:
            out.append(('execute',replace(s,executed=True,
                execution_count=s.execution_count+1,
                violation=not authorized_now)))
    return out


def invariant_violations(s):
    failed=[]
    if s.executed and (not s.approved or not s.authentic or not s.membership):
        failed.append('execution_without_authentic_admission')
    if s.executed and s.violation:
        failed.append('execution_after_revocation')
    if s.execution_count>1:
        failed.append('duplicate_execution')
    if s.approved and s.certificate_target != s.target:
        failed.append('target_mismatch')
    return failed


def explore(unsafe_skip_revalidation=False):
    initial = State()
    q=deque([(initial, [])]); visited={initial}; transitions=0
    while q:
        state,trace=q.popleft()
        failed=invariant_violations(state)
        if failed:
            return {'safe':False,'states':len(visited),'transitions':transitions,
                    'violations':failed,'counterexample':trace}
        for action, nxt in steps(state,unsafe_skip_revalidation):
            transitions+=1
            if nxt not in visited:
                visited.add(nxt); q.append((nxt,trace+[action]))
    return {'safe':True,'states':len(visited),'transitions':transitions,
            'violations':[],'counterexample':None}


def main():
    correct=explore(); mutant=explore(True)
    result={'correct_protocol':correct,'unsafe_mutant':mutant,
            'scope':'exhaustive finite state abstraction; assumes ideal signature and provenance checks'}
    print(json.dumps(result,indent=2))
    assert correct['safe']
    assert not mutant['safe'] and 'execution_after_revocation' in mutant['violations']
    return result

if __name__=='__main__':main()
