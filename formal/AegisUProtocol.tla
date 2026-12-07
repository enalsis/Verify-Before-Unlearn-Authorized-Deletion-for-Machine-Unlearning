---------------------------- MODULE AegisUProtocol ----------------------------
EXTENDS Naturals, FiniteSets, TLC
\* Finite protocol model. Digital signatures and Merkle proofs are abstracted
\* as booleans supplied by a trusted verifier; this is NOT a cryptographic proof.
CONSTANTS Jobs, Records, Users, target, requester, owner, sigOK, memberOK
ASSUME /\ Jobs # {} /\ Records # {} /\ Users # {}
       /\ target \in [Jobs -> Records]
       /\ requester \in [Jobs -> Users]
       /\ owner \in [Records -> Users]
       /\ sigOK \in [Jobs -> BOOLEAN] /\ memberOK \in [Jobs -> BOOLEAN]
\* Finite scenario maps are defined in TLA+, not as TLC config literals.
\* TLC config supports constant operator substitution using <- .
TargetCfg == [j \in Jobs |-> IF j = "j0" THEN "r0" ELSE "r1"]
RequesterCfg == [j \in Jobs |-> IF j = "j0" THEN "u0" ELSE "u1"]
OwnerCfg == [r \in Records |-> "u0"]
AllMemberCfg == [j \in Jobs |-> TRUE]
MixedSigCfg == [j \in Jobs |-> j = "j0"]
InvalidSigCfg == [j \in Jobs |-> FALSE]
InvalidMemberCfg == [j \in Jobs |-> j = "j0"]
AllSigCfg == [j \in Jobs |-> TRUE]
NoMemberCfg == [j \in Jobs |-> FALSE]
VARIABLES stage, revoked, epoch, certEpoch, certTarget, certRequester,
          attempts, execCount, executedValid
vars == <<stage,revoked,epoch,certEpoch,certTarget,certRequester,
          attempts,execCount,executedValid>>
Init == /\ stage = [j \in Jobs |-> "new"]
        /\ revoked = [r \in Records |-> FALSE]
        /\ epoch = [r \in Records |-> 1]
        /\ certEpoch = [j \in Jobs |-> 0]
        /\ certTarget = [j \in Jobs |-> target[j]]
        /\ certRequester = [j \in Jobs |-> requester[j]]
        /\ attempts = [j \in Jobs |-> 0]
        /\ execCount = [j \in Jobs |-> 0]
        /\ executedValid = [j \in Jobs |-> TRUE]
Submit(j) == /\ stage[j] = "new"
             /\ stage' = [stage EXCEPT ![j] = "submitted"]
             /\ UNCHANGED <<revoked,epoch,certEpoch,certTarget,certRequester,
                             attempts,execCount,executedValid>>
Admit(j) == /\ stage[j] = "submitted"
            /\ sigOK[j] /\ memberOK[j]
            /\ requester[j] = owner[target[j]]
            /\ ~revoked[target[j]]
            /\ stage' = [stage EXCEPT ![j] = "certified"]
            /\ certEpoch' = [certEpoch EXCEPT ![j] = epoch[target[j]]]
            /\ UNCHANGED <<revoked,epoch,certTarget,certRequester,
                            attempts,execCount,executedValid>>
Reject(j) == /\ stage[j] = "submitted"
             /\ ~(sigOK[j] /\ memberOK[j]
                  /\ requester[j] = owner[target[j]] /\ ~revoked[target[j]])
             /\ stage' = [stage EXCEPT ![j] = "rejected"]
             /\ UNCHANGED <<revoked,epoch,certEpoch,certTarget,certRequester,
                             attempts,execCount,executedValid>>
Revoke(r) == /\ ~revoked[r]
             /\ revoked' = [revoked EXCEPT ![r] = TRUE]
             /\ epoch' = [epoch EXCEPT ![r] = @ + 1]
             /\ UNCHANGED <<stage,certEpoch,certTarget,certRequester,
                             attempts,execCount,executedValid>>
\* Multiple execution attempts are allowed, but at most one can succeed.
ExecuteAttempt(j) ==
    /\ stage[j] \in {"certified", "executed"}
    /\ attempts[j] < 2
    /\ attempts' = [attempts EXCEPT ![j] = @ + 1]
    /\ IF stage[j] = "certified" /\ ~revoked[target[j]]
          /\ certEpoch[j] = epoch[target[j]]
          /\ certTarget[j] = target[j]
          /\ certRequester[j] = requester[j]
       THEN /\ stage' = [stage EXCEPT ![j] = "executed"]
            /\ execCount' = [execCount EXCEPT ![j] = @ + 1]
            /\ executedValid' = [executedValid EXCEPT ![j] =
                   sigOK[j] /\ memberOK[j] /\ requester[j] = owner[target[j]]
                   /\ ~revoked[target[j]] /\ certEpoch[j] = epoch[target[j]]]
       ELSE /\ UNCHANGED <<stage,execCount,executedValid>>
    /\ UNCHANGED <<revoked,epoch,certEpoch,certTarget,certRequester>>
Next == (\E j \in Jobs : Submit(j) \/ Admit(j) \/ Reject(j) \/ ExecuteAttempt(j))
        \/ (\E r \in Records : Revoke(r))
Spec == Init /\ [][Next]_vars
TypeOK == /\ stage \in [Jobs -> {"new","submitted","certified","rejected","executed"}]
          /\ revoked \in [Records -> BOOLEAN]
          /\ epoch \in [Records -> Nat]
          /\ execCount \in [Jobs -> Nat]
          /\ attempts \in [Jobs -> Nat]
SafeExecution == \A j \in Jobs : stage[j] = "executed" =>
                 (executedValid[j] /\ sigOK[j] /\ memberOK[j]
                   /\ requester[j] = owner[target[j]])
AtMostOnce == \A j \in Jobs : execCount[j] <= 1
NoUncertifiedExecution == \A j \in Jobs : execCount[j] > 0 => certEpoch[j] > 0
\* Note: post-execution revocation is not a violation: authorization is checked
\* at the execution transition, not retrospectively against current policy.
=============================================================================
