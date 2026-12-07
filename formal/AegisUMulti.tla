--------------------------- MODULE AegisUMulti ---------------------------
EXTENDS Naturals, FiniteSets, TLC
\* Abstract finite protocol with multiple principals and jobs.
\* This treats signatures, trusted registration, and authority decisions as
\* ideal predicates; it does NOT prove cryptographic unforgeability.
CONSTANTS Users, Records, Jobs, Owner, Target
ASSUME /\ Users # {} /\ Records # {} /\ Jobs # {}
       /\ Owner \in [Records -> Users]
       /\ Target \in [Jobs -> Records]
VARIABLES submitted, approved, consumed, revoked, certEpoch, epoch, certUser,
          execCount, executionSafe
vars == <<submitted,approved,consumed,revoked,certEpoch,epoch,certUser,
          execCount,executionSafe>>
Init == /\ submitted = [j \in Jobs |-> FALSE]
        /\ approved = [j \in Jobs |-> FALSE]
        /\ consumed = [j \in Jobs |-> FALSE]
        /\ revoked = [r \in Records |-> FALSE]
        /\ epoch = [r \in Records |-> 0]
        /\ certEpoch = [j \in Jobs |-> 0]
        /\ certUser = [j \in Jobs |-> Owner[Target[j]]]
        /\ execCount = [j \in Jobs |-> 0]
        /\ executionSafe = [j \in Jobs |-> TRUE]
Submit(j) == /\ ~submitted[j]
             /\ submitted' = [submitted EXCEPT ![j] = TRUE]
             /\ UNCHANGED <<approved,consumed,revoked,epoch,certEpoch,certUser,
                           execCount,executionSafe>>
Admit(j) == /\ submitted[j] /\ ~approved[j]
            /\ ~revoked[Target[j]]
            /\ certUser[j] = Owner[Target[j]]
            /\ approved' = [approved EXCEPT ![j] = TRUE]
            /\ certEpoch' = [certEpoch EXCEPT ![j] = epoch[Target[j]]]
            /\ UNCHANGED <<submitted,consumed,revoked,epoch,certUser,
                           execCount,executionSafe>>
Revoke(r) == /\ ~revoked[r]
             /\ revoked' = [revoked EXCEPT ![r] = TRUE]
             /\ epoch' = [epoch EXCEPT ![r] = @+1]
             /\ UNCHANGED <<submitted,approved,consumed,certEpoch,certUser,
                           execCount,executionSafe>>
Execute(j) == /\ approved[j] /\ ~consumed[j]
              /\ ~revoked[Target[j]]
              /\ certEpoch[j] = epoch[Target[j]]
              /\ consumed' = [consumed EXCEPT ![j] = TRUE]
              /\ execCount' = [execCount EXCEPT ![j] = @+1]
              /\ executionSafe' = [executionSafe EXCEPT ![j] = 
                    ~revoked[Target[j]] /\ certUser[j] = Owner[Target[j]]
                    /\ certEpoch[j] = epoch[Target[j]]]
              /\ UNCHANGED <<submitted,approved,revoked,epoch,certEpoch,certUser>>
Next == (\E j \in Jobs : Submit(j) \/ Admit(j) \/ Execute(j))
        \/ (\E r \in Records : Revoke(r))
Spec == Init /\ [][Next]_vars
NoUnauthorizedExecution == \A j \in Jobs : consumed[j] =>
    (approved[j] /\ executionSafe[j])
AtMostOnce == \A j \in Jobs : execCount[j] <= 1
NoExecutionWithoutAdmission == \A j \in Jobs : consumed[j] => approved[j]
=============================================================================
