------------------------------- MODULE AegisU -------------------------------
EXTENDS Naturals, TLC

\* Finite-state abstraction: ideal authentication + provenance oracles.
\* Only safety properties are claimed, conditional on these assumptions.
CONSTANTS Authentic, Member
ASSUME Authentic \in BOOLEAN /\ Member \in BOOLEAN

VARIABLES submitted, approved, permission, epoch, certificateEpoch,
          executed, count, executionAuthorized
vars == <<submitted, approved, permission, epoch, certificateEpoch,
          executed, count, executionAuthorized>>

Init == /\ submitted = FALSE
        /\ approved = FALSE
        /\ permission = TRUE
        /\ epoch = 1
        /\ certificateEpoch = 0
        /\ executed = FALSE
        /\ count = 0
        /\ executionAuthorized = TRUE

Submit == /\ ~submitted
          /\ submitted' = TRUE
          /\ UNCHANGED <<approved, permission, epoch, certificateEpoch,
                         executed, count, executionAuthorized>>

Admit == /\ submitted /\ ~approved
         /\ Authentic /\ Member /\ permission
         /\ approved' = TRUE
         /\ certificateEpoch' = epoch
         /\ UNCHANGED <<submitted, permission, epoch, executed,
                        count, executionAuthorized>>

Revoke == /\ permission
          /\ permission' = FALSE
          /\ epoch' = epoch + 1
          /\ UNCHANGED <<submitted, approved, certificateEpoch,
                         executed, count, executionAuthorized>>

Execute == /\ approved /\ ~executed
           /\ permission /\ certificateEpoch = epoch
           /\ executed' = TRUE
           /\ count' = count + 1
           /\ executionAuthorized' = permission /\ certificateEpoch = epoch
           /\ UNCHANGED <<submitted, approved, permission, epoch, certificateEpoch>>

Next == Submit \/ Admit \/ Revoke \/ Execute
Spec == Init /\ [][Next]_vars

NoUnauthorizedExecution == executed => (approved /\ Authentic /\ Member /\ executionAuthorized)
AtMostOnce == count <= 1
TypeOK == /\ submitted \in BOOLEAN /\ approved \in BOOLEAN
          /\ permission \in BOOLEAN /\ executed \in BOOLEAN
          /\ count \in Nat /\ epoch \in Nat /\ certificateEpoch \in Nat
=============================================================================
