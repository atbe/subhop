---- MODULE SwitchProtocol ----
EXTENDS Naturals, FiniteSets

\* Formal model of cliswap's concurrent credential switching, single-use refresh
\* token rotation with durable refresh-intent recovery, fingerprint-bound outgoing
\* credential classification, crash-safe journaled two-phase writes with
\* generation-reconciling rollback, and serialized stale-lock takeover.
\*
\* Verified WITHOUT -deadlock (deadlock-free via actor respawn after crashes).

CONSTANTS
    ClassifyOutgoing,       \* TRUE: reject wiped/foreign live creds before slot backup
    SerializeRefresh,       \* TRUE: serialize single-use refresh via per-slot consume lock + intent
    JournalRollback,        \* TRUE: write rollback journal before 2-step cred+meta commit & reconcile gen
    SerializeStaleTakeover, \* TRUE: guard stale-lock rmdir with sibling .takeover mutex
    Slots,                  \* e.g. {"A", "B"}
    Actors,                 \* e.g. {"w1", "w2"}
    MaxGen                  \* e.g. 2

VARIABLES
    slotGen,          \* [Slots -> 1..MaxGen]: server's active refresh token generation
    backupKind,       \* [Slots -> {"valid", "wiped", "foreign"}]: backup integrity
    backupGen,        \* [Slots -> 0..MaxGen]: stored generation in slot backup
    slotQuarantined,  \* [Slots -> BOOLEAN]: quarantined after crash between POST and persist
    liveOwner,        \* Slots: account owning live credential file
    liveKind,         \* {"valid", "wiped"}: whether live credential tokens are intact
    liveGen,          \* 0..MaxGen: generation in live credential file
    liveMeta,         \* Slots: account named in live metadata (.claude.json / active hint)
    externalDrift,    \* BOOLEAN: out-of-band external login changed liveOwner without liveMeta
    lockHolder,       \* Actors \cup {"none", "stale"}
    takeoverHolder,   \* Actors \cup {"none"}
    refreshLock,      \* [Slots -> Actors \cup {"none", "stale"}]
    refreshIntent,    \* [Slots -> BOOLEAN]: durable pre-POST intent file on disk
    actorState,       \* [Actors -> {"idle", "saw_stale", "holding_takeover", "locked", "wrote_cred", "refresh_read", "refresh_posted", "crashed"}]
    actorTarget,      \* [Actors -> Slots \cup {"none"}]
    actorReadGen,     \* [Actors -> 0..MaxGen]
    journalActive,    \* BOOLEAN: rollback journal present on disk
    journalOwner,     \* Slots \cup {"none"}: pre-switch owner recorded in journal
    journalGen,       \* 0..MaxGen: pre-switch gen recorded in journal
    tokenLost,        \* BOOLEAN: single-use refresh token double-consumed or dropped
    stolenFreshLock   \* BOOLEAN: live actor's lock deleted by stale-lock waiter

vars == <<
    slotGen, backupKind, backupGen, slotQuarantined,
    liveOwner, liveKind, liveGen, liveMeta, externalDrift,
    lockHolder, takeoverHolder, refreshLock, refreshIntent,
    actorState, actorTarget, actorReadGen,
    journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock
>>

Init ==
    /\ slotGen = [s \in Slots |-> 1]
    /\ backupKind = [s \in Slots |-> "valid"]
    /\ backupGen = [s \in Slots |-> 1]
    /\ slotQuarantined = [s \in Slots |-> FALSE]
    /\ liveOwner = "A"
    /\ liveKind = "valid"
    /\ liveGen = 1
    /\ liveMeta = "A"
    /\ externalDrift = FALSE
    /\ lockHolder = "none"
    /\ takeoverHolder = "none"
    /\ refreshLock = [s \in Slots |-> "none"]
    /\ refreshIntent = [s \in Slots |-> FALSE]
    /\ actorState = [a \in Actors |-> "idle"]
    /\ actorTarget = [a \in Actors |-> "none"]
    /\ actorReadGen = [a \in Actors |-> 0]
    /\ journalActive = FALSE
    /\ journalOwner = "none"
    /\ journalGen = 0
    /\ tokenLost = FALSE
    /\ stolenFreshLock = FALSE

\* --- External environment faults & process respawn ---

\* External CLI hits invalid_grant and wipes live tokens in place while idle.
ExternalWipeLive ==
    /\ lockHolder = "none"
    /\ ~journalActive
    /\ liveKind = "valid"
    /\ liveKind' = "wiped"
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveGen, liveMeta, externalDrift,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   actorState, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* External CLI logs into another account out-of-band (liveOwner drifts from liveMeta).
ExternalForeignLogin(s) ==
    /\ s \in Slots
    /\ s # liveMeta
    /\ ~slotQuarantined[s]
    /\ lockHolder = "none"
    /\ ~journalActive
    /\ ~externalDrift
    /\ liveOwner' = s
    /\ liveKind' = "valid"
    /\ liveGen' = slotGen[s]
    /\ externalDrift' = TRUE
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined, liveMeta,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   actorState, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* External crashed process left a stale lock directory on disk while live actors wait.
ExternalStaleLock ==
    /\ lockHolder = "none"
    /\ ~journalActive
    /\ lockHolder' = "stale"
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent,
                   actorState, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* New CLI invocation replaces a previously crashed worker (prevents finite-actor deadlock).
RestartActor(a) ==
    /\ a \in Actors
    /\ actorState[a] = "crashed"
    /\ actorState' = [actorState EXCEPT ![a] = "idle"]
    /\ actorTarget' = [actorTarget EXCEPT ![a] = "none"]
    /\ actorReadGen' = [actorReadGen EXCEPT ![a] = 0]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* --- Lock acquisition & serialized stale-lock takeover ---

AcquireLock(a, target) ==
    /\ a \in Actors
    /\ target \in Slots
    /\ actorState[a] = "idle"
    /\ lockHolder = "none"
    /\ lockHolder' = a
    /\ actorState' = [actorState EXCEPT ![a] = "locked"]
    /\ actorTarget' = [actorTarget EXCEPT ![a] = target]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

ObserveStaleLock(a) ==
    /\ a \in Actors
    /\ actorState[a] = "idle"
    /\ lockHolder = "stale"
    /\ actorState' = [actorState EXCEPT ![a] = "saw_stale"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* Fixed path step 1: acquire sibling .takeover mutex before inspecting/removing stale lock.
AcquireTakeoverSafe(a) ==
    /\ SerializeStaleTakeover
    /\ a \in Actors
    /\ actorState[a] = "saw_stale"
    /\ takeoverHolder = "none"
    /\ takeoverHolder' = a
    /\ actorState' = [actorState EXCEPT ![a] = "holding_takeover"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   lockHolder, refreshLock, refreshIntent, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* Fixed path step 2: re-check lockHolder = "stale" under .takeover mutex, clear if still stale, release.
CompleteTakeoverSafe(a) ==
    /\ SerializeStaleTakeover
    /\ a \in Actors
    /\ actorState[a] = "holding_takeover"
    /\ takeoverHolder = a
    /\ IF lockHolder = "stale"
       THEN /\ lockHolder' = "none"
            /\ UNCHANGED stolenFreshLock
       ELSE UNCHANGED <<lockHolder, stolenFreshLock>>
    /\ takeoverHolder' = "none"
    /\ actorState' = [actorState EXCEPT ![a] = "idle"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   refreshLock, refreshIntent, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost>>

\* Buggy path: remove lock without re-checking under .takeover mutex.
TakeoverStaleLockUnsafe(a) ==
    /\ ~SerializeStaleTakeover
    /\ a \in Actors
    /\ actorState[a] = "saw_stale"
    /\ IF lockHolder \in Actors
       THEN /\ stolenFreshLock' = TRUE
            /\ lockHolder' = "none"
       ELSE /\ lockHolder' = "none"
            /\ UNCHANGED stolenFreshLock
    /\ actorState' = [actorState EXCEPT ![a] = "idle"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost>>

\* --- Journal recovery before switching (reconciles against latest vault generation!) ---

RecoverPendingJournal(a) ==
    /\ a \in Actors
    /\ actorState[a] = "locked"
    /\ lockHolder = a
    /\ journalActive
    /\ LET owner == journalOwner
           \* Reconcile against vault's newest durably owned generation so recovery
           \* NEVER installs a spent refresh token after an intervening rotation.
           bestGen == IF backupGen[owner] > journalGen THEN backupGen[owner] ELSE journalGen
       IN
       /\ liveOwner' = owner
       /\ liveMeta' = owner
       /\ liveGen' = bestGen
       /\ liveKind' = IF slotQuarantined[owner] THEN "wiped" ELSE "valid"
       /\ externalDrift' = FALSE
       /\ journalActive' = FALSE
       /\ journalOwner' = "none"
       /\ journalGen' = 0
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   actorState, actorTarget, actorReadGen, tokenLost, stolenFreshLock>>

\* --- Two-phase switch: Step 1 (classify outgoing + journal + write live credential) ---

SwitchWriteCred(a) ==
    /\ a \in Actors
    /\ actorState[a] = "locked"
    /\ lockHolder = a
    /\ ~journalActive
    /\ LET tgt == actorTarget[a]
           out == liveMeta
       IN
       /\ ~slotQuarantined[tgt]
       /\ IF ClassifyOutgoing
          THEN \* Fingerprint-verified ownership check under lock: capture only if valid & owned by out
               IF liveKind = "valid" /\ liveOwner = out
               THEN /\ backupKind' = [backupKind EXCEPT ![out] = "valid"]
                    /\ backupGen' = [backupGen EXCEPT ![out] = IF liveGen > backupGen[out] THEN liveGen ELSE backupGen[out]]
               ELSE UNCHANGED <<backupKind, backupGen>>
          ELSE \* Buggy: blindly copy live credential into outgoing slot
               /\ backupKind' = [backupKind EXCEPT ![out] = IF liveKind = "wiped" THEN "wiped" ELSE IF liveOwner # out THEN "foreign" ELSE "valid"]
               /\ backupGen' = [backupGen EXCEPT ![out] = liveGen]
       /\ IF JournalRollback
          THEN /\ journalActive' = TRUE
               /\ journalOwner' = liveMeta
               /\ journalGen' = backupGen[liveMeta]
          ELSE UNCHANGED <<journalActive, journalOwner, journalGen>>
       /\ liveOwner' = tgt
       /\ liveKind' = backupKind[tgt]
       /\ liveGen' = backupGen[tgt]
       /\ externalDrift' = FALSE
       /\ actorState' = [actorState EXCEPT ![a] = "wrote_cred"]
       /\ UNCHANGED <<slotGen, slotQuarantined, liveMeta, lockHolder, takeoverHolder,
                      refreshLock, refreshIntent, actorTarget, actorReadGen, tokenLost, stolenFreshLock>>

\* --- Two-phase switch: Step 2 (commit live metadata + clear journal + release lock) ---

SwitchCommitMeta(a) ==
    /\ a \in Actors
    /\ actorState[a] = "wrote_cred"
    /\ lockHolder = a
    /\ liveMeta' = actorTarget[a]
    /\ journalActive' = FALSE
    /\ journalOwner' = "none"
    /\ journalGen' = 0
    /\ lockHolder' = "none"
    /\ actorState' = [actorState EXCEPT ![a] = "idle"]
    /\ actorTarget' = [actorTarget EXCEPT ![a] = "none"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent, actorReadGen,
                   tokenLost, stolenFreshLock>>

\* Crash mid-switch after writing live credential but before committing live metadata.
CrashMidSwitch(a) ==
    /\ a \in Actors
    /\ actorState[a] = "wrote_cred"
    /\ lockHolder = a
    /\ lockHolder' = "stale"
    /\ actorState' = [actorState EXCEPT ![a] = "crashed"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* --- Single-use refresh token rotation (per-slot consume gate + durable intent) ---

RefreshBegin(a, s) ==
    /\ a \in Actors
    /\ s \in Slots
    /\ actorState[a] = "idle"
    /\ ~slotQuarantined[s]
    /\ slotGen[s] < MaxGen
    /\ IF SerializeRefresh
       THEN /\ refreshLock[s] = "none"
            /\ ~refreshIntent[s]
            /\ refreshLock' = [refreshLock EXCEPT ![s] = a]
            /\ refreshIntent' = [refreshIntent EXCEPT ![s] = TRUE]
       ELSE UNCHANGED <<refreshLock, refreshIntent>>
    /\ actorState' = [actorState EXCEPT ![a] = "refresh_read"]
    /\ actorTarget' = [actorTarget EXCEPT ![a] = s]
    /\ actorReadGen' = [actorReadGen EXCEPT ![a] = backupGen[s]]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   lockHolder, takeoverHolder,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

RefreshPost(a) ==
    /\ a \in Actors
    /\ actorState[a] = "refresh_read"
    /\ LET s == actorTarget[a] IN
       /\ IF actorReadGen[a] = slotGen[s] /\ slotGen[s] < MaxGen
          THEN /\ slotGen' = [slotGen EXCEPT ![s] = slotGen[s] + 1]
               /\ actorReadGen' = [actorReadGen EXCEPT ![a] = slotGen[s] + 1]
               /\ UNCHANGED tokenLost
          ELSE \* Stale single-use grant posted -> server rejects / token lineage broken
               /\ tokenLost' = TRUE
               /\ UNCHANGED <<slotGen, actorReadGen>>
       /\ actorState' = [actorState EXCEPT ![a] = "refresh_posted"]
       /\ UNCHANGED <<backupKind, backupGen, slotQuarantined,
                      liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                      lockHolder, takeoverHolder, refreshLock, refreshIntent, actorTarget,
                      journalActive, journalOwner, journalGen, stolenFreshLock>>

RefreshPersist(a) ==
    /\ a \in Actors
    /\ actorState[a] = "refresh_posted"
    /\ LET s == actorTarget[a] IN
       /\ backupGen' = [backupGen EXCEPT ![s] = IF actorReadGen[a] > backupGen[s] THEN actorReadGen[a] ELSE backupGen[s]]
       /\ liveGen' = IF liveOwner = s /\ liveKind = "valid" /\ actorReadGen[a] > liveGen THEN actorReadGen[a] ELSE liveGen
       /\ IF SerializeRefresh
          THEN /\ refreshLock' = [refreshLock EXCEPT ![s] = "none"]
               /\ refreshIntent' = [refreshIntent EXCEPT ![s] = FALSE]
          ELSE UNCHANGED <<refreshLock, refreshIntent>>
       /\ actorState' = [actorState EXCEPT ![a] = "idle"]
       /\ actorTarget' = [actorTarget EXCEPT ![a] = "none"]
       /\ actorReadGen' = [actorReadGen EXCEPT ![a] = 0]
       /\ UNCHANGED <<slotGen, backupKind, slotQuarantined,
                      liveOwner, liveKind, liveMeta, externalDrift,
                      lockHolder, takeoverHolder,
                      journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* Crash between RefreshPost and RefreshPersist (server consumed grant, response lost).
\* Durable refreshIntent ensures next actor quarantines slot instead of retrying spent grant.
CrashMidRefresh(a) ==
    /\ SerializeRefresh
    /\ a \in Actors
    /\ actorState[a] = "refresh_posted"
    /\ LET s == actorTarget[a] IN
       /\ refreshLock' = [refreshLock EXCEPT ![s] = "stale"]
       /\ actorState' = [actorState EXCEPT ![a] = "crashed"]
       /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                      liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                      lockHolder, takeoverHolder, refreshIntent, actorTarget, actorReadGen,
                      journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* Recover a stale refresh lock with unresolved refreshIntent: quarantine slot cleanly.
RecoverUnresolvedRefresh(a, s) ==
    /\ SerializeRefresh
    /\ a \in Actors
    /\ s \in Slots
    /\ actorState[a] = "idle"
    /\ refreshLock[s] = "stale"
    /\ refreshIntent[s]
    /\ refreshLock' = [refreshLock EXCEPT ![s] = "none"]
    /\ refreshIntent' = [refreshIntent EXCEPT ![s] = FALSE]
    /\ slotQuarantined' = [slotQuarantined EXCEPT ![s] = TRUE]
    /\ liveKind' = IF liveOwner = s THEN "wiped" ELSE liveKind
    /\ UNCHANGED <<slotGen, backupKind, backupGen, liveOwner, liveGen, liveMeta, externalDrift,
                   lockHolder, takeoverHolder, actorState, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* If target became quarantined after lock acquisition, abort cleanly and release lock.
AbortQuarantinedSwitch(a) ==
    /\ a \in Actors
    /\ actorState[a] = "locked"
    /\ lockHolder = a
    /\ ~journalActive
    /\ slotQuarantined[actorTarget[a]]
    /\ lockHolder' = "none"
    /\ actorState' = [actorState EXCEPT ![a] = "idle"]
    /\ actorTarget' = [actorTarget EXCEPT ![a] = "none"]
    /\ UNCHANGED <<slotGen, backupKind, backupGen, slotQuarantined,
                   liveOwner, liveKind, liveGen, liveMeta, externalDrift,
                   takeoverHolder, refreshLock, refreshIntent, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

\* User re-authenticates a quarantined slot (fresh login restores vault + live if active).
ReauthQuarantinedSlot(s) ==
    /\ s \in Slots
    /\ slotQuarantined[s]
    /\ lockHolder = "none"
    /\ ~journalActive
    /\ refreshLock[s] = "none"
    /\ slotQuarantined' = [slotQuarantined EXCEPT ![s] = FALSE]
    /\ backupKind' = [backupKind EXCEPT ![s] = "valid"]
    /\ backupGen' = [backupGen EXCEPT ![s] = slotGen[s]]
    /\ liveGen' = IF liveOwner = s THEN slotGen[s] ELSE liveGen
    /\ liveKind' = IF liveOwner = s THEN "valid" ELSE liveKind
    /\ UNCHANGED <<slotGen, liveOwner, liveMeta, externalDrift,
                   lockHolder, takeoverHolder, refreshLock, refreshIntent,
                   actorState, actorTarget, actorReadGen,
                   journalActive, journalOwner, journalGen, tokenLost, stolenFreshLock>>

Next ==
    \/ ExternalWipeLive
    \/ ExternalStaleLock
    \/ \E s \in Slots : ExternalForeignLogin(s)
    \/ \E a \in Actors : RestartActor(a)
    \/ \E a \in Actors, t \in Slots : AcquireLock(a, t)
    \/ \E a \in Actors : ObserveStaleLock(a)
    \/ \E a \in Actors : AcquireTakeoverSafe(a)
    \/ \E a \in Actors : CompleteTakeoverSafe(a)
    \/ \E a \in Actors : TakeoverStaleLockUnsafe(a)
    \/ \E a \in Actors : RecoverPendingJournal(a)
    \/ \E a \in Actors : AbortQuarantinedSwitch(a)
    \/ \E s \in Slots : ReauthQuarantinedSlot(s)
    \/ \E a \in Actors : SwitchWriteCred(a)
    \/ \E a \in Actors : SwitchCommitMeta(a)
    \/ \E a \in Actors : CrashMidSwitch(a)
    \/ \E a \in Actors, s \in Slots : RefreshBegin(a, s)
    \/ \E a \in Actors : RefreshPost(a)
    \/ \E a \in Actors : RefreshPersist(a)
    \/ \E a \in Actors : CrashMidRefresh(a)
    \/ \E a \in Actors, s \in Slots : RecoverUnresolvedRefresh(a, s)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

MutualExclusion ==
    Cardinality({a \in Actors : actorState[a] \in {"locked", "wrote_cred"}}) <= 1

NoSlotPoisoning ==
    \A s \in Slots : backupKind[s] = "valid"

NoLostRefreshToken ==
    /\ ~tokenLost
    /\ \A s \in Slots :
         (~slotQuarantined[s] /\ ~refreshIntent[s] /\ (\A a \in Actors : ~(actorState[a] = "refresh_posted" /\ actorTarget[a] = s)))
         => (backupGen[s] = slotGen[s])

\* Settled healthy live credential NEVER holds a spent refresh-token generation.
LiveCredentialFresh ==
    (lockHolder = "none" /\ ~journalActive /\ liveKind = "valid" /\ ~slotQuarantined[liveOwner]
     /\ ~refreshIntent[liveOwner]
     /\ (\A a \in Actors : ~(actorState[a] = "refresh_posted" /\ actorTarget[a] = liveOwner)))
    => (liveGen = slotGen[liveOwner])

NoFreshLockStolen ==
    ~stolenFreshLock

NoUnjournaledSplitBrain ==
    /\ (liveOwner # liveMeta /\ ~externalDrift) => journalActive
    /\ (lockHolder = "none" /\ ~journalActive /\ ~externalDrift) => (liveOwner = liveMeta)

====
