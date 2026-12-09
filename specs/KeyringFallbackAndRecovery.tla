---- MODULE KeyringFallbackAndRecovery ----
EXTENDS Naturals, FiniteSets

\* Formal model of agy OS keyring fallback, bypass markers, journaled switch,
\* rollback, and RecoverJournal across real-world keyring failure modes:
\* Available, DBusNoService, DeadSocket, LockedKeychain, WinCredTooLarge,
\* FailsMidWrite, FailsMidRollback.
\*
\* Verified WITHOUT -deadlock to guarantee no wedged journals or stuck recovery.

CONSTANTS
    TolerateUnavailableRollback, \* TRUE: unavailable/locked/timeout keyring never wedges rollback or RecoverJournal
    PreventSplitBrainFallback,   \* TRUE: never silently drop keyring write when keyring still holds an old live token
    AutoGracefulDegrade,         \* TRUE: auto mode degrades cleanly to file-only on DBusNoService/DeadSocket/LockedKeychain
    Slots                        \* e.g. {"A", "B"}

KeyringStates == {
    "Available",
    "DBusNoService",
    "DeadSocket",
    "LockedKeychain",
    "WinCredTooLarge",
    "FailsMidWrite",
    "FailsMidRollback"
}

UnavailableStates == {"DBusNoService", "DeadSocket", "LockedKeychain"}
StorageModes == {"auto", "file", "keyring"}

VARIABLES
    storageMode,       \* "auto" | "file" | "keyring"
    krState,           \* KeyringStates: current OS keyring condition
    bypassMarker,      \* BOOLEAN: antigravity-keyring-unavailable marker present
    activeSlot,        \* Slots: committed registry active slot
    fileOwner,         \* Slots \cup {"none"}: live ~/.gemini/antigravity-cli/antigravity-oauth-token owner
    krOwner,           \* Slots \cup {"none"}: live OS keyring owner
    phase,             \* "idle" | "prepared" | "wrote_kr" | "wrote_file" | "rollback" | "crashed"
    targetSlot,        \* Slots \cup {"none"}
    writeKRPlanned,    \* BOOLEAN: whether this switch plans to write keyring
    krPreExisted,      \* BOOLEAN: keyring held a readable entry before switch
    journalActive,     \* BOOLEAN: .journal-agy.json present on disk
    journalFileOwner,  \* Slots \cup {"none"}: pre-switch file owner saved in journal
    journalKROwner,    \* Slots \cup {"none"}: pre-switch keyring owner saved in journal
    journalKRExisted,  \* BOOLEAN: whether journal recorded agy_keyring Existed=TRUE
    journalHasKR,      \* BOOLEAN: whether journal includes an agy_keyring surface
    journalWedged,     \* BOOLEAN: rollback / RecoverJournal failed due to unavailable keyring
    autoDegradeFailed  \* BOOLEAN: auto mode failed hard instead of degrading on unavailable keyring

vars == <<
    storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
    phase, targetSlot, writeKRPlanned, krPreExisted,
    journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
    journalWedged, autoDegradeFailed
>>

\* Keyring is readable by agy unless bypassed or daemon/keychain is unreachable/locked.
KeyringReadable ==
    /\ ~bypassMarker
    /\ krState \notin UnavailableStates

\* Whether subhop intends to use keyring given storageMode and bypass marker.
UseKeyring ==
    CASE storageMode = "file"    -> FALSE
      [] storageMode = "keyring" -> TRUE
      [] storageMode = "auto"    -> ~bypassMarker

Init ==
    /\ storageMode \in StorageModes
    /\ krState \in KeyringStates
    /\ bypassMarker \in BOOLEAN
    /\ activeSlot = "A"
    /\ fileOwner = "A"
    /\ krOwner = IF ~bypassMarker /\ krState \notin UnavailableStates THEN "A" ELSE "none"
    /\ phase = "idle"
    /\ targetSlot = "none"
    /\ writeKRPlanned = FALSE
    /\ krPreExisted = FALSE
    /\ journalActive = FALSE
    /\ journalFileOwner = "none"
    /\ journalKROwner = "none"
    /\ journalKRExisted = FALSE
    /\ journalHasKR = FALSE
    /\ journalWedged = FALSE
    /\ autoDegradeFailed = FALSE

\* --- Environment changes while idle ---

\* OS keyring state can shift between operations (e.g. D-Bus dies, SSH locks keychain, daemon restarts).
ChangeKeyringState(st) ==
    /\ st \in KeyringStates
    /\ phase = "idle"
    /\ ~journalActive
    /\ krState' = st
    /\ krOwner' = IF st \in UnavailableStates THEN "none"
                  ELSE IF krOwner = "none" /\ ~bypassMarker THEN fileOwner
                  ELSE krOwner
    /\ UNCHANGED <<storageMode, bypassMarker, activeSlot, fileOwner,
                   phase, targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

\* agy writes antigravity-keyring-unavailable bypass marker when keyring fails,
\* or clears it only once keyring is healthy/consistent (empty or matches file).
AddBypassMarker ==
    /\ phase = "idle"
    /\ ~journalActive
    /\ ~bypassMarker
    /\ bypassMarker' = TRUE
    /\ UNCHANGED <<storageMode, krState, activeSlot, fileOwner, krOwner,
                   phase, targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

RemoveBypassMarkerWhenClean ==
    /\ phase = "idle"
    /\ ~journalActive
    /\ bypassMarker
    /\ (krOwner = "none" \/ krOwner = fileOwner \/ krState \in UnavailableStates)
    /\ bypassMarker' = FALSE
    /\ UNCHANGED <<storageMode, krState, activeSlot, fileOwner, krOwner,
                   phase, targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

\* --- Step 1: Begin switch (pre-flight WinCred check, keyring probe, write .journal-agy.json) ---

BeginSwitch(tgt) ==
    /\ tgt \in Slots
    /\ tgt # activeSlot
    /\ phase = "idle"
    /\ ~journalActive
    /\ IF UseKeyring
       THEN
         CASE krState \in UnavailableStates ->
              \* Keyring unreachable / dead socket / locked keychain at pre-flight probe.
              IF storageMode = "auto"
              THEN IF AutoGracefulDegrade
                   THEN \* Cleanly degrade to file-only before writing journal (no agy_keyring surface!).
                        /\ phase' = "prepared"
                        /\ targetSlot' = tgt
                        /\ writeKRPlanned' = FALSE
                        /\ krPreExisted' = FALSE
                        /\ journalActive' = TRUE
                        /\ journalFileOwner' = fileOwner
                        /\ journalKROwner' = "none"
                        /\ journalKRExisted' = FALSE
                        /\ journalHasKR' = FALSE
                        /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                                       journalWedged, autoDegradeFailed>>
                   ELSE \* Buggy: DBusNoService/DeadSocket/LockedKeychain fails hard in auto mode.
                        /\ autoDegradeFailed' = TRUE
                        /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                                       phase, targetSlot, writeKRPlanned, krPreExisted,
                                       journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                                       journalWedged>>
              ELSE \* Explicit storageMode = "keyring": fail fast pre-mutation, no journal written.
                   UNCHANGED vars
         [] krState = "WinCredTooLarge" ->
              \* Compact target payload exceeds Windows CredMan 2560B cap.
              IF PreventSplitBrainFallback
              THEN \* Pre-flight rejects before any live write when keyring holds an existing account
                   \* (or explicit keyring mode), preventing split-brain.
                   IF krOwner # "none" \/ storageMode = "keyring"
                   THEN UNCHANGED vars
                   ELSE \* No keyring entry exists and auto mode -> safe file-only fallback.
                        /\ phase' = "prepared"
                        /\ targetSlot' = tgt
                        /\ writeKRPlanned' = FALSE
                        /\ krPreExisted' = FALSE
                        /\ journalActive' = TRUE
                        /\ journalFileOwner' = fileOwner
                        /\ journalKROwner' = "none"
                        /\ journalKRExisted' = FALSE
                        /\ journalHasKR' = FALSE
                        /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                                       journalWedged, autoDegradeFailed>>
              ELSE \* Buggy: falls back to file-only even while keyring still holds old account!
                   /\ phase' = "prepared"
                   /\ targetSlot' = tgt
                   /\ writeKRPlanned' = FALSE
                   /\ krPreExisted' = (krOwner # "none")
                   /\ journalActive' = TRUE
                   /\ journalFileOwner' = fileOwner
                   /\ journalKROwner' = krOwner
                   /\ journalKRExisted' = (krOwner # "none")
                   /\ journalHasKR' = FALSE
                   /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                                  journalWedged, autoDegradeFailed>>
         [] OTHER ->
              \* Keyring reachable at pre-flight ("Available", "FailsMidWrite", "FailsMidRollback").
              /\ phase' = "prepared"
              /\ targetSlot' = tgt
              /\ writeKRPlanned' = TRUE
              /\ krPreExisted' = (krOwner # "none")
              /\ journalActive' = TRUE
              /\ journalFileOwner' = fileOwner
              /\ journalKROwner' = krOwner
              /\ journalKRExisted' = (krOwner # "none")
              /\ journalHasKR' = TRUE
              /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                             journalWedged, autoDegradeFailed>>
       ELSE
         \* File-only mode (storageMode = "file" or auto with bypassMarker).
         IF PreventSplitBrainFallback /\ storageMode = "file" /\ ~bypassMarker /\ krState \notin UnavailableStates /\ krOwner # "none"
         THEN \* Clear stale keyring (or seed bypass marker) before file-only write so agy does not read stale keyring.
              /\ bypassMarker' = TRUE
              /\ phase' = "prepared"
              /\ targetSlot' = tgt
              /\ writeKRPlanned' = FALSE
              /\ krPreExisted' = FALSE
              /\ journalActive' = TRUE
              /\ journalFileOwner' = fileOwner
              /\ journalKROwner' = "none"
              /\ journalKRExisted' = FALSE
              /\ journalHasKR' = FALSE
              /\ UNCHANGED <<storageMode, krState, activeSlot, fileOwner, krOwner,
                             journalWedged, autoDegradeFailed>>
         ELSE
              /\ phase' = "prepared"
              /\ targetSlot' = tgt
              /\ writeKRPlanned' = FALSE
              /\ krPreExisted' = FALSE
              /\ journalActive' = TRUE
              /\ journalFileOwner' = fileOwner
              /\ journalKROwner' = "none"
              /\ journalKRExisted' = FALSE
              /\ journalHasKR' = FALSE
              /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                             journalWedged, autoDegradeFailed>>

\* --- Step 2: Write keyring (if planned) ---

WriteKeyringSuccess ==
    /\ phase = "prepared"
    /\ writeKRPlanned
    /\ krState \in {"Available", "FailsMidRollback"}
    /\ krOwner' = targetSlot
    /\ phase' = "wrote_kr"
    /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner,
                   targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

WriteKeyringFail ==
    /\ phase = "prepared"
    /\ writeKRPlanned
    /\ krState = "FailsMidWrite"
    /\ IF ~PreventSplitBrainFallback /\ storageMode = "auto"
       THEN \* Buggy: silently drops keyring write and continues to file write despite krPreExisted!
            /\ writeKRPlanned' = FALSE
            /\ phase' = "wrote_kr"
            /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                           targetSlot, krPreExisted,
                           journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                           journalWedged, autoDegradeFailed>>
       ELSE \* Safe: abort and enter rollback so krOwner and fileOwner remain consistent.
            /\ phase' = "rollback"
            /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                           targetSlot, writeKRPlanned, krPreExisted,
                           journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                           journalWedged, autoDegradeFailed>>

SkipKeyringWrite ==
    /\ phase = "prepared"
    /\ ~writeKRPlanned
    /\ phase' = "wrote_kr"
    /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                   targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

\* --- Step 3: Write primary token file (or fail and roll back) ---

WriteFileSuccess ==
    /\ phase = "wrote_kr"
    /\ fileOwner' = targetSlot
    /\ phase' = "wrote_file"
    /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, krOwner,
                   targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

WriteFileFail ==
    /\ phase = "wrote_kr"
    /\ phase' = "rollback"
    /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, fileOwner, krOwner,
                   targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

\* --- Step 4: Commit switch or crash mid-switch ---

CommitSwitch ==
    /\ phase = "wrote_file"
    /\ activeSlot' = targetSlot
    /\ phase' = "idle"
    /\ targetSlot' = "none"
    /\ writeKRPlanned' = FALSE
    /\ krPreExisted' = FALSE
    /\ journalActive' = FALSE
    /\ journalFileOwner' = "none"
    /\ journalKROwner' = "none"
    /\ journalKRExisted' = FALSE
    /\ journalHasKR' = FALSE
    /\ UNCHANGED <<storageMode, krState, bypassMarker, fileOwner, krOwner,
                   journalWedged, autoDegradeFailed>>

\* Crash mid-switch: OS keyring may also become unavailable before next invocation runs RecoverJournal!
CrashMidSwitch(nextKRState) ==
    /\ nextKRState \in KeyringStates
    /\ phase \in {"wrote_kr", "wrote_file"}
    /\ phase' = "crashed"
    /\ krState' = nextKRState
    /\ krOwner' = IF nextKRState \in UnavailableStates THEN "none" ELSE krOwner
    /\ UNCHANGED <<storageMode, bypassMarker, activeSlot, fileOwner,
                   targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

\* --- Step 5: Rollback / RecoverJournal ---

\* Rollback or crash recovery restores file surface and keyring surface, then clears journal.
RecoverOrRollback ==
    /\ phase \in {"rollback", "crashed"}
    /\ journalActive
    /\ LET krRestorable == krState = "Available"
           krAlreadyMatches == krOwner = journalKROwner
       IN
       IF ~journalHasKR \/ ~UseKeyring \/ krRestorable
       THEN \* File restored; keyring either not in journal, bypassed, or restored cleanly.
            /\ fileOwner' = journalFileOwner
            /\ krOwner' = IF journalHasKR /\ UseKeyring /\ krRestorable
                          THEN IF journalKRExisted THEN journalKROwner ELSE "none"
                          ELSE krOwner
            /\ phase' = "idle"
            /\ targetSlot' = "none"
            /\ writeKRPlanned' = FALSE
            /\ krPreExisted' = FALSE
            /\ journalActive' = FALSE
            /\ journalFileOwner' = "none"
            /\ journalKROwner' = "none"
            /\ journalKRExisted' = FALSE
            /\ journalHasKR' = FALSE
            /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot,
                           journalWedged, autoDegradeFailed>>
       ELSE
            \* Keyring surface is in journal and UseKeyring is TRUE, but keyring is unavailable/failing on rollback.
            IF TolerateUnavailableRollback
            THEN
                 \* 1) Always restore file surface.
                 \* 2) If keyring already holds journalKROwner (e.g. Set failed before mutating), no write needed.
                 \* 3) If keyring is unreachable (DBusNoService/DeadSocket/LockedKeychain), skip keyring restore
                 \*    without wedging the journal (and if keyring had been mutated before disappearing, mark bypass).
                 \* 4) If keyring is still reachable but FailsMidRollback/WinCredTooLarge while holding targetSlot,
                 \*    seed bypassMarker so agy reads the restored file instead of stale keyring, and clear journal.
                 /\ fileOwner' = journalFileOwner
                 /\ bypassMarker' = IF ~krAlreadyMatches /\ krState \notin UnavailableStates
                                    THEN TRUE ELSE bypassMarker
                 /\ phase' = "idle"
                 /\ targetSlot' = "none"
                 /\ writeKRPlanned' = FALSE
                 /\ krPreExisted' = FALSE
                 /\ journalActive' = FALSE
                 /\ journalFileOwner' = "none"
                 /\ journalKROwner' = "none"
                 /\ journalKRExisted' = FALSE
                 /\ journalHasKR' = FALSE
                 /\ UNCHANGED <<storageMode, krState, activeSlot, krOwner,
                                journalWedged, autoDegradeFailed>>
            ELSE \* Buggy: keyring error during rollback/RecoverJournal leaves journal wedged on disk!
                 /\ fileOwner' = journalFileOwner
                 /\ journalWedged' = TRUE
                 /\ phase' = "crashed"
                 /\ UNCHANGED <<storageMode, krState, bypassMarker, activeSlot, krOwner,
                                targetSlot, writeKRPlanned, krPreExisted,
                                journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                                autoDegradeFailed>>

\* Recovery action when journalWedged in buggy check (prevents spurious deadlock so TLC reports NoWedgedJournal).
RetryAfterWedge ==
    /\ journalWedged
    /\ krState' = "Available"
    /\ UNCHANGED <<storageMode, bypassMarker, activeSlot, fileOwner, krOwner,
                   phase, targetSlot, writeKRPlanned, krPreExisted,
                   journalActive, journalFileOwner, journalKROwner, journalKRExisted, journalHasKR,
                   journalWedged, autoDegradeFailed>>

Next ==
    \/ \E st \in KeyringStates : ChangeKeyringState(st)
    \/ AddBypassMarker
    \/ RemoveBypassMarkerWhenClean
    \/ \E tgt \in Slots : BeginSwitch(tgt)
    \/ WriteKeyringSuccess
    \/ WriteKeyringFail
    \/ SkipKeyringWrite
    \/ WriteFileSuccess
    \/ WriteFileFail
    \/ CommitSwitch
    \/ \E st \in KeyringStates : CrashMidSwitch(st)
    \/ RecoverOrRollback
    \/ RetryAfterWedge

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* 1. Unavailable / failing keyring MUST NEVER wedge rollback or RecoverJournal.
NoWedgedJournal ==
    ~journalWedged

\* 2. Whenever settled (idle, no pending journal), if keyring is active and readable by agy,
\*    keyring and file MUST agree on the committed active account (no split-brain).
NoKeyringFileSplitBrain ==
    (phase = "idle" /\ ~journalActive) =>
        /\ fileOwner = activeSlot
        /\ (KeyringReadable /\ krOwner # "none") => (krOwner = fileOwner)

\* 3. In auto mode, an unavailable keyring (DBusNoService / DeadSocket / LockedKeychain)
\*    must degrade gracefully to file-only rather than failing hard.
AutoModeGracefulDegrade ==
    ~autoDegradeFailed

====
