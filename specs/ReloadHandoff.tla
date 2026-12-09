---- MODULE ReloadHandoff ----
EXTENDS Naturals, FiniteSets

\* Formal model of subhop's rex/tmux agy pane reload state machine:
\* - Pane states: idle, stalled, busy, busy_quota_text, modal, self, other, wrapper_idle
\* - Faults: exit timeout, UUID parse fail / injection payload, concurrent `subhop use`
\*   mid-reload, relaunch failure
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    GuardBusyAndSelf,     \* TRUE: never kill busy (incl. quota-text-in-output), self, or non-agy panes
    PreserveWrapperFlags, \* TRUE: recognize caskroom/wrapper argv and preserve original startup flags
    StrictUUIDAndQuoting, \* TRUE: reject non-UUID / shell metacharacters before SendText
    RecoverExitedPane     \* TRUE: recover pane after /exit on UUID wrap/miss or transient relaunch fail

PaneKinds == {
    "idle",
    "stalled",
    "busy",
    "busy_quota_text",
    "modal",
    "self",
    "other",
    "wrapper_idle"
}

ExitOutcomes == {"uuid_ok", "uuid_injected", "uuid_missing", "exit_timeout"}
RelaunchOutcomes == {"ok", "fail_once"}

VARIABLES
    paneKind,          \* PaneKinds: initial classification of the pane
    forceMode,         \* BOOLEAN: --force / --all flag
    includeSelf,       \* BOOLEAN: --include-self flag
    paneHasFlags,      \* BOOLEAN: original agy process had startup flags (--dangerously-skip-permissions, etc.)
    capturedFlags,     \* BOOLEAN: flags captured before /exit
    activeAccount,     \* {"A", "B"}: live account on disk
    switchInFlight,    \* BOOLEAN: concurrent `subhop use` currently mutating credentials
    step,              \* "init" | "inspected" | "interrupted" | "dismissed_modal" | "sent_exit" | "exited_shell" | "relaunching" | "done" | "skipped" | "failed"
    exitOutcome,       \* ExitOutcomes: fault injection for /exit
    relaunchOutcome,   \* RelaunchOutcomes: fault injection for relaunch
    relaunchAttempts,  \* 0..2
    paneRunningAgy,    \* BOOLEAN: whether agy is currently running in the pane
    paneAccount,       \* {"A", "B"}: account loaded in running agy process
    killedBusyOrSelf,  \* BOOLEAN: safety violation flag
    droppedFlags,      \* BOOLEAN: safety violation flag
    shellInjected,     \* BOOLEAN: safety violation flag
    orphanedExited     \* BOOLEAN: safety violation flag (left bare shell after we exited agy)

vars == <<
    paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
    activeAccount, switchInFlight, step, exitOutcome, relaunchOutcome, relaunchAttempts,
    paneRunningAgy, paneAccount,
    killedBusyOrSelf, droppedFlags, shellInjected, orphanedExited
>>

IsAgyPane == paneKind # "other"
IsBusyKind == paneKind \in {"busy", "busy_quota_text"}
IsSelfKind == paneKind = "self"

Init ==
    /\ paneKind \in PaneKinds
    /\ forceMode \in BOOLEAN
    /\ includeSelf \in BOOLEAN
    /\ paneHasFlags = (paneKind \in {"idle", "stalled", "busy", "busy_quota_text", "modal", "self", "wrapper_idle"})
    /\ capturedFlags = FALSE
    /\ activeAccount = "A"
    /\ switchInFlight = FALSE
    /\ step = "init"
    /\ exitOutcome \in ExitOutcomes
    /\ relaunchOutcome \in RelaunchOutcomes
    /\ relaunchAttempts = 0
    /\ paneRunningAgy = (paneKind # "other")
    /\ paneAccount = "A"
    /\ killedBusyOrSelf = FALSE
    /\ droppedFlags = FALSE
    /\ shellInjected = FALSE
    /\ orphanedExited = FALSE

\* --- Concurrent `subhop use` mid-reload ---

ConcurrentSwitchStart ==
    /\ ~switchInFlight
    /\ activeAccount = "A"
    /\ step \in {"init", "inspected", "sent_exit", "exited_shell"}
    /\ switchInFlight' = TRUE
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, step, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneRunningAgy, paneAccount,
                   killedBusyOrSelf, droppedFlags, shellInjected, orphanedExited>>

ConcurrentSwitchCommit ==
    /\ switchInFlight
    /\ switchInFlight' = FALSE
    /\ activeAccount' = "B"
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   step, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneRunningAgy, paneAccount,
                   killedBusyOrSelf, droppedFlags, shellInjected, orphanedExited>>

\* --- Step 1: Classify pane and capture argv BEFORE sending /exit ---

InspectAndDecide ==
    /\ step = "init"
    /\ IF paneKind = "other"
       THEN \* Non-agy pane (e.g. shell, vim, claude code): always skip.
            /\ step' = "skipped"
            /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
       ELSE IF IsSelfKind /\ ~includeSelf
       THEN IF GuardBusyAndSelf
            THEN /\ step' = "skipped"
                 /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
            ELSE \* Buggy: ignores IsSelf and proceeds to kill own pane.
                 /\ step' = "inspected"
                 /\ capturedFlags' = paneHasFlags
                 /\ UNCHANGED killedBusyOrSelf
       ELSE IF paneKind = "busy" /\ ~forceMode
       THEN /\ step' = "skipped"
            /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
       ELSE IF paneKind = "busy_quota_text" /\ ~forceMode
       THEN IF GuardBusyAndSelf
            THEN \* Safe: busy spinner / esc-to-cancel takes precedence over quota text in scrollback.
                 /\ step' = "skipped"
                 /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
            ELSE \* Buggy: isQuotaStalled overrides hasCancel/hasSpinner and kills busy pane without --force!
                 /\ step' = "inspected"
                 /\ capturedFlags' = paneHasFlags
                 /\ UNCHANGED killedBusyOrSelf
       ELSE \* Eligible pane: inspect argv before sending /exit.
            /\ step' = "inspected"
            /\ capturedFlags' = IF paneKind = "wrapper_idle" /\ ~PreserveWrapperFlags
                                THEN FALSE
                                ELSE paneHasFlags
            /\ UNCHANGED killedBusyOrSelf
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags,
                   activeAccount, switchInFlight, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneRunningAgy, paneAccount, droppedFlags, shellInjected, orphanedExited>>

\* --- Step 2: Interrupt busy pane (only when forceMode) or dismiss modal ---

InterruptOrDismiss ==
    /\ step = "inspected"
    /\ IF IsBusyKind
       THEN IF forceMode
            THEN \* Interrupt succeeds cleanly -> proceed to send /exit.
                 /\ step' = "dismissed_modal"
                 /\ UNCHANGED killedBusyOrSelf
            ELSE \* Reached here only in buggy mode when busy_quota_text bypassed busy guard!
                 /\ killedBusyOrSelf' = TRUE
                 /\ step' = "dismissed_modal"
       ELSE IF paneKind = "modal"
       THEN /\ step' = "dismissed_modal"
            /\ UNCHANGED killedBusyOrSelf
       ELSE /\ step' = "dismissed_modal"
            /\ UNCHANGED killedBusyOrSelf
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneRunningAgy, paneAccount, droppedFlags, shellInjected, orphanedExited>>

\* --- Step 3: Send /exit ---

SendExit ==
    /\ step = "dismissed_modal"
    /\ killedBusyOrSelf' = (killedBusyOrSelf \/ (IsSelfKind /\ ~includeSelf) \/ (IsBusyKind /\ ~forceMode))
    /\ step' = "sent_exit"
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneRunningAgy, paneAccount, droppedFlags, shellInjected, orphanedExited>>

\* --- Step 4: Wait for /exit and parse conversation UUID ---

WaitForExit ==
    /\ step = "sent_exit"
    /\ CASE exitOutcome = "exit_timeout" ->
            \* agy never exited; pane is still running agy (not orphaned). Fail cleanly.
            /\ step' = "failed"
            /\ UNCHANGED <<paneRunningAgy, shellInjected, orphanedExited>>
         [] exitOutcome = "uuid_ok" ->
            /\ paneRunningAgy' = FALSE
            /\ step' = "exited_shell"
            /\ UNCHANGED <<shellInjected, orphanedExited>>
         [] exitOutcome = "uuid_injected" ->
            \* Malicious or corrupt line containing shell metacharacters after /exit.
            /\ paneRunningAgy' = FALSE
            /\ IF StrictUUIDAndQuoting
               THEN \* Reject injected UUID; do NOT pass it to SendText.
                    IF RecoverExitedPane
                    THEN \* Safe fallback: relaunch with -c (no untrusted UUID) so pane is not orphaned!
                         /\ step' = "exited_shell"
                         /\ UNCHANGED <<shellInjected, orphanedExited>>
                    ELSE \* Buggy: aborts leaving bare shell orphaned.
                         /\ step' = "failed"
                         /\ orphanedExited' = TRUE
                         /\ UNCHANGED shellInjected
               ELSE \* Buggy: passes unvalidated string into shell relaunch command!
                    /\ shellInjected' = TRUE
                    /\ step' = "exited_shell"
                    /\ UNCHANGED orphanedExited
         [] exitOutcome = "uuid_missing" ->
            \* agy exited cleanly (e.g. empty session or narrow-pane wrapped UUID).
            /\ paneRunningAgy' = FALSE
            /\ IF RecoverExitedPane
               THEN \* Recover cleanly via fallback relaunch (agy <flags> -c) instead of orphaning pane.
                    /\ step' = "exited_shell"
                    /\ UNCHANGED <<shellInjected, orphanedExited>>
               ELSE \* Buggy: gives up and leaves pane orphaned at bare shell prompt!
                    /\ step' = "failed"
                    /\ orphanedExited' = TRUE
                    /\ UNCHANGED shellInjected
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, exitOutcome, relaunchOutcome, relaunchAttempts,
                   paneAccount, killedBusyOrSelf, droppedFlags>>

\* --- Step 5: Relaunch agy (waiting for any in-flight `subhop use` switch to settle first) ---

RelaunchAttempt ==
    /\ step = "exited_shell"
    /\ ~switchInFlight \* Wait until concurrent switch commits before launching agy.
    /\ relaunchAttempts < 2
    /\ IF relaunchOutcome = "fail_once" /\ relaunchAttempts = 0
       THEN IF RecoverExitedPane
            THEN \* Transient relaunch miss: retry once cleanly.
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ UNCHANGED <<step, paneRunningAgy, paneAccount, droppedFlags, orphanedExited>>
            ELSE \* Buggy: no retry/recovery, leaves pane orphaned at shell!
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ step' = "failed"
                 /\ orphanedExited' = TRUE
                 /\ UNCHANGED <<paneRunningAgy, paneAccount, droppedFlags>>
       ELSE \* Relaunch succeeds with preserved flags and settled activeAccount.
            /\ relaunchAttempts' = relaunchAttempts + 1
            /\ paneRunningAgy' = TRUE
            /\ paneAccount' = activeAccount
            /\ droppedFlags' = (droppedFlags \/ (paneHasFlags /\ ~capturedFlags))
            /\ step' = "done"
            /\ UNCHANGED orphanedExited
    /\ UNCHANGED <<paneKind, forceMode, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, exitOutcome, relaunchOutcome,
                   killedBusyOrSelf, shellInjected>>

\* Terminal stuttering step (prevents spurious finite-run deadlock in TLC/everystate).
TerminalStutter ==
    /\ step \in {"done", "skipped", "failed"}
    /\ ~switchInFlight
    /\ UNCHANGED vars

Next ==
    \/ ConcurrentSwitchStart
    \/ ConcurrentSwitchCommit
    \/ InspectAndDecide
    \/ InterruptOrDismiss
    \/ SendExit
    \/ WaitForExit
    \/ RelaunchAttempt
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* 1. Never interrupt or kill a busy pane (without --force) or the caller's own pane (without --include-self).
NeverKillBusyOrSelf ==
    ~killedBusyOrSelf

\* 2. Never drop original startup flags (--dangerously-skip-permissions, --model, etc.) on relaunch.
NeverDropOriginalFlags ==
    ~droppedFlags

\* 3. Never inject unvalidated UUID or shell metacharacters into SendText.
NeverInjectShell ==
    ~shellInjected

\* 4. Never leave a pane orphaned at a bare shell prompt after sending /exit.
NoOrphanedExitedPane ==
    /\ ~orphanedExited
    /\ (step \in {"done", "failed"} /\ IsAgyPane) => paneRunningAgy

====
