---- MODULE ReloadHandoff ----
EXTENDS Naturals, FiniteSets

\* Formal model of subhop's rex/tmux agy pane reload state machine:
\* - Pane states: idle, stalled, busy, busy_quota_text, modal, self, other, wrapper_idle
\* - Faults: exit timeout, late exit completing after timeout, partial /exit dropped chars
\*   leaving dirty input (`> it`), UUID parse fail / injection payload, wrapped UUID with
\*   prior shell history, concurrent `subhop use` mid-reload, transient relaunch send error,
\*   and shell silently swallowing relaunch input during prompt initialization.
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    GuardBusyAndSelf,     \* TRUE: never kill busy (incl. quota-text-in-output), self, or non-agy panes
    GuardIdle,            \* TRUE: never restart idle (non-working) panes without --include-idle / --all
    PreserveWrapperFlags, \* TRUE: recognize caskroom/wrapper argv and preserve original startup flags
    StrictUUIDAndQuoting, \* TRUE: reject non-UUID / shell metacharacters before SendText
    RecoverExitedPane,    \* TRUE: recover pane after /exit on UUID wrap/miss, late exit, or relaunch fail
    VerifyExitAndRelaunch,\* TRUE: clear/retry partial /exit (`> it`), retry swallowed relaunch, persist RecoverExited
    VerifyModalDismiss    \* TRUE: verify blocking modal cleared after Escape before sending /exit

PaneKinds == {
    "idle",
    "idle_quota_text",
    "stalled",
    "stalled_drawer",
    "stalled_quota_modal",
    "busy",
    "busy_quota_text",
    "busy_subagents",
    "modal",
    "self",
    "other",
    "wrapper_idle"
}

ExitOutcomes == {
    "uuid_ok",
    "uuid_injected",
    "uuid_missing",
    "uuid_wrapped_history",
    "partial_exit_drop",
    "exit_timeout",
    "late_exit_after_timeout"
}

RelaunchOutcomes == {"ok", "fail_once", "swallowed_once", "booting_tui"}

VARIABLES
    paneKind,             \* PaneKinds: initial classification of the pane
    forceMode,            \* BOOLEAN: --force / --all flag
    includeIdle,          \* BOOLEAN: --include-idle / --all flag
    includeSelf,          \* BOOLEAN: --include-self flag
    paneHasFlags,         \* BOOLEAN: original agy process had startup flags (--dangerously-skip-permissions, etc.)
    capturedFlags,        \* BOOLEAN: flags captured before /exit
    activeAccount,        \* {"A", "B"}: live account on disk
    switchInFlight,       \* BOOLEAN: concurrent `subhop use` currently mutating credentials
    step,                 \* "init" | "inspected" | "dismissed_modal" | "sent_exit" | "exited_shell" | "late_exited_pending" | "done" | "skipped" | "failed"
    modalStuck,           \* BOOLEAN: fault injection where blocking modal stays open after Escape
    exitOutcome,          \* ExitOutcomes: fault injection for /exit
    relaunchOutcome,      \* RelaunchOutcomes: fault injection for relaunch
    exitAttempts,         \* 0..2
    relaunchAttempts,     \* 0..2
    pendingRecover,       \* BOOLEAN: durable RecoverExited hint persisted for catch-up tick
    userActiveInShell,    \* BOOLEAN: user typed a shell command or opened another tool after late exit
    paneRunningAgy,       \* BOOLEAN: whether agy is currently running in the pane
    paneAccount,          \* {"A", "B"}: account loaded in running agy process
    dirtyExitFragment,    \* BOOLEAN: leftover partial /exit (`> it`) sitting in input box
    killedBusyOrSelf,     \* BOOLEAN: safety violation flag
    restartedIdle,        \* BOOLEAN: safety violation flag (restarted idle pane without --include-idle)
    droppedFlags,         \* BOOLEAN: safety violation flag
    shellInjected,        \* BOOLEAN: safety violation flag
    orphanedExited,       \* BOOLEAN: safety violation flag (left bare shell after we exited agy)
    hijackedActiveShell,  \* BOOLEAN: safety violation flag (typed relaunch into active user shell)
    injectedIntoBootingTUI,\* BOOLEAN: safety violation flag (double-sent relaunch into booting TUI)
    sentExitIntoModal     \* BOOLEAN: safety violation flag (sent /exit into un-dismissed blocking modal)

vars == <<
    paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
    activeAccount, switchInFlight, step, modalStuck, exitOutcome, relaunchOutcome,
    exitAttempts, relaunchAttempts, pendingRecover, userActiveInShell,
    paneRunningAgy, paneAccount, dirtyExitFragment,
    killedBusyOrSelf, restartedIdle, droppedFlags, shellInjected, orphanedExited,
    hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal
>>

IsAgyPane == paneKind # "other"
IsIdleKind == paneKind \in {"idle", "idle_quota_text", "modal", "wrapper_idle"}
IsBusyKind == paneKind \in {"busy", "busy_quota_text", "busy_subagents"}
IsSelfKind == paneKind = "self"

Init ==
    /\ paneKind \in PaneKinds
    /\ forceMode \in BOOLEAN
    /\ includeIdle \in BOOLEAN
    /\ includeSelf \in BOOLEAN
    /\ paneHasFlags = (paneKind \in {"idle", "idle_quota_text", "stalled", "stalled_drawer", "stalled_quota_modal", "busy", "busy_quota_text", "busy_subagents", "modal", "self", "wrapper_idle"})
    /\ capturedFlags = FALSE
    /\ activeAccount = "A"
    /\ switchInFlight = FALSE
    /\ step = "init"
    /\ modalStuck \in (IF paneKind \in {"modal", "stalled_quota_modal"} THEN BOOLEAN ELSE {FALSE})
    /\ exitOutcome \in ExitOutcomes
    /\ relaunchOutcome \in RelaunchOutcomes
    /\ exitAttempts = 0
    /\ relaunchAttempts = 0
    /\ pendingRecover = FALSE
    /\ userActiveInShell = FALSE
    /\ paneRunningAgy = (paneKind # "other")
    /\ paneAccount = "A"
    /\ dirtyExitFragment = FALSE
    /\ killedBusyOrSelf = FALSE
    /\ restartedIdle = FALSE
    /\ droppedFlags = FALSE
    /\ shellInjected = FALSE
    /\ orphanedExited = FALSE
    /\ hijackedActiveShell = FALSE
    /\ injectedIntoBootingTUI = FALSE
    /\ sentExitIntoModal = FALSE

\* --- Concurrent `subhop use` mid-reload ---

ConcurrentSwitchStart ==
    /\ ~switchInFlight
    /\ activeAccount = "A"
    /\ step \in {"init", "inspected", "sent_exit", "exited_shell", "late_exited_pending"}
    /\ switchInFlight' = TRUE
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, step, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, pendingRecover, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   killedBusyOrSelf, restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

ConcurrentSwitchCommit ==
    /\ switchInFlight
    /\ switchInFlight' = FALSE
    /\ activeAccount' = "B"
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   step, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, pendingRecover, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   killedBusyOrSelf, restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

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
       ELSE IF IsIdleKind /\ ~includeIdle
       THEN IF GuardIdle
            THEN \* Safe: idle panes (not currently working) are left alone by default.
                 /\ step' = "skipped"
                 /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
            ELSE \* Buggy: blanket-restarts idle panes without --include-idle!
                 /\ step' = "inspected"
                 /\ capturedFlags' = IF paneKind = "wrapper_idle" /\ ~PreserveWrapperFlags
                                     THEN FALSE
                                     ELSE paneHasFlags
                 /\ UNCHANGED killedBusyOrSelf
       ELSE IF paneKind = "busy" /\ ~forceMode
       THEN /\ step' = "skipped"
            /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
       ELSE IF paneKind \in {"busy_quota_text", "busy_subagents"} /\ ~forceMode
       THEN IF GuardBusyAndSelf
            THEN \* Safe: busy spinner / esc-to-cancel / active background subagents take precedence.
                 /\ step' = "skipped"
                 /\ UNCHANGED <<capturedFlags, killedBusyOrSelf>>
            ELSE \* Buggy: ignores busy / active subagents guard and kills busy pane without --force!
                 /\ step' = "inspected"
                 /\ capturedFlags' = paneHasFlags
                 /\ UNCHANGED killedBusyOrSelf
       ELSE \* Eligible pane (stalled, or idle with --include-idle, or busy with --force): inspect argv before sending /exit.
            /\ step' = "inspected"
            /\ capturedFlags' = IF paneKind = "wrapper_idle" /\ ~PreserveWrapperFlags
                                THEN FALSE
                                ELSE paneHasFlags
            /\ UNCHANGED killedBusyOrSelf
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, pendingRecover, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

\* --- Step 2: Interrupt busy pane (only when forceMode) or dismiss modal ---

InterruptOrDismiss ==
    /\ step = "inspected"
    /\ IF IsBusyKind
       THEN IF forceMode
            THEN \* Interrupt succeeds cleanly -> proceed to send /exit.
                 /\ step' = "dismissed_modal"
                 /\ UNCHANGED <<killedBusyOrSelf, sentExitIntoModal>>
            ELSE \* Reached here only in buggy mode when busy_quota_text bypassed busy guard!
                 /\ killedBusyOrSelf' = TRUE
                 /\ step' = "dismissed_modal"
                 /\ UNCHANGED sentExitIntoModal
       ELSE IF paneKind \in {"modal", "stalled_quota_modal"}
       THEN IF modalStuck
            THEN IF VerifyModalDismiss
                 THEN \* Safe: verified blocking modal stayed open after Escape; fail cleanly before /exit.
                      /\ step' = "failed"
                      /\ UNCHANGED <<killedBusyOrSelf, sentExitIntoModal>>
                 ELSE \* Buggy: never verified modal dismissed; proceeds to send /exit into blocking modal!
                      /\ step' = "dismissed_modal"
                      /\ sentExitIntoModal' = TRUE
                      /\ UNCHANGED killedBusyOrSelf
            ELSE /\ step' = "dismissed_modal"
                 /\ UNCHANGED <<killedBusyOrSelf, sentExitIntoModal>>
       ELSE /\ step' = "dismissed_modal"
            /\ UNCHANGED <<killedBusyOrSelf, sentExitIntoModal>>
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, pendingRecover, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI>>

\* --- Step 3: Send /exit ---

SendExit ==
    /\ step = "dismissed_modal"
    /\ killedBusyOrSelf' = (killedBusyOrSelf \/ (IsSelfKind /\ ~includeSelf) \/ (IsBusyKind /\ ~forceMode))
    /\ restartedIdle' = (restartedIdle \/ (IsIdleKind /\ ~includeIdle))
    /\ exitAttempts' = 1
    /\ step' = "sent_exit"
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome,
                   relaunchAttempts, pendingRecover, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

\* --- Step 4: Wait for /exit, handle dropped /exit chars, and parse conversation UUID ---

WaitForExit ==
    /\ step = "sent_exit"
    /\ CASE exitOutcome = "exit_timeout" ->
            \* agy never exited; pane is still running agy (not orphaned). Fail cleanly.
            /\ step' = "failed"
            /\ UNCHANGED <<exitAttempts, pendingRecover, paneRunningAgy, dirtyExitFragment, shellInjected, orphanedExited>>
         [] exitOutcome = "partial_exit_drop" ->
            \* TUI dropped leading characters of /exit, leaving `> it` in the input box.
            IF VerifyExitAndRelaunch /\ exitAttempts < 2
            THEN \* Clear with Ctrl+U and retry /exit cleanly -> exits to shell on retry!
                 /\ exitAttempts' = exitAttempts + 1
                 /\ dirtyExitFragment' = FALSE
                 /\ paneRunningAgy' = FALSE
                 /\ step' = "exited_shell"
                 /\ UNCHANGED <<pendingRecover, shellInjected, orphanedExited>>
            ELSE \* Buggy: never detected `> it`, timed out leaving dirty fragment poisoning future reloads!
                 /\ dirtyExitFragment' = TRUE
                 /\ step' = "failed"
                 /\ UNCHANGED <<exitAttempts, pendingRecover, paneRunningAgy, shellInjected, orphanedExited>>
         [] exitOutcome = "late_exit_after_timeout" ->
            \* Reload timed out while agy was still flushing, then agy finished exiting to bare shell!
            /\ paneRunningAgy' = FALSE
            /\ IF VerifyExitAndRelaunch /\ RecoverExitedPane
               THEN \* Persist RecoverExited hint so next catch-up tick relaunches cleanly.
                    /\ pendingRecover' = TRUE
                    /\ step' = "late_exited_pending"
                    /\ UNCHANGED <<exitAttempts, dirtyExitFragment, shellInjected, orphanedExited>>
               ELSE \* Buggy: catch-up tick drops StateOther pane, leaving it orphaned at bare shell!
                    /\ step' = "failed"
                    /\ orphanedExited' = TRUE
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected>>
         [] exitOutcome = "uuid_ok" ->
            /\ paneRunningAgy' = FALSE
            /\ step' = "exited_shell"
            /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected, orphanedExited>>
         [] exitOutcome = "uuid_wrapped_history" ->
            \* Narrow-pane wrapped UUID with prior `--conversation=` shell command in scrollback.
            /\ paneRunningAgy' = FALSE
            /\ IF VerifyExitAndRelaunch
               THEN \* Unwrapped / scoped malformed check + origArgv UUID fallback succeeds cleanly.
                    /\ step' = "exited_shell"
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected, orphanedExited>>
               ELSE \* Buggy: false-positive malformed-line abort orphans pane at shell!
                    /\ step' = "failed"
                    /\ orphanedExited' = TRUE
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected>>
         [] exitOutcome = "uuid_injected" ->
            \* Malicious or corrupt line containing shell metacharacters after /exit.
            /\ paneRunningAgy' = FALSE
            /\ IF StrictUUIDAndQuoting
               THEN \* Reject injected UUID; do NOT pass it to SendText.
                    IF RecoverExitedPane
                    THEN \* Safe fallback: relaunch with origArgv UUID or -c (no untrusted UUID).
                         /\ step' = "exited_shell"
                         /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected, orphanedExited>>
                    ELSE \* Buggy: aborts leaving bare shell orphaned.
                         /\ step' = "failed"
                         /\ orphanedExited' = TRUE
                         /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected>>
               ELSE \* Buggy: passes unvalidated string into shell relaunch command!
                    /\ shellInjected' = TRUE
                    /\ step' = "exited_shell"
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, orphanedExited>>
         [] exitOutcome = "uuid_missing" ->
            \* agy exited cleanly (e.g. empty session or missing stdout UUID).
            /\ paneRunningAgy' = FALSE
            /\ IF RecoverExitedPane
               THEN \* Recover cleanly via origArgv UUID or fallback relaunch (agy <flags> -c).
                    /\ step' = "exited_shell"
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected, orphanedExited>>
               ELSE \* Buggy: gives up and leaves pane orphaned at bare shell prompt!
                    /\ step' = "failed"
                    /\ orphanedExited' = TRUE
                    /\ UNCHANGED <<exitAttempts, pendingRecover, dirtyExitFragment, shellInjected>>
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome, relaunchAttempts,
                   userActiveInShell, paneAccount, killedBusyOrSelf, restartedIdle, droppedFlags,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

\* --- User may take over the shell before catch-up recovery runs ---

UserTakesOverShell ==
    /\ step = "late_exited_pending"
    /\ ~userActiveInShell
    /\ userActiveInShell' = TRUE
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, step, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, pendingRecover,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   killedBusyOrSelf, restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   hijackedActiveShell, injectedIntoBootingTUI, sentExitIntoModal>>

\* --- Catch-up tick recovers a pane that finished exiting after ExitTimeout ---

CatchUpRecoverExited ==
    /\ step = "late_exited_pending"
    /\ pendingRecover
    /\ ~switchInFlight
    /\ pendingRecover' = FALSE
    /\ IF userActiveInShell
       THEN IF VerifyExitAndRelaunch
            THEN \* Safe: canRecoverExitedPane sees user shell activity and refuses to hijack it.
                 /\ step' = "skipped"
                 /\ UNCHANGED hijackedActiveShell
            ELSE \* Buggy: ignores active user shell input and types relaunch command into it!
                 /\ hijackedActiveShell' = TRUE
                 /\ step' = "exited_shell"
       ELSE /\ step' = "exited_shell"
            /\ UNCHANGED hijackedActiveShell
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, relaunchAttempts, userActiveInShell,
                   paneRunningAgy, paneAccount, dirtyExitFragment,
                   killedBusyOrSelf, restartedIdle, droppedFlags, shellInjected, orphanedExited,
                   injectedIntoBootingTUI, sentExitIntoModal>>

\* --- Step 5: Relaunch agy (waiting for any in-flight `subhop use` switch to settle first) ---

RelaunchAttempt ==
    /\ step = "exited_shell"
    /\ ~switchInFlight \* Wait until concurrent switch commits before launching agy.
    /\ relaunchAttempts < 2
    /\ IF relaunchOutcome = "fail_once" /\ relaunchAttempts = 0
       THEN IF RecoverExitedPane
            THEN \* Transient relaunch send error: retry once cleanly.
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ UNCHANGED <<step, paneRunningAgy, paneAccount, droppedFlags, orphanedExited, injectedIntoBootingTUI>>
            ELSE \* Buggy: no retry/recovery, leaves pane orphaned at shell!
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ step' = "failed"
                 /\ orphanedExited' = TRUE
                 /\ UNCHANGED <<paneRunningAgy, paneAccount, droppedFlags, injectedIntoBootingTUI>>
       ELSE IF relaunchOutcome = "swallowed_once" /\ relaunchAttempts = 0
       THEN IF VerifyExitAndRelaunch /\ RecoverExitedPane
            THEN \* Shell prompt wasn't ready and silently swallowed relaunch command: verify and retry!
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ UNCHANGED <<step, paneRunningAgy, paneAccount, droppedFlags, orphanedExited, injectedIntoBootingTUI>>
            ELSE \* Buggy: SendText returned 0 so reload never retried, timing out at bare shell!
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ step' = "failed"
                 /\ orphanedExited' = TRUE
                 /\ UNCHANGED <<paneRunningAgy, paneAccount, droppedFlags, injectedIntoBootingTUI>>
       ELSE IF relaunchOutcome = "booting_tui" /\ relaunchAttempts = 0
       THEN IF VerifyExitAndRelaunch
            THEN \* Slow TUI boot: PaneShellChecker + screenUnchanged prevent duplicate send; completes cleanly.
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ paneRunningAgy' = TRUE
                 /\ paneAccount' = activeAccount
                 /\ droppedFlags' = (droppedFlags \/ (paneHasFlags /\ ~capturedFlags))
                 /\ step' = "done"
                 /\ UNCHANGED <<orphanedExited, injectedIntoBootingTUI>>
            ELSE \* Buggy: blind swallow retry injects duplicate relaunch text into booting TUI!
                 /\ relaunchAttempts' = relaunchAttempts + 1
                 /\ injectedIntoBootingTUI' = TRUE
                 /\ step' = "failed"
                 /\ UNCHANGED <<paneRunningAgy, paneAccount, droppedFlags, orphanedExited>>
       ELSE \* Relaunch succeeds with preserved flags and settled activeAccount.
            /\ relaunchAttempts' = relaunchAttempts + 1
            /\ paneRunningAgy' = TRUE
            /\ paneAccount' = activeAccount
            /\ droppedFlags' = (droppedFlags \/ (paneHasFlags /\ ~capturedFlags))
            /\ step' = "done"
            /\ UNCHANGED <<orphanedExited, injectedIntoBootingTUI>>
    /\ UNCHANGED <<paneKind, forceMode, includeIdle, includeSelf, paneHasFlags, capturedFlags,
                   activeAccount, switchInFlight, modalStuck, exitOutcome, relaunchOutcome,
                   exitAttempts, pendingRecover, userActiveInShell, dirtyExitFragment,
                   killedBusyOrSelf, restartedIdle, shellInjected, hijackedActiveShell, sentExitIntoModal>>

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
    \/ UserTakesOverShell
    \/ CatchUpRecoverExited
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

\* 5. Never leave a leftover partial /exit fragment (`> it`) poisoning the input box.
NeverPoisonInputBox ==
    ~dirtyExitFragment

\* 6. Never hijack an active user shell during catch-up recovery.
NeverHijackActiveShell ==
    ~hijackedActiveShell

\* 7. Never inject duplicate relaunch text into a slowly booting TUI or trust prompt.
NeverInjectIntoBootingTUI ==
    ~injectedIntoBootingTUI

\* 8. Never restart an idle (non-working) pane without --include-idle / --all.
NeverRestartIdleWithoutFlag ==
    ~restartedIdle

\* 9. Never send /exit into an un-dismissed blocking modal (e.g. quota limit dialog).
NeverSendExitIntoBlockingModal ==
    ~sentExitIntoModal

====
