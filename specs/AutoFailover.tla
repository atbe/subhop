---- MODULE AutoFailover ----
EXTENDS Integers, FiniteSets, Sequences

\* Formal model of subhop's automatic limit-detection failover state machine (`internal/autofailover` + `subhop auto`).
\* Models multi-tick quota drainage, transient quota-API errors, kill-switch toggles, concurrent tick locking,
\* cooldown enforcement, sliding-window rate capping, hysteresis (MinPct + MinGainPct), and fail-closed safety.
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    EnforceEnabled,     \* TRUE: honor auto_failover enabled flag / SUBHOP_AUTO_DISABLE
    EnforceTrigger,     \* TRUE: only switch when active account hits limit (<= TriggerPct)
    EnforceCooldown,    \* TRUE: honor per-provider switch cooldown window
    EnforceHysteresis,  \* TRUE: require candidate >= MinPct and >= activeRem + MinGainPct
    EnforceRateCap,     \* TRUE: cap switches within rolling WindowTicks to MaxSwitchesPerWindow
    FailClosedOnError,  \* TRUE: never switch when active quota is unavailable/errored
    EnforceCatchUpOnce, \* TRUE: reload a stalled pane on healthy ticks at most once per active account
    EnforceSafeDriftHeal, \* TRUE: only heal live-vs-vault token drift when live is exhausted and vault is healthy
    TriggerPct,         \* e.g. 0
    MinPct,             \* e.g. 5
    MinGainPct,         \* e.g. 5
    CooldownTicks,      \* e.g. 2
    WindowTicks,        \* e.g. 5
    MaxSwitchesPerWindow \* e.g. 2

Accounts == {1, 2, 3}
RemValues == {0, 4, 20, 60}
MaxTick == 6

VARIABLES
    now,            \* 0..MaxTick
    enabled,        \* BOOLEAN
    active,         \* Accounts
    rem,            \* [Accounts -> RemValues]
    activeErrored,  \* BOOLEAN (transient usage API failure / missing active quota)
    disabled,       \* [Accounts -> BOOLEAN]
    lastSwitchTick, \* -100 or 0..MaxTick
    recentSwitches, \* Seq of ticks within WindowTicks
    switchedNow,    \* BOOLEAN (true iff the last transition executed a switch)
    prevActive,     \* Accounts (active before last transition)
    prevRem,        \* RemValues (active rem before last transition)
    prevErrored,    \* BOOLEAN (activeErrored before last transition)
    prevEnabled,    \* BOOLEAN (enabled before last transition)
    prevCooldown,   \* BOOLEAN (in cooldown before last transition)
    prevRateCapped, \* BOOLEAN (at rate cap before last transition)
    targetRem,      \* RemValues (chosen target's rem at switch time)
    paneStalled,    \* BOOLEAN (a live pane hit quota stall while active account may already be healthy)
    reloadedFor,    \* 0 or Accounts (active account ID this pane was already reloaded onto)
    catchUpLooped,  \* BOOLEAN (safety violation: healthy-tick catch-up reloaded pane onto same account twice)
    vaultActive,    \* Accounts (vault registry's intended active account)
    healedHealthyOverwrite \* BOOLEAN (safety violation: drift heal overwrote a healthy manual login)

vars == <<
    now, enabled, active, rem, activeErrored, disabled,
    lastSwitchTick, recentSwitches, switchedNow,
    prevActive, prevRem, prevErrored, prevEnabled,
    prevCooldown, prevRateCapped, targetRem,
    paneStalled, reloadedFor, catchUpLooped,
    vaultActive, healedHealthyOverwrite
>>

PruneWindow(seq, t) ==
    SelectSeq(seq, LAMBDA x : t - x < WindowTicks)

InCooldown(t, lastT) ==
    lastT >= 0 /\ (t - lastT) < CooldownTicks

AtRateCap(seq, t) ==
    Len(PruneWindow(seq, t)) >= MaxSwitchesPerWindow

CandidateMeetsFloor(a) ==
    /\ a /= active
    /\ ~disabled[a]
    /\ IF EnforceHysteresis
       THEN rem[a] >= MinPct /\ rem[a] >= rem[active] + MinGainPct
       ELSE rem[a] > 0

EligibleCandidates ==
    { a \in Accounts : CandidateMeetsFloor(a) }

BestCandidate(cands) ==
    CHOOSE best \in cands :
        \A other \in cands :
            other = best \/ rem[best] > rem[other] \/ (rem[best] = rem[other] /\ best < other)

Init ==
    /\ now = 0
    /\ enabled \in {TRUE, FALSE}
    /\ active = 1
    /\ rem \in { [a \in Accounts |-> IF a = 1 THEN 20 ELSE IF a = 2 THEN 60 ELSE 4],
                 [a \in Accounts |-> IF a = 1 THEN 0 ELSE IF a = 2 THEN 4 ELSE 20] }
    /\ activeErrored \in {FALSE, TRUE}
    /\ disabled = [a \in Accounts |-> a = 3]
    /\ lastSwitchTick = -100
    /\ recentSwitches = <<>>
    /\ switchedNow = FALSE
    /\ prevActive = 1
    /\ prevRem = rem[1]
    /\ prevErrored = activeErrored
    /\ prevEnabled = enabled
    /\ prevCooldown = FALSE
    /\ prevRateCapped = FALSE
    /\ targetRem = 0
    /\ paneStalled = FALSE
    /\ reloadedFor = 0
    /\ catchUpLooped = FALSE
    /\ vaultActive = 1
    /\ healedHealthyOverwrite = FALSE

\* Active account drains to 0 (hits limit) or recovers.
DrainActive ==
    /\ now < MaxTick
    /\ rem[active] > 0
    /\ rem' = [rem EXCEPT ![active] = 0]
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* A running pane hits a quota-stalled banner (e.g. an idle pane still holding an old token, or a per-model limit).
PaneStalls ==
    /\ now < MaxTick
    /\ ~paneStalled
    /\ paneStalled' = TRUE
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* A stale background CLI process refreshes an exhausted old token and clobbers the live token file.
StaleTokenClobber ==
    /\ now < MaxTick
    /\ active = vaultActive
    /\ \E a \in Accounts :
        /\ a /= active
        /\ rem[a] <= TriggerPct
        /\ active' = a
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* Operator manually runs CLI login into a healthy account without updating vault registry.
ManualHealthyLogin ==
    /\ now < MaxTick
    /\ active = vaultActive
    /\ \E a \in Accounts :
        /\ a /= active
        /\ rem[a] > TriggerPct
        /\ active' = a
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* Non-active account refills on reset or drops to low headroom (4).
MutateBackup ==
    /\ now < MaxTick
    /\ \E a \in Accounts :
        /\ a /= active
        /\ \E v \in {4, 60} :
            /\ rem[a] /= v
            /\ rem' = [rem EXCEPT ![a] = v]
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* Transient quota API error appears or clears on active account.
FlipActiveError ==
    /\ now < MaxTick
    /\ activeErrored' = ~activeErrored
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, rem, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* Operator toggles kill switch.
ToggleEnabled ==
    /\ now < MaxTick
    /\ enabled' = ~enabled
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, active, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* Clock advances by 1 tick.
AdvanceClock ==
    /\ now < MaxTick
    /\ now' = now + 1
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<enabled, active, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                   paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>

\* One auto-failover evaluation tick (including healthy-tick stalled-pane catch-up).
EvalTick ==
    LET
        pruned == PruneWindow(recentSwitches, now)
        inCool == InCooldown(now, lastSwitchTick)
        capped == Len(pruned) >= MaxSwitchesPerWindow
        cands == EligibleCandidates
        canRunEnabled == IF EnforceEnabled THEN enabled ELSE TRUE
        canRunAvail == IF FailClosedOnError THEN ~activeErrored ELSE TRUE
        canRunTrigger == IF EnforceTrigger THEN rem[active] <= TriggerPct ELSE TRUE
        canRunCool == IF EnforceCooldown THEN ~inCool ELSE TRUE
        canRunCap == IF EnforceRateCap THEN ~capped ELSE TRUE
        shouldSwitch ==
            /\ canRunEnabled
            /\ canRunAvail
            /\ canRunTrigger
            /\ canRunCool
            /\ canRunCap
            /\ cands /= {}
        activeHealthy == canRunEnabled /\ ~activeErrored /\ rem[active] > TriggerPct
        vaultHealthy == ~disabled[vaultActive] /\ rem[vaultActive] > TriggerPct
        shouldHealDrift ==
            /\ canRunEnabled
            /\ active /= vaultActive
            /\ vaultHealthy
            /\ IF EnforceSafeDriftHeal
               THEN ~activeErrored /\ rem[active] <= TriggerPct
               ELSE TRUE
    IN
        IF shouldHealDrift THEN
            /\ active' = vaultActive
            /\ recentSwitches' = pruned
            /\ switchedNow' = FALSE
            /\ healedHealthyOverwrite' = (healedHealthyOverwrite \/ rem[active] > TriggerPct)
            /\ UNCHANGED <<now, enabled, rem, activeErrored, disabled, lastSwitchTick,
                           prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                           paneStalled, reloadedFor, catchUpLooped, vaultActive>>
        ELSE IF shouldSwitch THEN
            LET target == BestCandidate(cands)
            IN
                /\ active' = target
                /\ vaultActive' = target
                /\ lastSwitchTick' = now
                /\ recentSwitches' = Append(pruned, now)
                /\ switchedNow' = TRUE
                /\ prevActive' = active
                /\ prevRem' = rem[active]
                /\ prevErrored' = activeErrored
                /\ prevEnabled' = enabled
                /\ prevCooldown' = inCool
                /\ prevRateCapped' = capped
                /\ targetRem' = rem[target]
                /\ activeErrored' = FALSE
                /\ reloadedFor' = IF paneStalled THEN target ELSE 0
                /\ paneStalled' = FALSE
                /\ UNCHANGED <<now, enabled, rem, disabled, catchUpLooped, healedHealthyOverwrite>>
        ELSE IF activeHealthy /\ paneStalled THEN
            IF reloadedFor /= active THEN
                \* Safe: first catch-up reload of this stalled pane onto the healthy active account.
                /\ recentSwitches' = pruned
                /\ switchedNow' = FALSE
                /\ reloadedFor' = active
                /\ paneStalled' = FALSE
                /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick,
                               prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                               catchUpLooped, vaultActive, healedHealthyOverwrite>>
            ELSE IF ~EnforceCatchUpOnce THEN
                \* Buggy: reloads the pane repeatedly onto the exact same active account!
                /\ recentSwitches' = pruned
                /\ switchedNow' = FALSE
                /\ paneStalled' = FALSE
                /\ catchUpLooped' = TRUE
                /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick,
                               prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                               reloadedFor, vaultActive, healedHealthyOverwrite>>
            ELSE
                \* Safe: already reloaded onto active account; skip to prevent reload loop.
                /\ recentSwitches' = pruned
                /\ switchedNow' = FALSE
                /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick,
                               prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                               paneStalled, reloadedFor, catchUpLooped, vaultActive, healedHealthyOverwrite>>
        ELSE
            /\ recentSwitches' = pruned
            /\ switchedNow' = FALSE
            /\ reloadedFor' = IF reloadedFor = active THEN reloadedFor ELSE 0
            /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick,
                           prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem,
                           paneStalled, catchUpLooped, vaultActive, healedHealthyOverwrite>>

DoneStutter ==
    /\ now = MaxTick
    /\ UNCHANGED vars

Next ==
    \/ DrainActive
    \/ PaneStalls
    \/ StaleTokenClobber
    \/ ManualHealthyLogin
    \/ MutateBackup
    \/ FlipActiveError
    \/ ToggleEnabled
    \/ AdvanceClock
    \/ EvalTick
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NeverSwitchWhenDisabled ==
    switchedNow => prevEnabled

NeverSwitchWhenActiveHealthy ==
    switchedNow => prevRem <= TriggerPct

NeverSwitchOnUnavailableActiveQuota ==
    switchedNow => ~prevErrored

NeverSwitchDuringCooldown ==
    switchedNow => ~prevCooldown

HysteresisAndMinFloorRequired ==
    switchedNow => (targetRem >= MinPct /\ targetRem >= prevRem + MinGainPct)

NeverSwitchToDisabled ==
    switchedNow => ~disabled[active]

NoSelfSwitch ==
    switchedNow => active /= prevActive

BoundedSwitchesInWindow ==
    Len(PruneWindow(recentSwitches, now)) <= MaxSwitchesPerWindow

NoHealthyTickCatchUpLoop ==
    ~catchUpLooped

NeverOverwriteHealthyManualLogin ==
    ~healedHealthyOverwrite

====
