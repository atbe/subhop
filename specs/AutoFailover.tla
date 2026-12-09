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
    targetRem       \* RemValues (chosen target's rem at switch time)

vars == <<
    now, enabled, active, rem, activeErrored, disabled,
    lastSwitchTick, recentSwitches, switchedNow,
    prevActive, prevRem, prevErrored, prevEnabled,
    prevCooldown, prevRateCapped, targetRem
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

\* Active account drains to 0 (hits limit) or recovers.
DrainActive ==
    /\ now < MaxTick
    /\ rem[active] > 0
    /\ rem' = [rem EXCEPT ![active] = 0]
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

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
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

\* Transient quota API error appears or clears on active account.
FlipActiveError ==
    /\ now < MaxTick
    /\ activeErrored' = ~activeErrored
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, enabled, active, rem, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

\* Operator toggles kill switch.
ToggleEnabled ==
    /\ now < MaxTick
    /\ enabled' = ~enabled
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<now, active, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

\* Clock advances by 1 tick.
AdvanceClock ==
    /\ now < MaxTick
    /\ now' = now + 1
    /\ switchedNow' = FALSE
    /\ UNCHANGED <<enabled, active, rem, activeErrored, disabled, lastSwitchTick, recentSwitches,
                   prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

\* One auto-failover evaluation tick.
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
    IN
        IF shouldSwitch THEN
            LET target == BestCandidate(cands)
            IN
                /\ active' = target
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
                /\ UNCHANGED <<now, enabled, rem, disabled>>
        ELSE
            /\ recentSwitches' = pruned
            /\ switchedNow' = FALSE
            /\ UNCHANGED <<now, enabled, active, rem, activeErrored, disabled, lastSwitchTick,
                           prevActive, prevRem, prevErrored, prevEnabled, prevCooldown, prevRateCapped, targetRem>>

DoneStutter ==
    /\ now = MaxTick
    /\ UNCHANGED vars

Next ==
    \/ DrainActive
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

====
