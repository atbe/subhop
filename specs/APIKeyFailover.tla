---- MODULE APIKeyFailover ----
EXTENDS Integers, FiniteSets, Sequences

\* Formal model of subhop's Claude API-key last-resort failover and automatic OAuth return
\* protocol (`internal/autofailover` + `subhop auto`).
\*
\* Verifies:
\* 1. Opt-in gate: never fail over to a paid API key unless auto_include_api_key is enabled.
\* 2. Fail-closed on unknown OAuth: never enter paid API-key fallback while any enabled OAuth
\*    backup has unknown/stale/errored quota or healthy quota.
\* 3. Cooldown and rate-cap compliance on automatic return to recovered OAuth.
\* 4. Non-stranding on flag disable: if the operator disables auto_include_api_key while on an
\*    auto-selected API key, auto-return to recovered OAuth still triggers once cooldown/cap allows.
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    EnforceOptIn,                  \* TRUE: require includeAPIKey before switching OAuth -> APIKey
    EnforceUnknownOAuthFailClosed, \* TRUE: hold instead of entering APIKey when an OAuth backup is unknown
    EnforceReturnCooldownAndCap,   \* TRUE: OAuth auto-return honors cooldown and rolling switch rate cap
    AllowReturnWhenFlagDisabled,   \* TRUE: auto-selected APIKey still returns to OAuth if flag is toggled off
    CooldownTicks,                 \* e.g. 2
    WindowTicks,                   \* e.g. 4
    MaxSwitchesPerWindow           \* e.g. 2

OAuthAccounts == {1, 2}
APIKey == 3
Accounts == {1, 2, 3}
OAuthStates == {"exhausted", "healthy", "unknown"}
MaxTick == 5

VARIABLES
    now,                         \* 0..MaxTick
    includeAPIKey,               \* BOOLEAN (auto_include_api_key setting)
    active,                      \* Accounts
    autoSelectedAPIKey,          \* BOOLEAN (TRUE iff active=APIKey was chosen by auto-failover)
    oauthState,                  \* [OAuthAccounts -> OAuthStates]
    lastSwitchTick,              \* -100 or 0..MaxTick
    recentSwitches,              \* Seq of switch ticks within WindowTicks
    lastAction,                  \* "none" | "failover_to_apikey" | "return_to_oauth" | "hold_stranded_return"
    prevIncludeAPIKey,           \* BOOLEAN snapshot on last switch
    prevHadHealthyOrUnknownOAuth,\* BOOLEAN snapshot on last switch
    prevCooldown,                \* BOOLEAN snapshot on last switch
    prevRateCapped               \* BOOLEAN snapshot on last switch

vars == <<
    now, includeAPIKey, active, autoSelectedAPIKey, oauthState,
    lastSwitchTick, recentSwitches, lastAction,
    prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped
>>

PruneWindow(seq, t) ==
    SelectSeq(seq, LAMBDA x : t - x < WindowTicks)

InCooldown(t, lastT) ==
    lastT >= 0 /\ (t - lastT) < CooldownTicks

HealthyOAuth ==
    { a \in OAuthAccounts : oauthState[a] = "healthy" }

BestOAuth(s) ==
    CHOOSE a \in s : \A b \in s : a <= b

Init ==
    /\ now = 0
    /\ includeAPIKey \in {FALSE, TRUE}
    /\ active = 1
    /\ autoSelectedAPIKey = FALSE
    /\ oauthState \in { [a \in OAuthAccounts |-> "exhausted"],
                        [a \in OAuthAccounts |-> IF a = 1 THEN "exhausted" ELSE "unknown"],
                        [a \in OAuthAccounts |-> IF a = 1 THEN "exhausted" ELSE "healthy"] }
    /\ lastSwitchTick = -100
    /\ recentSwitches = <<>>
    /\ lastAction = "none"
    /\ prevIncludeAPIKey = includeAPIKey
    /\ prevHadHealthyOrUnknownOAuth = FALSE
    /\ prevCooldown = FALSE
    /\ prevRateCapped = FALSE

\* An OAuth account drains, recovers, or hits a transient quota-lookup error.
MutateOAuth ==
    /\ now < MaxTick
    /\ \E a \in OAuthAccounts :
        \E st \in OAuthStates :
            /\ oauthState[a] /= st
            /\ oauthState' = [oauthState EXCEPT ![a] = st]
    /\ lastAction' = "none"
    /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, lastSwitchTick, recentSwitches,
                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>

\* Operator toggles auto_include_api_key dynamically via `subhop config set`.
ToggleIncludeAPIKey ==
    /\ now < MaxTick
    /\ includeAPIKey' = ~includeAPIKey
    /\ lastAction' = "none"
    /\ UNCHANGED <<now, active, autoSelectedAPIKey, oauthState, lastSwitchTick, recentSwitches,
                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>

\* Clock advances by 1 tick.
AdvanceClock ==
    /\ now < MaxTick
    /\ now' = now + 1
    /\ lastAction' = "none"
    /\ UNCHANGED <<includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick, recentSwitches,
                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>

\* Evaluate one auto-failover tick for Claude OAuth + API-key fallback.
EvalTick ==
    LET
        pruned == PruneWindow(recentSwitches, now)
        inCool == InCooldown(now, lastSwitchTick)
        capped == Len(pruned) >= MaxSwitchesPerWindow
        otherHealthy == { a \in OAuthAccounts : a /= active /\ oauthState[a] = "healthy" }
        otherUnknown == { a \in OAuthAccounts : a /= active /\ oauthState[a] = "unknown" }
    IN
        IF active \in OAuthAccounts THEN
            IF oauthState[active] /= "exhausted" THEN
                /\ recentSwitches' = pruned
                /\ lastAction' = "none"
                /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                               prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
            ELSE IF otherHealthy /= {} THEN
                IF ~inCool /\ ~capped THEN
                    LET target == BestOAuth(otherHealthy) IN
                    /\ active' = target
                    /\ autoSelectedAPIKey' = FALSE
                    /\ lastSwitchTick' = now
                    /\ recentSwitches' = Append(pruned, now)
                    /\ lastAction' = "none"
                    /\ UNCHANGED <<now, includeAPIKey, oauthState,
                                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
                ELSE
                    /\ recentSwitches' = pruned
                    /\ lastAction' = "none"
                    /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
            ELSE
                LET
                    canOptIn == IF EnforceOptIn THEN includeAPIKey ELSE TRUE
                    unknownAllows == IF EnforceUnknownOAuthFailClosed THEN otherUnknown = {} ELSE TRUE
                IN
                    IF canOptIn /\ unknownAllows /\ ~inCool /\ ~capped THEN
                        /\ active' = APIKey
                        /\ autoSelectedAPIKey' = TRUE
                        /\ lastSwitchTick' = now
                        /\ recentSwitches' = Append(pruned, now)
                        /\ lastAction' = "failover_to_apikey"
                        /\ prevIncludeAPIKey' = includeAPIKey
                        /\ prevHadHealthyOrUnknownOAuth' = (otherHealthy /= {} \/ otherUnknown /= {})
                        /\ prevCooldown' = inCool
                        /\ prevRateCapped' = capped
                        /\ UNCHANGED <<now, includeAPIKey, oauthState>>
                    ELSE
                        /\ recentSwitches' = pruned
                        /\ lastAction' = "none"
                        /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                                       prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
        ELSE
            \* Active account is the paid API key: check if any OAuth account has recovered.
            LET
                returnAllowedByFlag == includeAPIKey \/ (AllowReturnWhenFlagDisabled /\ autoSelectedAPIKey)
                canReturnTiming == IF EnforceReturnCooldownAndCap THEN (~inCool /\ ~capped) ELSE TRUE
            IN
                IF HealthyOAuth /= {} THEN
                    IF returnAllowedByFlag /\ canReturnTiming THEN
                        LET target == BestOAuth(HealthyOAuth) IN
                        /\ active' = target
                        /\ autoSelectedAPIKey' = FALSE
                        /\ lastSwitchTick' = now
                        /\ recentSwitches' = Append(pruned, now)
                        /\ lastAction' = "return_to_oauth"
                        /\ prevIncludeAPIKey' = includeAPIKey
                        /\ prevHadHealthyOrUnknownOAuth' = FALSE
                        /\ prevCooldown' = inCool
                        /\ prevRateCapped' = capped
                        /\ UNCHANGED <<now, includeAPIKey, oauthState>>
                    ELSE IF ~returnAllowedByFlag /\ autoSelectedAPIKey /\ ~inCool /\ ~capped THEN
                        \* Stranded on an auto-selected paid API key even though OAuth recovered!
                        /\ recentSwitches' = pruned
                        /\ lastAction' = "hold_stranded_return"
                        /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                                       prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
                    ELSE
                        /\ recentSwitches' = pruned
                        /\ lastAction' = "none"
                        /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                                       prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>
                ELSE
                    /\ recentSwitches' = pruned
                    /\ lastAction' = "none"
                    /\ UNCHANGED <<now, includeAPIKey, active, autoSelectedAPIKey, oauthState, lastSwitchTick,
                                   prevIncludeAPIKey, prevHadHealthyOrUnknownOAuth, prevCooldown, prevRateCapped>>

DoneStutter ==
    /\ now = MaxTick
    /\ UNCHANGED vars

Next ==
    \/ MutateOAuth
    \/ ToggleIncludeAPIKey
    \/ AdvanceClock
    \/ EvalTick
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NeverFailoverToAPIKeyUnlessOptedIn ==
    (lastAction = "failover_to_apikey") => prevIncludeAPIKey

NeverFailoverWithHealthyOrUnknownOAuth ==
    (lastAction = "failover_to_apikey") => ~prevHadHealthyOrUnknownOAuth

AutoReturnRespectsCooldownAndRateCap ==
    (lastAction = "return_to_oauth") => (~prevCooldown /\ ~prevRateCapped)

BoundedSwitchesInWindow ==
    Len(PruneWindow(recentSwitches, now)) <= MaxSwitchesPerWindow

NeverStrandedOnAutoAPIKeyWhenFlagDisabled ==
    lastAction /= "hold_stranded_return"

====
