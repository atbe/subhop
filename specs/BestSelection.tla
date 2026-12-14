---- MODULE BestSelection ----
EXTENDS Integers, FiniteSets

\* Formal model of subhop's best-account selection protocol (internal/rank + `subhop best`).
\* Verifies hard safety filters (skip disabled, skip quarantined, skip exhausted <= MinPct,
\* prefer healthy over errored/unauthenticated), API-key last-resort opt-in and strict
\* OAuth-always-outranks-API-key ordering, strategy optimality (most-headroom, weekly-first,
\* 5h-first, priority-weekly-first), deterministic tie-breaking, and zero-churn no-op behavior
\* when the active account is already best.
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    SkipDisabled,            \* TRUE: hard-exclude disabled accounts
    SkipQuarantined,         \* TRUE: hard-exclude quarantined accounts
    SkipExhaustedAndErrored, \* TRUE: hard-exclude rem <= MinPct and errored accounts when healthy exist
    RespectPriority,         \* TRUE: priority-weekly-first ranks higher priority tier first
    EnforceAPIKeyLastResort, \* TRUE: API-key accounts require includeAPIKey and only qualify when no OAuth is eligible
    MinPct                   \* e.g. 5

Accounts == {1, 2, 3}
RemValues == {0, 5, 50, 80}
Strategies == {"most-headroom", "weekly-first", "5h-first", "priority-weekly-first"}

VARIABLES
    disabled,      \* [Accounts -> BOOLEAN]
    quarantined,   \* [Accounts -> BOOLEAN]
    errored,       \* [Accounts -> BOOLEAN]
    isAPIKey,      \* [Accounts -> BOOLEAN]
    includeAPIKey, \* BOOLEAN (opt-in flag for API-key last-resort fallback)
    priority,      \* [Accounts -> 0..2] (higher = preferred tier)
    rem,           \* [Accounts -> RemValues]
    weeklyReset,   \* [Accounts -> 1..3] (smaller = resets sooner)
    fiveHReset,    \* [Accounts -> 1..3] (smaller = resets sooner)
    active,        \* Accounts
    strategy,      \* Strategies
    selected,      \* 0 (none) or Accounts
    switched,      \* BOOLEAN
    alreadyBest,   \* BOOLEAN
    phase          \* "ready" | "done"

vars == <<
    disabled, quarantined, errored, isAPIKey, includeAPIKey,
    priority, rem, weeklyReset, fiveHReset,
    active, strategy, selected, switched, alreadyBest, phase
>>

\* True when OAuth account a is enabled, healthy, and strictly above MinPct.
IsHealthyUsable(a) ==
    /\ ~isAPIKey[a]
    /\ ~disabled[a]
    /\ ~quarantined[a]
    /\ ~errored[a]
    /\ rem[a] > MinPct

\* True when OAuth account a passes the configured (fixed or buggy) OAuth filter.
IsOAuthCandidate(a) ==
    /\ ~isAPIKey[a]
    /\ (IF SkipDisabled THEN ~disabled[a] ELSE TRUE)
    /\ (IF SkipQuarantined THEN ~quarantined[a] ELSE TRUE)
    /\ (IF SkipExhaustedAndErrored
        THEN /\ rem[a] > MinPct
             /\ (~errored[a] \/ \A b \in Accounts : ~IsHealthyUsable(b))
             /\ ~errored[a]
        ELSE TRUE)

\* True when API-key account a passes the configured (fixed or buggy) last-resort filter.
IsAPIKeyCandidate(a) ==
    /\ isAPIKey[a]
    /\ (IF SkipDisabled THEN ~disabled[a] ELSE TRUE)
    /\ (IF SkipQuarantined THEN ~quarantined[a] ELSE TRUE)
    /\ IF EnforceAPIKeyLastResort
       THEN includeAPIKey /\ (\A b \in Accounts : ~IsOAuthCandidate(b))
       ELSE TRUE

\* True when account a passes the configured (fixed or buggy) candidate filter.
IsCandidate(a) ==
    IsOAuthCandidate(a) \/ IsAPIKeyCandidate(a)

\* Deterministic strict total order: returns TRUE iff a strictly beats b under strategy.
StrictlyBetter(a, b) ==
    /\ a /= b
    /\ LET
           \* Primary key per strategy.
           stratCmp ==
               IF strategy = "weekly-first" THEN
                   IF weeklyReset[a] < weeklyReset[b] THEN 1
                   ELSE IF weeklyReset[a] > weeklyReset[b] THEN -1
                   ELSE 0
               ELSE IF strategy = "5h-first" THEN
                   IF fiveHReset[a] < fiveHReset[b] THEN 1
                   ELSE IF fiveHReset[a] > fiveHReset[b] THEN -1
                   ELSE 0
               ELSE IF strategy = "priority-weekly-first" THEN
                   IF RespectPriority /\ priority[a] > priority[b] THEN 1
                   ELSE IF RespectPriority /\ priority[a] < priority[b] THEN -1
                   ELSE IF weeklyReset[a] < weeklyReset[b] THEN 1
                   ELSE IF weeklyReset[a] > weeklyReset[b] THEN -1
                   ELSE 0
               ELSE 0
           \* Tie-breaker 1: higher remaining headroom.
           remCmp ==
               IF rem[a] > rem[b] THEN 1
               ELSE IF rem[a] < rem[b] THEN -1
               ELSE 0
           \* Tie-breaker 2: earlier next reset (min of 5h/weekly).
           nextA == IF fiveHReset[a] <= weeklyReset[a] THEN fiveHReset[a] ELSE weeklyReset[a]
           nextB == IF fiveHReset[b] <= weeklyReset[b] THEN fiveHReset[b] ELSE weeklyReset[b]
           resetCmp ==
               IF nextA < nextB THEN 1
               ELSE IF nextA > nextB THEN -1
               ELSE 0
           \* Tie-breaker 3: active account wins exact ties to prevent churn.
           activeCmp ==
               IF a = active /\ b /= active THEN 1
               ELSE IF b = active /\ a /= active THEN -1
               ELSE 0
       IN
           IF stratCmp /= 0 THEN stratCmp = 1
           ELSE IF remCmp /= 0 THEN remCmp = 1
           ELSE IF resetCmp /= 0 THEN resetCmp = 1
           ELSE IF activeCmp /= 0 THEN activeCmp = 1
           ELSE a < b

\* Keep the initial state space compact while covering every interesting combination of
\* disabled, quarantined, errored, exhausted, API-key fallback, priority tiers, ties, and resets.
Init ==
    /\ disabled \in { [a \in Accounts |-> FALSE],
                      [a \in Accounts |-> a = 1],
                      [a \in Accounts |-> a = 2] }
    /\ quarantined \in { [a \in Accounts |-> FALSE],
                         [a \in Accounts |-> a = 1],
                         [a \in Accounts |-> a = 2],
                         [a \in Accounts |-> TRUE] }
    /\ errored \in { [a \in Accounts |-> FALSE],
                     [a \in Accounts |-> a = 1],
                     [a \in Accounts |-> a = 3] }
    /\ isAPIKey \in { [a \in Accounts |-> FALSE],
                      [a \in Accounts |-> a = 3] }
    /\ includeAPIKey \in { FALSE, TRUE }
    /\ priority \in { [a \in Accounts |-> IF a = 1 THEN 0 ELSE IF a = 2 THEN 1 ELSE 2],
                      [a \in Accounts |-> IF a = 1 THEN 2 ELSE IF a = 2 THEN 2 ELSE 0] }
    /\ rem \in { [a \in Accounts |-> IF a = 1 THEN 80 ELSE IF a = 2 THEN 50 ELSE 5],
                 [a \in Accounts |-> IF a = 1 THEN 50 ELSE IF a = 2 THEN 50 ELSE 0],
                 [a \in Accounts |-> IF a = 1 THEN 5 ELSE IF a = 2 THEN 0 ELSE 5] }
    /\ weeklyReset \in { [a \in Accounts |-> IF a = 1 THEN 3 ELSE IF a = 2 THEN 1 ELSE 2],
                         [a \in Accounts |-> 2] }
    /\ fiveHReset \in { [a \in Accounts |-> IF a = 1 THEN 2 ELSE IF a = 2 THEN 3 ELSE 1],
                        [a \in Accounts |-> 1] }
    /\ active \in Accounts
    /\ strategy \in Strategies
    /\ selected = 0
    /\ switched = FALSE
    /\ alreadyBest = FALSE
    /\ phase = "ready"

SelectAndSwitch ==
    /\ phase = "ready"
    /\ LET eligible == { a \in Accounts : IsCandidate(a) }
       IN IF eligible = {}
          THEN /\ selected' = 0
               /\ switched' = FALSE
               /\ alreadyBest' = FALSE
               /\ phase' = "done"
               /\ UNCHANGED <<disabled, quarantined, errored, isAPIKey, includeAPIKey,
                              priority, rem, weeklyReset, fiveHReset, active, strategy>>
          ELSE \E best \in eligible :
               /\ \A other \in eligible : other = best \/ StrictlyBetter(best, other)
               /\ selected' = best
               /\ IF best = active
                  THEN /\ switched' = FALSE
                       /\ alreadyBest' = TRUE
                       /\ active' = active
                  ELSE /\ switched' = TRUE
                       /\ alreadyBest' = FALSE
                       /\ active' = best
               /\ phase' = "done"
               /\ UNCHANGED <<disabled, quarantined, errored, isAPIKey, includeAPIKey,
                              priority, rem, weeklyReset, fiveHReset, strategy>>

DoneStutter ==
    /\ phase = "done"
    /\ UNCHANGED vars

Next ==
    \/ SelectAndSwitch
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NeverSelectDisabled ==
    selected /= 0 => ~disabled[selected]

NeverSelectQuarantined ==
    selected /= 0 => ~quarantined[selected]

NeverSelectExhausted ==
    (selected /= 0 /\ ~isAPIKey[selected]) => rem[selected] > MinPct

NeverSelectErroredWhenHealthyExists ==
    (selected /= 0 /\ ~isAPIKey[selected] /\ \E a \in Accounts : IsHealthyUsable(a)) => ~errored[selected]

CompletenessWhenHealthyExists ==
    (phase = "done" /\ \E a \in Accounts : IsHealthyUsable(a)) => selected /= 0

NoChurnWhenAlreadyBest ==
    alreadyBest => ~switched

NeverSelectAPIKeyUnlessOptedIn ==
    (selected /= 0 /\ isAPIKey[selected]) => includeAPIKey

OAuthAlwaysOutranksAPIKey ==
    (selected /= 0 /\ isAPIKey[selected]) => \A a \in Accounts : ~IsHealthyUsable(a)

OptimalSelectionForStrategy ==
    (phase = "done" /\ selected /= 0 /\ ~isAPIKey[selected]) =>
        \A a \in Accounts :
            (IsHealthyUsable(a) /\ a /= selected) =>
                LET stratCmp ==
                        IF strategy = "weekly-first" THEN
                            IF weeklyReset[a] < weeklyReset[selected] THEN 1
                            ELSE IF weeklyReset[a] > weeklyReset[selected] THEN -1
                            ELSE 0
                        ELSE IF strategy = "5h-first" THEN
                            IF fiveHReset[a] < fiveHReset[selected] THEN 1
                            ELSE IF fiveHReset[a] > fiveHReset[selected] THEN -1
                            ELSE 0
                        ELSE IF strategy = "priority-weekly-first" THEN
                            IF priority[a] > priority[selected] THEN 1
                            ELSE IF priority[a] < priority[selected] THEN -1
                            ELSE IF weeklyReset[a] < weeklyReset[selected] THEN 1
                            ELSE IF weeklyReset[a] > weeklyReset[selected] THEN -1
                            ELSE 0
                        ELSE 0
                    remCmp ==
                        IF rem[a] > rem[selected] THEN 1
                        ELSE IF rem[a] < rem[selected] THEN -1
                        ELSE 0
                IN ~(stratCmp = 1 \/ (stratCmp = 0 /\ remCmp = 1))

====
