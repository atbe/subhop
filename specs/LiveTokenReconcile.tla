---- MODULE LiveTokenReconcile ----
EXTENDS Naturals, FiniteSets

\* Formal model of live-vs-vault token reconciliation for active slots when native
\* CLI (Claude Code or Antigravity) rotates its own single-use refresh token out-of-band,
\* plus client-side cancellation during FetchQuota/RefreshAccount.
\*
\* Verified WITHOUT -deadlock.

CONSTANTS
    ReconcileLiveBeforeRefresh, \* TRUE: reconcile fresher live creds into vault before quota/refresh & clear false quarantine
    NoQuarantineOnLocalCancel,  \* TRUE: pre-send/local cancel (context.Canceled / DNS offline) does not quarantine slot
    MaxGen                      \* e.g. 3

VARIABLES
    serverGen,               \* 1..MaxGen: server's current valid refresh token generation
    liveGen,                 \* 1..MaxGen: generation currently in ~/.claude/.credentials.json (or agy live token)
    liveAccessFresh,         \* BOOLEAN: whether live access_token is currently unexpired
    vaultGen,                \* 1..MaxGen: generation stored in subhop vault snapshot
    vaultAccessFresh,        \* BOOLEAN: whether vault access_token is currently unexpired
    quarantined,             \* BOOLEAN: slot marked quarantined in registry
    refreshIntent,           \* BOOLEAN: .refresh-intent marker present on disk
    opPhase,                 \* "idle" | "pre_post" | "post_sent"
    postedGen,               \* 0..MaxGen
    falseQuarantined,        \* BOOLEAN: safety violation flag
    postedSpentWhenLiveFresh \* BOOLEAN: safety violation flag

vars == <<
    serverGen, liveGen, liveAccessFresh, vaultGen, vaultAccessFresh,
    quarantined, refreshIntent, opPhase, postedGen,
    falseQuarantined, postedSpentWhenLiveFresh
>>

Init ==
    /\ serverGen = 1
    /\ liveGen = 1
    /\ liveAccessFresh = TRUE
    /\ vaultGen = 1
    /\ vaultAccessFresh = TRUE
    /\ quarantined = FALSE
    /\ refreshIntent = FALSE
    /\ opPhase = "idle"
    /\ postedGen = 0
    /\ falseQuarantined = FALSE
    /\ postedSpentWhenLiveFresh = FALSE

\* Access token expires after ~1h (both live and vault if they hold same gen, or independently).
AccessTokenExpires ==
    /\ opPhase = "idle"
    /\ (liveAccessFresh \/ vaultAccessFresh)
    /\ liveAccessFresh' = FALSE
    /\ vaultAccessFresh' = FALSE
    /\ UNCHANGED <<serverGen, liveGen, vaultGen, quarantined, refreshIntent,
                   opPhase, postedGen, falseQuarantined, postedSpentWhenLiveFresh>>

\* Native CLI (Claude Code / agy) silently rotates single-use refresh token on disk while idle.
\* Vault snapshot still holds the older (now spent!) generation!
NativeCLIRefresh ==
    /\ opPhase = "idle"
    /\ liveGen = serverGen
    /\ serverGen < MaxGen
    /\ serverGen' = serverGen + 1
    /\ liveGen' = serverGen + 1
    /\ liveAccessFresh' = TRUE
    /\ vaultAccessFresh' = FALSE
    /\ UNCHANGED <<vaultGen, quarantined, refreshIntent, opPhase, postedGen,
                   falseQuarantined, postedSpentWhenLiveFresh>>

\* Subhop FetchQuota / RefreshAccount begins on this active slot.
SubhopBeginRefresh ==
    /\ opPhase = "idle"
    /\ ~vaultAccessFresh
    /\ IF ReconcileLiveBeforeRefresh /\ liveGen > vaultGen
       THEN \* Reconcile fresher live credentials into vault (advance gen, clear false quarantine).
            /\ vaultGen' = liveGen
            /\ vaultAccessFresh' = liveAccessFresh
            /\ quarantined' = FALSE
            /\ refreshIntent' = FALSE
            /\ opPhase' = IF liveAccessFresh THEN "idle" ELSE "pre_post"
            /\ postedGen' = IF liveAccessFresh THEN 0 ELSE liveGen
            /\ UNCHANGED <<serverGen, liveGen, liveAccessFresh, falseQuarantined, postedSpentWhenLiveFresh>>
       ELSE IF quarantined /\ ~ReconcileLiveBeforeRefresh
       THEN UNCHANGED vars
       ELSE IF ~refreshIntent /\ ~quarantined
       THEN \* No fresher live creds (or buggy mode ignores live): write intent and prepare POST with vaultGen.
            /\ refreshIntent' = TRUE
            /\ opPhase' = "pre_post"
            /\ postedGen' = vaultGen
            /\ UNCHANGED <<serverGen, liveGen, liveAccessFresh, vaultGen, vaultAccessFresh,
                           quarantined, falseQuarantined, postedSpentWhenLiveFresh>>
       ELSE UNCHANGED vars

\* Local pre-send cancellation (user hits 'q' in TUI -> context.Canceled before TCP send, or offline DNS fail).
LocalPreSendCancel ==
    /\ opPhase = "pre_post"
    /\ IF NoQuarantineOnLocalCancel
       THEN \* Server never received grant -> clear intent, do NOT quarantine!
            /\ refreshIntent' = FALSE
            /\ opPhase' = "idle"
            /\ postedGen' = 0
            /\ UNCHANGED <<serverGen, liveGen, liveAccessFresh, vaultGen, vaultAccessFresh,
                           quarantined, falseQuarantined, postedSpentWhenLiveFresh>>
       ELSE \* Buggy: treats context.Canceled / pre-send error as uncertain -> quarantines healthy slot!
            /\ quarantined' = TRUE
            /\ falseQuarantined' = (liveGen = serverGen)
            /\ opPhase' = "idle"
            /\ postedGen' = 0
            /\ UNCHANGED <<serverGen, liveGen, liveAccessFresh, vaultGen, vaultAccessFresh,
                           refreshIntent, postedSpentWhenLiveFresh>>

\* HTTP POST reaches OAuth server.
SendRefreshPOST ==
    /\ opPhase = "pre_post"
    /\ IF postedGen = serverGen /\ serverGen < MaxGen
       THEN \* Server accepts valid refresh token and rotates generation.
            /\ serverGen' = serverGen + 1
            /\ opPhase' = "post_sent"
            /\ postedGen' = serverGen + 1
            /\ UNCHANGED <<liveGen, liveAccessFresh, vaultGen, vaultAccessFresh,
                           quarantined, refreshIntent, falseQuarantined, postedSpentWhenLiveFresh>>
       ELSE IF postedGen < serverGen
       THEN \* Server rejects spent refresh token with 400 invalid_grant!
            /\ postedSpentWhenLiveFresh' = (postedSpentWhenLiveFresh \/ (liveGen = serverGen))
            /\ quarantined' = TRUE
            /\ falseQuarantined' = (falseQuarantined \/ (liveGen = serverGen))
            /\ refreshIntent' = FALSE
            /\ opPhase' = "idle"
            /\ postedGen' = 0
            /\ UNCHANGED <<serverGen, liveGen, liveAccessFresh, vaultGen, vaultAccessFresh>>
       ELSE \* MaxGen reached: treat as no-op refresh of access token.
            /\ vaultAccessFresh' = TRUE
            /\ liveAccessFresh' = TRUE
            /\ refreshIntent' = FALSE
            /\ opPhase' = "idle"
            /\ postedGen' = 0
            /\ UNCHANGED <<serverGen, liveGen, vaultGen, quarantined, falseQuarantined, postedSpentWhenLiveFresh>>

\* Persist rotated token to vault AND live, then clear refresh intent.
PersistRefreshSuccess ==
    /\ opPhase = "post_sent"
    /\ vaultGen' = postedGen
    /\ vaultAccessFresh' = TRUE
    /\ liveGen' = postedGen
    /\ liveAccessFresh' = TRUE
    /\ quarantined' = FALSE
    /\ refreshIntent' = FALSE
    /\ opPhase' = "idle"
    /\ postedGen' = 0
    /\ UNCHANGED <<serverGen, falseQuarantined, postedSpentWhenLiveFresh>>

\* Stutter when MaxGen reached and idle (no spurious finite-bound deadlock).
IdleStutter ==
    /\ opPhase = "idle"
    /\ UNCHANGED vars

Next ==
    \/ AccessTokenExpires
    \/ NativeCLIRefresh
    \/ SubhopBeginRefresh
    \/ LocalPreSendCancel
    \/ SendRefreshPOST
    \/ PersistRefreshSuccess
    \/ IdleStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NoFalseQuarantineOfHealthyLive ==
    ~falseQuarantined

NoSpentTokenPostedWhenLiveFresh ==
    ~postedSpentWhenLiveFresh

====
