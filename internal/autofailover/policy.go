package autofailover

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

const (
	CurrentStateSchema        = 1
	DefaultTriggerPct         = 1.0
	DefaultMinPct             = 5.0
	DefaultMinGainPct         = 5.0
	DefaultCooldown           = 5 * time.Minute
	DefaultRateWindow         = time.Hour
	DefaultMaxPerWindow       = 6
	DefaultInterval           = 60 * time.Second
	MinInterval               = 15 * time.Second
	MaxHistoryEntries         = 50
	PendingReloadTTL          = 2 * time.Hour
	PaneReloadTTL             = 24 * time.Hour
	PaneReloadFailureCooldown = 15 * time.Minute
	MaxPendingReloadAttempts  = 3
)

// Action identifies the outcome of evaluating one provider on a failover tick.
type Action string

const (
	ActionSwitch                Action = "switch"
	ActionHoldDisabled          Action = "hold_disabled"
	ActionHoldSingleAccount     Action = "hold_single_account"
	ActionHoldNoActive          Action = "hold_no_active"
	ActionHoldActiveUnavailable Action = "hold_active_unavailable"
	ActionHoldHealthy           Action = "hold_healthy"
	ActionHoldCooldown          Action = "hold_cooldown"
	ActionHoldRateCapped        Action = "hold_rate_capped"
	ActionHoldNoCandidate       Action = "hold_no_candidate"
)

// Policy configures limit-detection thresholds, anti-thrash guards, and ranking.
type Policy struct {
	Enabled              bool
	Strategy             rank.Strategy
	Bucket               string
	TriggerPct           float64
	MinPct               float64
	MinGainPct           float64
	Cooldown             time.Duration
	RateWindow           time.Duration
	MaxSwitchesPerWindow int
	IncludeAPIKey        bool
	Include3P            bool
}

// Normalized returns a defensive copy of Policy with safe defaults applied.
func (p Policy) Normalized() Policy {
	out := p
	if out.Strategy == "" {
		out.Strategy = rank.StrategyMostHeadroom
	}
	out.Bucket = strings.ToLower(strings.TrimSpace(out.Bucket))
	if math.IsNaN(out.TriggerPct) || out.TriggerPct < 0 {
		out.TriggerPct = DefaultTriggerPct
	}
	if out.TriggerPct > 99 {
		out.TriggerPct = 99
	}
	if math.IsNaN(out.MinPct) || out.MinPct <= 0 {
		out.MinPct = DefaultMinPct
	}
	if out.MinPct > 100 {
		out.MinPct = 100
	}
	if math.IsNaN(out.MinGainPct) || out.MinGainPct <= 0 {
		out.MinGainPct = DefaultMinGainPct
	}
	if out.MinGainPct > 100 {
		out.MinGainPct = 100
	}
	if out.Cooldown <= 0 {
		out.Cooldown = DefaultCooldown
	}
	if out.RateWindow <= 0 {
		out.RateWindow = DefaultRateWindow
	}
	if out.MaxSwitchesPerWindow <= 0 {
		out.MaxSwitchesPerWindow = DefaultMaxPerWindow
	}
	return out
}

// PendingReload tracks a busy, draft-holding, or exited-after-/exit pane skipped or failed
// during failover so subsequent ticks reload or recover it cleanly onto TargetID.
type PendingReload struct {
	PaneID         string    `json:"pane_id"`
	TargetID       string    `json:"target_id"`
	QueuedAt       time.Time `json:"queued_at"`
	Attempts       int       `json:"attempts,omitempty"`
	AllowIdleDrain bool      `json:"allow_idle_drain,omitempty"`
	RecoverExited  bool      `json:"recover_exited,omitempty"`
	Executable     string    `json:"executable,omitempty"`
	ConversationID string    `json:"conversation_id,omitempty"`
	PreservedFlags []string  `json:"preserved_flags,omitempty"`
}

// PaneReloadRecord records which active account a pane was most recently reloaded (or exhausted)
// onto so healthy-tick stalled catch-up reloads each pane at most once per active account and
// bounds repeated failures.
type PaneReloadRecord struct {
	AccountID      string    `json:"account_id"`
	ReloadedAt     time.Time `json:"reloaded_at"`
	FailedAttempts int       `json:"failed_attempts,omitempty"`
}

// ProviderState tracks durable per-provider anti-thrash state.
type ProviderState struct {
	LastSwitchAt   *time.Time                  `json:"last_switch_at,omitempty"`
	LastFromID     string                      `json:"last_from_id,omitempty"`
	LastFromDesc   string                      `json:"last_from_desc,omitempty"`
	LastToID       string                      `json:"last_to_id,omitempty"`
	LastToDesc     string                      `json:"last_to_desc,omitempty"`
	RecentSwitchAt []time.Time                 `json:"recent_switch_at,omitempty"`
	PendingReloads []PendingReload             `json:"pending_reloads,omitempty"`
	PaneReloads    map[string]PaneReloadRecord `json:"pane_reloads,omitempty"`
}

// Event records a completed auto-failover switch for auditability (zero secrets).
type Event struct {
	At         time.Time `json:"at"`
	Provider   string    `json:"provider"`
	FromID     string    `json:"from_id"`
	FromDesc   string    `json:"from_desc,omitempty"`
	ToID       string    `json:"to_id"`
	ToDesc     string    `json:"to_desc,omitempty"`
	FromPct    float64   `json:"from_pct"`
	ToPct      float64   `json:"to_pct"`
	FromAPIKey bool      `json:"from_api_key,omitempty"`
	ToAPIKey   bool      `json:"to_api_key,omitempty"`
	Strategy   string    `json:"strategy"`
	Bucket     string    `json:"bucket,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Reloaded   int       `json:"reloaded,omitempty"`
}

// State is the persistent JSON model stored in auto-state.json.
type State struct {
	SchemaVersion int                      `json:"schema_version"`
	Providers     map[string]ProviderState `json:"providers"`
	History       []Event                  `json:"history,omitempty"`
}

// NewState returns an initialized empty State.
func NewState() State {
	return State{
		SchemaVersion: CurrentStateSchema,
		Providers:     make(map[string]ProviderState),
	}
}

// Decision is the pure, deterministic result of Evaluate for a single provider.
type Decision struct {
	Provider          string        `json:"provider"`
	Action            Action        `json:"action"`
	ShouldSwitch      bool          `json:"should_switch"`
	ActiveID          string        `json:"active_id,omitempty"`
	ActiveDesc        string        `json:"active_desc,omitempty"`
	ActivePct         *float64      `json:"active_pct,omitempty"`
	ActiveIsAPIKey    bool          `json:"active_is_api_key,omitempty"`
	LimitingGroup     string        `json:"limiting_group,omitempty"`
	TargetID          string        `json:"target_id,omitempty"`
	TargetDesc        string        `json:"target_desc,omitempty"`
	TargetPct         *float64      `json:"target_pct,omitempty"`
	TargetIsAPIKey    bool          `json:"target_is_api_key,omitempty"`
	Strategy          rank.Strategy `json:"strategy"`
	Bucket            string        `json:"bucket,omitempty"`
	CooldownRemaining time.Duration `json:"cooldown_remaining_ns,omitempty"`
	CooldownSec       int64         `json:"cooldown_remaining_sec,omitempty"`
	SwitchesInWindow  int           `json:"switches_in_window"`
	Reason            string        `json:"reason"`
}

// PruneWindow returns timestamps strictly within [now-window, now] (excluding future skew > window).
func PruneWindow(times []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(times) == 0 {
		return nil
	}
	if window <= 0 {
		window = DefaultRateWindow
	}
	out := make([]time.Time, 0, len(times))
	for _, ts := range times {
		if ts.IsZero() {
			continue
		}
		age := now.Sub(ts)
		if age < window {
			out = append(out, ts.UTC())
		}
	}
	return out
}

// Evaluate decides whether provName should fail over away from activeID right now.
// It is pure and deterministic, enforcing every invariant modeled in specs/AutoFailover.tla.
func Evaluate(
	now time.Time,
	provName string,
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	activeID string,
	pstate ProviderState,
	policy Policy,
) Decision {
	now = now.UTC()
	pol := policy.Normalized()
	pruned := PruneWindow(pstate.RecentSwitchAt, now, pol.RateWindow)

	dec := Decision{
		Provider:         provName,
		Strategy:         pol.Strategy,
		Bucket:           pol.Bucket,
		ActiveID:         strings.TrimSpace(activeID),
		SwitchesInWindow: len(pruned),
	}

	if !pol.Enabled {
		dec.Action = ActionHoldDisabled
		dec.Reason = "auto-failover disabled"
		return dec
	}

	if len(accounts) < 2 {
		dec.Action = ActionHoldSingleAccount
		dec.Reason = fmt.Sprintf("only %d saved account(s)", len(accounts))
		return dec
	}

	if dec.ActiveID == "" {
		dec.Action = ActionHoldNoActive
		dec.Reason = "no verified active account"
		return dec
	}

	var (
		activeRec   store.AccountRecord
		activeFound bool
	)
	for _, acct := range accounts {
		if acct.ID == dec.ActiveID {
			activeRec = acct
			activeFound = true
			break
		}
	}
	if !activeFound {
		dec.Action = ActionHoldNoActive
		dec.Reason = "active account not present in vault"
		return dec
	}
	dec.ActiveDesc = displayAccount(activeRec)

	// When the active account is a pay-per-token API-key account:
	// - If IncludeAPIKey is disabled AND auto did not itself fail over onto this API key,
	//   hold (do not switch away from a manually chosen API key).
	// - If IncludeAPIKey is enabled OR auto itself failed over onto this API key
	//   (pstate.LastToID == activeID, so turning the flag off does not strand the user
	//   on a paid key), automatically return to the best healthy OAuth account as soon
	//   as any OAuth account recovers to >= max(MinPct, TriggerPct + MinGainPct),
	//   subject to cooldown and rate cap guards.
	if rank.IsAPIKeyAccount(activeRec) {
		dec.ActiveIsAPIKey = true
		kindLabel := payPerTokenLabel(activeRec)
		if !pol.IncludeAPIKey && strings.TrimSpace(pstate.LastToID) != dec.ActiveID {
			dec.Action = ActionHoldHealthy
			dec.Reason = fmt.Sprintf("active account is %s (auto_include_api_key is disabled)", kindLabel)
			return dec
		}
		returnFloor := math.Max(pol.MinPct, pol.TriggerPct+pol.MinGainPct)
		if returnFloor <= pol.TriggerPct {
			returnFloor = pol.TriggerPct + 1
		}
		if returnFloor > 100 {
			returnFloor = 100
		}
		others := make([]store.AccountRecord, 0, len(accounts)-1)
		for _, acct := range accounts {
			if acct.ID != dec.ActiveID && !rank.IsAPIKeyAccount(acct) {
				others = append(others, acct)
			}
		}
		bestOAuth := selectBestOAuthForPolicy(provName, others, quotas, pol, returnFloor)
		if !bestOAuth.Found || bestOAuth.Best == nil || bestOAuth.Best.RemainingPct == nil || !bestOAuth.Best.Healthy {
			dec.Action = ActionHoldHealthy
			dec.Reason = fmt.Sprintf("on %s fallback %s; waiting for OAuth recovery (>= %.0f%% remaining)", kindLabel, dec.ActiveDesc, returnFloor)
			return dec
		}

		if pstate.LastSwitchAt != nil && !pstate.LastSwitchAt.IsZero() {
			elapsed := now.Sub(*pstate.LastSwitchAt)
			if elapsed < pol.Cooldown {
				rem := pol.Cooldown - elapsed
				if rem < 0 {
					rem = pol.Cooldown
				}
				dec.Action = ActionHoldCooldown
				dec.CooldownRemaining = rem
				dec.CooldownSec = int64(math.Ceil(rem.Seconds()))
				dec.Reason = fmt.Sprintf("OAuth %s recovered, cooldown active (%ds remaining)", displayAccount(bestOAuth.Best.Record), dec.CooldownSec)
				return dec
			}
		}
		if len(pruned) >= pol.MaxSwitchesPerWindow {
			dec.Action = ActionHoldRateCapped
			dec.Reason = fmt.Sprintf("switch rate cap reached (%d/%d in %s)", len(pruned), pol.MaxSwitchesPerWindow, pol.RateWindow)
			return dec
		}

		target := bestOAuth.Best
		targetPct := *target.RemainingPct
		dec.Action = ActionSwitch
		dec.ShouldSwitch = true
		dec.TargetID = target.Record.ID
		dec.TargetDesc = displayAccount(target.Record)
		dec.TargetPct = &targetPct
		dec.Reason = fmt.Sprintf("OAuth account %s recovered (%.0f%% >= %.0f%%); returning from %s %s",
			dec.TargetDesc, targetPct, returnFloor, kindLabel, dec.ActiveDesc)
		return dec
	}

	activePct, limGrp, avail, availReason := activeEffectiveRemainingForPolicy(activeRec, quotas, pol)
	if !avail {
		dec.Action = ActionHoldActiveUnavailable
		dec.Reason = availReason
		return dec
	}
	dec.ActivePct = &activePct
	dec.LimitingGroup = limGrp

	if activePct > pol.TriggerPct {
		dec.Action = ActionHoldHealthy
		dec.Reason = fmt.Sprintf("active account healthy (%.0f%% > %.0f%% trigger)", activePct, pol.TriggerPct)
		return dec
	}

	if pstate.LastSwitchAt != nil && !pstate.LastSwitchAt.IsZero() {
		elapsed := now.Sub(*pstate.LastSwitchAt)
		if elapsed < pol.Cooldown {
			rem := pol.Cooldown - elapsed
			if rem < 0 {
				rem = pol.Cooldown
			}
			dec.Action = ActionHoldCooldown
			dec.CooldownRemaining = rem
			dec.CooldownSec = int64(math.Ceil(rem.Seconds()))
			dec.Reason = fmt.Sprintf("cooldown active (%ds remaining)", dec.CooldownSec)
			return dec
		}
	}

	if len(pruned) >= pol.MaxSwitchesPerWindow {
		dec.Action = ActionHoldRateCapped
		dec.Reason = fmt.Sprintf("switch rate cap reached (%d/%d in %s)", len(pruned), pol.MaxSwitchesPerWindow, pol.RateWindow)
		return dec
	}

	others := make([]store.AccountRecord, 0, len(accounts)-1)
	for _, acct := range accounts {
		if acct.ID != dec.ActiveID {
			others = append(others, acct)
		}
	}

	effectiveFloor := math.Max(pol.MinPct, activePct+pol.MinGainPct)
	if effectiveFloor <= pol.TriggerPct {
		effectiveFloor = pol.TriggerPct + 1
	}
	if effectiveFloor > 100 && !pol.IncludeAPIKey {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = fmt.Sprintf("no candidate can meet required floor (%.0f%%)", effectiveFloor)
		return dec
	}

	var (
		bestRes         rank.Result
		holdHint        string
		unknownCheckBkt = effectiveSearchBucket(provName, accounts, quotas, pol)
	)
	if isAgyDualBucketMode(provName, pol) {
		bestRes, holdHint = selectAgyDualBucketCandidate(activeRec, others, quotas, pol, effectiveFloor, limGrp)
		unknownCheckBkt = ""
	} else {
		// When effectiveFloor > 100, no OAuth account can satisfy >= effectiveFloor
		// (remaining quota is bounded at 100%). Restrict SelectBest to API-key
		// candidates so rank.SelectBest does not clamp MinPct to 100 and return an
		// OAuth account that hysteresis would immediately reject.
		searchAccounts := others
		if effectiveFloor > 100 {
			searchAccounts = make([]store.AccountRecord, 0, len(others))
			for _, acct := range others {
				if rank.IsAPIKeyAccount(acct) {
					searchAccounts = append(searchAccounts, acct)
				}
			}
		}
		bestRes = rank.SelectBest(provName, searchAccounts, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        unknownCheckBkt,
			MinPct:        effectiveFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: pol.IncludeAPIKey,
		})
	}
	if !bestRes.Found || bestRes.Best == nil {
		dec.Action = ActionHoldNoCandidate
		if holdHint != "" {
			dec.Reason = holdHint
		} else {
			dec.Reason = fmt.Sprintf("no eligible backup account with >= %.0f%% remaining (%s)", effectiveFloor, bestRes.Reason)
		}
		return dec
	}

	target := bestRes.Best
	if target.Record.ID == dec.ActiveID {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = "best candidate matches active account"
		return dec
	}
	if target.APIKeyFallback {
		targetLabel := payPerTokenLabel(target.Record)
		// Fail closed before starting pay-per-token billing if any enabled,
		// non-quarantined OAuth backup has unknown/errored/stale quota.
		if unknownDesc, hasUnknown := findUnknownOAuthBackup(others, quotas, unknownCheckBkt); hasUnknown {
			dec.Action = ActionHoldNoCandidate
			dec.Reason = fmt.Sprintf("holding before paid %s fallback: OAuth backup %s quota is unavailable or stale", targetLabel, unknownDesc)
			return dec
		}
		dec.Action = ActionSwitch
		dec.ShouldSwitch = true
		dec.TargetID = target.Record.ID
		dec.TargetDesc = displayAccount(target.Record)
		dec.TargetIsAPIKey = true
		dec.Reason = fmt.Sprintf("active %s hit limit (%.0f%% <= %.0f%%) and no eligible OAuth backup; failing over to %s %s",
			dec.ActiveDesc, activePct, pol.TriggerPct, targetLabel, dec.TargetDesc)
		return dec
	}
	if target.RemainingPct == nil || effectiveFloor > 100 {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = fmt.Sprintf("no eligible backup account with >= %.0f%% remaining (%s)", effectiveFloor, bestRes.Reason)
		return dec
	}
	targetPct := *target.RemainingPct
	if targetPct < pol.MinPct || targetPct < activePct+pol.MinGainPct {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = fmt.Sprintf("best candidate %.0f%% below hysteresis floor (min %.0f%%, gain >= %.0f%%)", targetPct, pol.MinPct, pol.MinGainPct)
		return dec
	}

	dec.Action = ActionSwitch
	dec.ShouldSwitch = true
	dec.TargetID = target.Record.ID
	dec.TargetDesc = displayAccount(target.Record)
	dec.TargetPct = &targetPct
	dec.Reason = fmt.Sprintf("active %s hit limit (%.0f%% <= %.0f%%); switching to %s (%.0f%% via %s)",
		dec.ActiveDesc, activePct, pol.TriggerPct, dec.TargetDesc, targetPct, pol.Strategy)
	return dec
}

// ShouldHealStaleTokenDrift reports whether an exhausted live account (liveActiveID <= TriggerPct)
// should be healed back to the vault's already-active healthy account (vaultActiveID > TriggerPct).
// This recovers from stale background CLI processes (such as an old agy session refreshing its
// OAuth token and overwriting the shared on-disk token file) without ever overwriting healthy
// manual logins or unrecognized/new logins.
func ShouldHealStaleTokenDrift(
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	liveActiveID string,
	vaultActiveID string,
	policy Policy,
) (bool, string) {
	pol := policy.Normalized()
	if !pol.Enabled {
		return false, ""
	}
	liveID := strings.TrimSpace(liveActiveID)
	vaultID := strings.TrimSpace(vaultActiveID)
	if liveID == "" || vaultID == "" || liveID == vaultID {
		return false, ""
	}

	var (
		liveRec    store.AccountRecord
		vaultRec   store.AccountRecord
		liveFound  bool
		vaultFound bool
	)
	for _, acct := range accounts {
		if acct.ID == liveID {
			liveRec = acct
			liveFound = true
		}
		if acct.ID == vaultID {
			vaultRec = acct
			vaultFound = true
		}
	}
	if !liveFound || !vaultFound {
		return false, ""
	}
	if vaultRec.Disabled || vaultRec.Quarantined {
		return false, ""
	}

	livePct, _, liveAvail, _ := activeEffectiveRemainingForPolicy(liveRec, quotas, pol)
	if !liveAvail || livePct > pol.TriggerPct {
		return false, ""
	}
	if rank.IsAPIKeyAccount(vaultRec) {
		if !pol.IncludeAPIKey {
			return false, ""
		}
		if q, ok := quotas[vaultRec.ID]; ok {
			if rank.IsAuthError(q.Error) || (rank.IsPayGoAccount(vaultRec) && strings.TrimSpace(q.Error) != "") {
				return false, ""
			}
		}
		// Never heal back to paid pay-per-token billing when another OAuth account
		// is already healthy and eligible; let Evaluate switch straight to OAuth.
		returnFloor := math.Max(pol.MinPct, pol.TriggerPct+pol.MinGainPct)
		oauthOthers := make([]store.AccountRecord, 0, len(accounts))
		for _, acct := range accounts {
			if acct.ID != liveID && !rank.IsAPIKeyAccount(acct) {
				oauthOthers = append(oauthOthers, acct)
			}
		}
		bestOAuth := selectBestOAuthForPolicy(vaultRec.Provider, oauthOthers, quotas, pol, returnFloor)
		if bestOAuth.Found && bestOAuth.Best != nil && bestOAuth.Best.RemainingPct != nil && bestOAuth.Best.Healthy && bestOAuth.Best.Record.ID != liveID {
			return false, ""
		}
		return true, fmt.Sprintf("live %s (%.0f%% <= %.0f%%) clobbered active vault %s account %s",
			displayAccount(liveRec), livePct, pol.TriggerPct, payPerTokenLabel(vaultRec), displayAccount(vaultRec))
	}
	vaultPct, _, vaultAvail, _ := activeEffectiveRemainingForPolicy(vaultRec, quotas, pol)
	if !vaultAvail || vaultPct <= pol.TriggerPct {
		return false, ""
	}

	return true, fmt.Sprintf("live %s (%.0f%% <= %.0f%%) clobbered active vault account %s (%.0f%%)",
		displayAccount(liveRec), livePct, pol.TriggerPct, displayAccount(vaultRec), vaultPct)
}

// ShouldHealKeyringFileDrift reports whether a healthy active vault account whose keyring
// still matches vaultActiveID (but whose token file drifted due to a stale background CLI
// refresh) should be re-synced to restore keyring/file parity.
func ShouldHealKeyringFileDrift(
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	vaultActiveID string,
	policy Policy,
) (bool, string) {
	pol := policy.Normalized()
	if !pol.Enabled {
		return false, ""
	}
	vaultID := strings.TrimSpace(vaultActiveID)
	if vaultID == "" {
		return false, ""
	}
	for _, acct := range accounts {
		if acct.ID != vaultID {
			continue
		}
		if acct.Disabled || acct.Quarantined {
			return false, ""
		}
		if rank.IsAPIKeyAccount(acct) {
			if !pol.IncludeAPIKey {
				return false, ""
			}
			if q, ok := quotas[acct.ID]; ok {
				if rank.IsAuthError(q.Error) || (rank.IsPayGoAccount(acct) && strings.TrimSpace(q.Error) != "") {
					return false, ""
				}
			}
			return true, fmt.Sprintf("token file drifted from keyring for active vault %s account %s",
				payPerTokenLabel(acct), displayAccount(acct))
		}
		vaultPct, _, vaultAvail, _ := activeEffectiveRemainingForPolicy(acct, quotas, pol)
		if !vaultAvail || vaultPct <= pol.TriggerPct {
			return false, ""
		}
		return true, fmt.Sprintf("token file drifted from keyring for active vault account %s (%.0f%%)",
			displayAccount(acct), vaultPct)
	}
	return false, ""
}

// ExhaustedAccountIDs returns the set of saved account IDs whose effective remaining quota
// is currently at or below policy.TriggerPct.
func ExhaustedAccountIDs(
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	policy Policy,
) map[string]bool {
	pol := policy.Normalized()
	out := make(map[string]bool)
	for _, acct := range accounts {
		rem, _, avail, _ := activeEffectiveRemainingForPolicy(acct, quotas, pol)
		if avail && rem <= pol.TriggerPct {
			out[acct.ID] = true
		}
	}
	return out
}

// RecordSwitch mutates state in-place after a real failover switch completes.
func RecordSwitch(st *State, now time.Time, dec Decision, reloaded int) {
	if st == nil || !dec.ShouldSwitch || dec.TargetID == "" {
		return
	}
	now = now.UTC()
	if st.SchemaVersion <= 0 {
		st.SchemaVersion = CurrentStateSchema
	}
	if st.Providers == nil {
		st.Providers = make(map[string]ProviderState)
	}
	ps := st.Providers[dec.Provider]
	ts := now
	ps.LastSwitchAt = &ts
	ps.LastFromID = dec.ActiveID
	ps.LastFromDesc = dec.ActiveDesc
	ps.LastToID = dec.TargetID
	ps.LastToDesc = dec.TargetDesc
	pruned := PruneWindow(ps.RecentSwitchAt, now, DefaultRateWindow)
	pruned = append(pruned, ts)
	ps.RecentSwitchAt = pruned
	st.Providers[dec.Provider] = ps

	fromPct := 0.0
	if dec.ActivePct != nil {
		fromPct = *dec.ActivePct
	}
	toPct := 0.0
	if dec.TargetPct != nil {
		toPct = *dec.TargetPct
	}
	st.History = append(st.History, Event{
		At:         ts,
		Provider:   dec.Provider,
		FromID:     dec.ActiveID,
		FromDesc:   dec.ActiveDesc,
		ToID:       dec.TargetID,
		ToDesc:     dec.TargetDesc,
		FromPct:    fromPct,
		ToPct:      toPct,
		FromAPIKey: dec.ActiveIsAPIKey,
		ToAPIKey:   dec.TargetIsAPIKey,
		Strategy:   string(dec.Strategy),
		Bucket:     dec.Bucket,
		Reason:     dec.Reason,
		Reloaded:   reloaded,
	})
	if len(st.History) > MaxHistoryEntries {
		st.History = st.History[len(st.History)-MaxHistoryEntries:]
	}
}

func findUnknownOAuthBackup(accounts []store.AccountRecord, quotas map[string]provider.QuotaSnapshot, bucket string) (string, bool) {
	for _, acct := range accounts {
		if acct.Disabled || acct.Quarantined || rank.IsAPIKeyAccount(acct) {
			continue
		}
		if _, _, avail, _ := activeEffectiveRemaining(acct, quotas, bucket); !avail {
			return displayAccount(acct), true
		}
	}
	return "", false
}

// PrunePendingReloads drops expired, exhausted, mismatched, or duplicate pending reloads.
// Items with RecoverExited=true are preserved across target changes (re-targeted to activeID)
// so a pane that finished exiting to shell is never orphaned across back-to-back failovers.
func PrunePendingReloads(pending []PendingReload, now time.Time, activeID string) []PendingReload {
	if len(pending) == 0 {
		return nil
	}
	now = now.UTC()
	activeID = strings.TrimSpace(activeID)
	seen := make(map[string]bool, len(pending))
	out := make([]PendingReload, 0, len(pending))
	for _, item := range pending {
		pid := strings.TrimSpace(item.PaneID)
		tid := strings.TrimSpace(item.TargetID)
		if pid == "" || tid == "" || seen[pid] {
			continue
		}
		if activeID != "" && tid != activeID {
			if !item.RecoverExited {
				continue
			}
			tid = activeID
		}
		if item.QueuedAt.IsZero() || now.Sub(item.QueuedAt) >= PendingReloadTTL {
			continue
		}
		if item.Attempts >= MaxPendingReloadAttempts {
			continue
		}
		seen[pid] = true
		item.PaneID = pid
		item.TargetID = tid
		item.QueuedAt = item.QueuedAt.UTC()
		if len(item.PreservedFlags) > 0 {
			cp := make([]string, len(item.PreservedFlags))
			copy(cp, item.PreservedFlags)
			item.PreservedFlags = cp
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// HasRecoverExited reports whether any pending reload item requires exited-pane recovery.
func HasRecoverExited(pending []PendingReload) bool {
	for _, item := range pending {
		if item.RecoverExited {
			return true
		}
	}
	return false
}

// SetPendingReloads updates a provider's deferred reload queue in-place.
func SetPendingReloads(st *State, provName string, pending []PendingReload) {
	if st == nil || strings.TrimSpace(provName) == "" {
		return
	}
	if st.SchemaVersion <= 0 {
		st.SchemaVersion = CurrentStateSchema
	}
	if st.Providers == nil {
		st.Providers = make(map[string]ProviderState)
	}
	ps := st.Providers[provName]
	if len(pending) == 0 {
		ps.PendingReloads = nil
	} else {
		cp := make([]PendingReload, len(pending))
		for i, item := range pending {
			if len(item.PreservedFlags) > 0 {
				flags := make([]string, len(item.PreservedFlags))
				copy(flags, item.PreservedFlags)
				item.PreservedFlags = flags
			}
			cp[i] = item
		}
		ps.PendingReloads = cp
	}
	st.Providers[provName] = ps
}

// QueuePendingReloadItems replaces a provider's pending reload queue after a failover switch,
// preserving RecoverExited hints and deduplicating by PaneID.
func QueuePendingReloadItems(st *State, now time.Time, provName, targetID string, items []PendingReload) {
	now = now.UTC()
	targetID = strings.TrimSpace(targetID)
	if len(items) == 0 || targetID == "" {
		SetPendingReloads(st, provName, nil)
		return
	}
	seen := make(map[string]bool, len(items))
	out := make([]PendingReload, 0, len(items))
	for _, item := range items {
		pid := strings.TrimSpace(item.PaneID)
		if pid == "" || seen[pid] {
			continue
		}
		seen[pid] = true
		item.PaneID = pid
		item.TargetID = targetID
		if item.QueuedAt.IsZero() {
			item.QueuedAt = now
		} else {
			item.QueuedAt = item.QueuedAt.UTC()
		}
		out = append(out, item)
	}
	SetPendingReloads(st, provName, out)
}

// QueuePendingReloads replaces a provider's pending reload queue after a failover switch.
func QueuePendingReloads(st *State, now time.Time, provName, targetID string, paneIDs []string) {
	items := make([]PendingReload, 0, len(paneIDs))
	for _, id := range paneIDs {
		items = append(items, PendingReload{PaneID: id})
	}
	QueuePendingReloadItems(st, now, provName, targetID, items)
}

// PrunePaneReloads retains only non-expired reload records matching activeID so healthy-tick
// stalled catch-up never loops onto the same account while resetting automatically on switch.
// When activeID is empty (e.g. transient live-identity detection failure), existing records
// are preserved untouched (only TTL-expired entries are dropped).
func PrunePaneReloads(records map[string]PaneReloadRecord, now time.Time, activeID string) map[string]PaneReloadRecord {
	if len(records) == 0 {
		return nil
	}
	activeID = strings.TrimSpace(activeID)
	now = now.UTC()
	var out map[string]PaneReloadRecord
	for pid, rec := range records {
		pid = strings.TrimSpace(pid)
		aid := strings.TrimSpace(rec.AccountID)
		if pid == "" || aid == "" || rec.ReloadedAt.IsZero() {
			continue
		}
		if activeID != "" && aid != activeID {
			continue
		}
		ttl := PaneReloadTTL
		if rec.FailedAttempts > 0 {
			ttl = PaneReloadFailureCooldown
		}
		if now.Sub(rec.ReloadedAt) >= ttl {
			continue
		}
		if out == nil {
			out = make(map[string]PaneReloadRecord, len(records))
		}
		out[pid] = PaneReloadRecord{
			AccountID:      aid,
			ReloadedAt:     rec.ReloadedAt.UTC(),
			FailedAttempts: rec.FailedAttempts,
		}
	}
	return out
}

// SetPaneReloads updates a provider's per-pane reload records in-place.
func SetPaneReloads(st *State, provName string, records map[string]PaneReloadRecord) {
	if st == nil || strings.TrimSpace(provName) == "" {
		return
	}
	if st.SchemaVersion <= 0 {
		st.SchemaVersion = CurrentStateSchema
	}
	if st.Providers == nil {
		st.Providers = make(map[string]ProviderState)
	}
	ps := st.Providers[provName]
	if len(records) == 0 {
		ps.PaneReloads = nil
	} else {
		cp := make(map[string]PaneReloadRecord, len(records))
		for k, v := range records {
			cp[k] = v
		}
		ps.PaneReloads = cp
	}
	st.Providers[provName] = ps
}

// RecordPaneReloads prunes stale entries and records that each pane in paneIDs was reloaded
// onto activeID at now.
func RecordPaneReloads(st *State, now time.Time, provName, activeID string, paneIDs []string) {
	if st == nil || strings.TrimSpace(provName) == "" {
		return
	}
	now = now.UTC()
	activeID = strings.TrimSpace(activeID)
	pruned := PrunePaneReloads(st.Providers[provName].PaneReloads, now, activeID)
	if activeID != "" {
		for _, pid := range paneIDs {
			pid = strings.TrimSpace(pid)
			if pid == "" {
				continue
			}
			if pruned == nil {
				pruned = make(map[string]PaneReloadRecord, len(paneIDs))
			}
			pruned[pid] = PaneReloadRecord{
				AccountID:  activeID,
				ReloadedAt: now,
			}
		}
	}
	SetPaneReloads(st, provName, pruned)
}

// RecordPaneReloadFailures increments failed healthy-tick catch-up attempt counters for panes
// that failed without sending /exit, capping repeated retries at MaxPendingReloadAttempts per account.
func RecordPaneReloadFailures(st *State, now time.Time, provName, activeID string, paneIDs []string) {
	if st == nil || strings.TrimSpace(provName) == "" || len(paneIDs) == 0 {
		return
	}
	now = now.UTC()
	activeID = strings.TrimSpace(activeID)
	if activeID == "" {
		return
	}
	pruned := PrunePaneReloads(st.Providers[provName].PaneReloads, now, activeID)
	for _, pid := range paneIDs {
		pid = strings.TrimSpace(pid)
		if pid == "" {
			continue
		}
		if pruned == nil {
			pruned = make(map[string]PaneReloadRecord, len(paneIDs))
		}
		prev, had := pruned[pid]
		if had && prev.FailedAttempts == 0 {
			// Already recorded as completed/suppressed for this account.
			continue
		}
		attempts := prev.FailedAttempts + 1
		if attempts > MaxPendingReloadAttempts {
			attempts = MaxPendingReloadAttempts
		}
		pruned[pid] = PaneReloadRecord{
			AccountID:      activeID,
			ReloadedAt:     now,
			FailedAttempts: attempts,
		}
	}
	SetPaneReloads(st, provName, pruned)
}

// ReloadedPaneIDsForAccount returns the set of pane IDs already reloaded or retry-exhausted
// onto activeID within PaneReloadTTL.
func ReloadedPaneIDsForAccount(records map[string]PaneReloadRecord, now time.Time, activeID string) map[string]bool {
	activeID = strings.TrimSpace(activeID)
	if activeID == "" {
		return nil
	}
	pruned := PrunePaneReloads(records, now, activeID)
	if len(pruned) == 0 {
		return nil
	}
	var out map[string]bool
	for pid, rec := range pruned {
		if rec.AccountID != activeID {
			continue
		}
		if rec.FailedAttempts == 0 || rec.FailedAttempts >= MaxPendingReloadAttempts {
			if out == nil {
				out = make(map[string]bool, len(pruned))
			}
			out[pid] = true
		}
	}
	return out
}

func isAgyDualBucketMode(provName string, pol Policy) bool {
	return strings.EqualFold(strings.TrimSpace(provName), "agy") &&
		pol.Include3P &&
		(pol.Bucket == "" || pol.Bucket == "gemini")
}

func isAgyDefaultGeminiMode(provName string, pol Policy) bool {
	return strings.EqualFold(strings.TrimSpace(provName), "agy") &&
		!pol.Include3P &&
		pol.Bucket == ""
}

func effectiveSearchBucket(provName string, accounts []store.AccountRecord, quotas map[string]provider.QuotaSnapshot, pol Policy) string {
	if isAgyDefaultGeminiMode(provName, pol) {
		for _, acct := range accounts {
			if q, ok := quotas[acct.ID]; ok && len(rank.FilterBuckets(q.Buckets, "gemini")) > 0 {
				return "gemini"
			}
		}
		return ""
	}
	return pol.Bucket
}

func activeEffectiveRemainingForPolicy(
	acct store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	pol Policy,
) (pct float64, limGrp string, ok bool, reason string) {
	if isAgyDualBucketMode(acct.Provider, pol) {
		return activeEffectiveRemaining(acct, quotas, "")
	}
	if isAgyDefaultGeminiMode(acct.Provider, pol) {
		if q, found := quotas[acct.ID]; found && len(rank.FilterBuckets(q.Buckets, "gemini")) > 0 {
			return activeEffectiveRemaining(acct, quotas, "gemini")
		}
		return activeEffectiveRemaining(acct, quotas, "")
	}
	return activeEffectiveRemaining(acct, quotas, pol.Bucket)
}

func snapshotBucketRemaining(acct store.AccountRecord, quotas map[string]provider.QuotaSnapshot, bucket string) (float64, bool) {
	q, found := quotas[acct.ID]
	if !found || rank.IsAuthError(q.Error) {
		return 0, false
	}
	buckets := rank.FilterBuckets(q.Buckets, bucket)
	if len(buckets) == 0 {
		return 0, false
	}
	remPtr, _ := provider.ComputeBinding(buckets)
	if remPtr == nil {
		return 0, false
	}
	return *remPtr, true
}

func filterAccountsWithBucketAbove(accounts []store.AccountRecord, quotas map[string]provider.QuotaSnapshot, bucket string, threshold float64) []store.AccountRecord {
	var out []store.AccountRecord
	for _, acct := range accounts {
		rem, ok := snapshotBucketRemaining(acct, quotas, bucket)
		if ok && rem > threshold {
			out = append(out, acct)
		}
	}
	return out
}

func betterRankResult(a, b rank.Result) rank.Result {
	if !a.Found || a.Best == nil {
		return b
	}
	if !b.Found || b.Best == nil {
		return a
	}
	if a.Best.Healthy != b.Best.Healthy {
		if a.Best.Healthy {
			return a
		}
		return b
	}
	aRem, bRem := 0.0, 0.0
	if a.Best.RemainingPct != nil {
		aRem = *a.Best.RemainingPct
	}
	if b.Best.RemainingPct != nil {
		bRem = *b.Best.RemainingPct
	}
	if bRem > aRem {
		return b
	}
	return a
}

// selectBestOAuthForPolicy picks the best eligible OAuth account for returning from a
// pay-per-token account (or checking whether drift heal should yield to an OAuth switch).
// In agy dual-bucket mode, only accounts healthy on both buckets (min > TriggerPct with at
// least one bucket >= minFloor) qualify so returning never immediately bounces back.
func selectBestOAuthForPolicy(
	provName string,
	oauthAccounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	pol Policy,
	minFloor float64,
) rank.Result {
	if !isAgyDualBucketMode(provName, pol) {
		bkt := effectiveSearchBucket(provName, oauthAccounts, quotas, pol)
		return rank.SelectBest(provName, oauthAccounts, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        bkt,
			MinPct:        minFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: false,
		})
	}
	tier1 := rank.SelectBest(provName, oauthAccounts, quotas, "", rank.Options{
		Strategy:      pol.Strategy,
		Bucket:        "",
		MinPct:        minFloor,
		HasMin:        true,
		MinInclusive:  true,
		IncludeAPIKey: false,
	})
	if tier1.Found && tier1.Best != nil && tier1.Best.Healthy {
		return tier1
	}
	gemAbove := filterAccountsWithBucketAbove(oauthAccounts, quotas, "3p", pol.TriggerPct)
	tier2Gem := rank.SelectBest(provName, gemAbove, quotas, "", rank.Options{
		Strategy:      pol.Strategy,
		Bucket:        "gemini",
		MinPct:        minFloor,
		HasMin:        true,
		MinInclusive:  true,
		IncludeAPIKey: false,
	})
	tpAbove := filterAccountsWithBucketAbove(oauthAccounts, quotas, "gemini", pol.TriggerPct)
	tier23P := rank.SelectBest(provName, tpAbove, quotas, "", rank.Options{
		Strategy:      pol.Strategy,
		Bucket:        "3p",
		MinPct:        minFloor,
		HasMin:        true,
		MinInclusive:  true,
		IncludeAPIKey: false,
	})
	bestTier2 := betterRankResult(tier2Gem, tier23P)
	if bestTier2.Found && bestTier2.Best != nil && bestTier2.Best.Healthy {
		return bestTier2
	}
	return tier1
}

// selectAgyDualBucketCandidate selects the best backup for agy when Include3P is enabled.
// It strictly increases the count of healthy buckets (0->2, 1->2, or 0->1) so dual-bucket
// watching never strands partial-bucket headroom (e.g. 97% Gemini / 4.5% 3p) and never
// ping-pongs between two complementary single-bucket accounts (e.g. 97%/0% <-> 0%/100%).
func selectAgyDualBucketCandidate(
	activeRec store.AccountRecord,
	others []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	pol Policy,
	effectiveFloor float64,
	limGrp string,
) (rank.Result, string) {
	gemActive, hasGem := snapshotBucketRemaining(activeRec, quotas, "gemini")
	tpActive, has3P := snapshotBucketRemaining(activeRec, quotas, "3p")
	if !hasGem || !has3P {
		searchAccounts := others
		if effectiveFloor > 100 {
			searchAccounts = make([]store.AccountRecord, 0, len(others))
			for _, acct := range others {
				if rank.IsAPIKeyAccount(acct) {
					searchAccounts = append(searchAccounts, acct)
				}
			}
		}
		return rank.SelectBest("agy", searchAccounts, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        "",
			MinPct:        effectiveFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: pol.IncludeAPIKey,
		}), ""
	}

	oauthOthers := make([]store.AccountRecord, 0, len(others))
	apiKeyOthers := make([]store.AccountRecord, 0, len(others))
	for _, acct := range others {
		if rank.IsAPIKeyAccount(acct) {
			apiKeyOthers = append(apiKeyOthers, acct)
		} else {
			oauthOthers = append(oauthOthers, acct)
		}
	}

	gemExhausted := gemActive <= pol.TriggerPct
	tpExhausted := tpActive <= pol.TriggerPct
	bothExhausted := gemExhausted && tpExhausted

	if effectiveFloor <= 100 {
		var staleFallback rank.Result

		// Tier 1: dual-healthy OAuth accounts (both gemini and 3p >= effectiveFloor).
		tier1 := rank.SelectBest("agy", oauthOthers, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        "",
			MinPct:        effectiveFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: false,
		})
		if tier1.Found && tier1.Best != nil {
			if tier1.Best.Healthy {
				return tier1, ""
			}
			staleFallback = tier1
		}

		// Tier 2: OAuth accounts where the exhausted bucket >= effectiveFloor and the
		// companion bucket is strictly above TriggerPct (so next tick is healthy with zero ping-pong).
		var tier2 rank.Result
		if bothExhausted {
			gemCands := filterAccountsWithBucketAbove(oauthOthers, quotas, "3p", pol.TriggerPct)
			t2Gem := rank.SelectBest("agy", gemCands, quotas, "", rank.Options{
				Strategy:      pol.Strategy,
				Bucket:        "gemini",
				MinPct:        effectiveFloor,
				HasMin:        true,
				MinInclusive:  true,
				IncludeAPIKey: false,
			})
			tpCands := filterAccountsWithBucketAbove(oauthOthers, quotas, "gemini", pol.TriggerPct)
			t23P := rank.SelectBest("agy", tpCands, quotas, "", rank.Options{
				Strategy:      pol.Strategy,
				Bucket:        "3p",
				MinPct:        effectiveFloor,
				HasMin:        true,
				MinInclusive:  true,
				IncludeAPIKey: false,
			})
			tier2 = betterRankResult(t2Gem, t23P)
		} else {
			exhaustedBkt, otherBkt := "gemini", "3p"
			if tpExhausted {
				exhaustedBkt, otherBkt = "3p", "gemini"
			}
			t2Cands := filterAccountsWithBucketAbove(oauthOthers, quotas, otherBkt, pol.TriggerPct)
			tier2 = rank.SelectBest("agy", t2Cands, quotas, "", rank.Options{
				Strategy:      pol.Strategy,
				Bucket:        exhaustedBkt,
				MinPct:        effectiveFloor,
				HasMin:        true,
				MinInclusive:  true,
				IncludeAPIKey: false,
			})
		}
		if tier2.Found && tier2.Best != nil {
			if tier2.Best.Healthy {
				return tier2, ""
			}
			if !staleFallback.Found {
				staleFallback = tier2
			}
		}

		// Tier 3: single-bucket OAuth rescue ONLY when active is exhausted on BOTH
		// gemini and 3p (strictly increases healthy-bucket count 0 -> 1, preventing oscillation).
		if bothExhausted {
			t3Gem := rank.SelectBest("agy", oauthOthers, quotas, "", rank.Options{
				Strategy:      pol.Strategy,
				Bucket:        "gemini",
				MinPct:        effectiveFloor,
				HasMin:        true,
				MinInclusive:  true,
				IncludeAPIKey: false,
			})
			t33P := rank.SelectBest("agy", oauthOthers, quotas, "", rank.Options{
				Strategy:      pol.Strategy,
				Bucket:        "3p",
				MinPct:        effectiveFloor,
				HasMin:        true,
				MinInclusive:  true,
				IncludeAPIKey: false,
			})
			bestT3 := betterRankResult(t3Gem, t33P)
			if bestT3.Found && bestT3.Best != nil {
				if bestT3.Best.Healthy {
					return bestT3, ""
				}
				if !staleFallback.Found {
					staleFallback = bestT3
				}
			}
		}

		if staleFallback.Found && staleFallback.Best != nil {
			return staleFallback, ""
		}
	}

	// Tier 4: opt-in pay-per-token (PayGo / API-key) fallback.
	if pol.IncludeAPIKey && len(apiKeyOthers) > 0 {
		tier4 := rank.SelectBest("agy", apiKeyOthers, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        "",
			MinPct:        effectiveFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: true,
		})
		if tier4.Found && tier4.Best != nil {
			return tier4, ""
		}
	}

	// Provide an actionable hold hint when a single-bucket backup exists on the exhausted
	// bucket while active still retains headroom on the companion bucket.
	if !bothExhausted && effectiveFloor <= 100 {
		exhaustedBkt, otherBkt, otherActivePct := "gemini", "3p", tpActive
		if tpExhausted {
			exhaustedBkt, otherBkt, otherActivePct = "3p", "gemini", gemActive
		}
		singleOnly := rank.SelectBest("agy", oauthOthers, quotas, "", rank.Options{
			Strategy:      pol.Strategy,
			Bucket:        exhaustedBkt,
			MinPct:        effectiveFloor,
			HasMin:        true,
			MinInclusive:  true,
			IncludeAPIKey: false,
		})
		if singleOnly.Found && singleOnly.Best != nil {
			grpLabel := limGrp
			if grpLabel == "" {
				grpLabel = exhaustedBkt
			}
			return rank.Result{Provider: "agy", Strategy: pol.Strategy, MinPct: effectiveFloor},
				fmt.Sprintf("no dual-healthy backup for %s (active still has %.0f%% on %s; holding to avoid ping-pong; pass --bucket %s to switch on %s only)",
					grpLabel, otherActivePct, otherBkt, exhaustedBkt, exhaustedBkt)
		}
	}

	return rank.Result{
		Provider: "agy",
		Strategy: pol.Strategy,
		MinPct:   effectiveFloor,
		Reason:   fmt.Sprintf("no eligible account above %.0f%% remaining", effectiveFloor),
	}, ""
}

func activeEffectiveRemaining(
	acct store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	bucketFilter string,
) (pct float64, limGrp string, ok bool, reason string) {
	q, found := quotas[acct.ID]
	if !found {
		return 0, "", false, "active account quota unavailable"
	}
	// Fail closed on transient/stale quota errors so an API outage never triggers spurious rotation.
	if strings.TrimSpace(q.Error) != "" {
		return 0, "", false, fmt.Sprintf("active account quota errored (%s)", strings.TrimSpace(q.Error))
	}

	buckets := rank.FilterBuckets(q.Buckets, bucketFilter)
	var remPtr *float64
	if bucketFilter != "" {
		if len(buckets) == 0 {
			return 0, "", false, fmt.Sprintf("active account missing %q bucket data", bucketFilter)
		}
		remPtr, limGrp = provider.ComputeBinding(buckets)
	} else if len(buckets) > 0 {
		remPtr, limGrp = provider.ComputeBinding(buckets)
	} else if q.BindingRemPct != nil {
		v := *q.BindingRemPct
		remPtr = &v
		limGrp = q.LimitingGroup
	}
	if remPtr == nil {
		return 0, "", false, "active account has no quota buckets"
	}

	rem := *remPtr
	// On Claude, account-wide 5h/7d buckets gate model-specific buckets (e.g. fable):
	// if account-wide 5h or 7d hits 0%, the active account is blocked even if the filtered bucket is >0%.
	if bucketFilter != "" && strings.EqualFold(acct.Provider, "claude") {
		for _, b := range q.Buckets {
			idLow := strings.ToLower(strings.TrimSpace(b.ID))
			if (idLow == "5h" || idLow == "7d") && b.RemainingPct < rem {
				rem = b.RemainingPct
				limGrp = b.Group
				if limGrp == "" {
					limGrp = b.ID
				}
			}
		}
	}
	return rem, limGrp, true, ""
}

func displayAccount(rec store.AccountRecord) string {
	if a := strings.TrimSpace(rec.Alias); a != "" {
		return a
	}
	if e := strings.TrimSpace(rec.Email); e != "" {
		return e
	}
	return rec.ID
}

func payPerTokenLabel(rec store.AccountRecord) string {
	if rank.IsPayGoAccount(rec) {
		return "pay-as-you-go"
	}
	return "API-key"
}
