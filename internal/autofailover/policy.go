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
	CurrentStateSchema       = 1
	DefaultTriggerPct        = 1.0
	DefaultMinPct            = 5.0
	DefaultMinGainPct        = 5.0
	DefaultCooldown          = 5 * time.Minute
	DefaultRateWindow        = time.Hour
	DefaultMaxPerWindow      = 6
	DefaultInterval          = 60 * time.Second
	MinInterval              = 15 * time.Second
	MaxHistoryEntries        = 50
	PendingReloadTTL         = 2 * time.Hour
	MaxPendingReloadAttempts = 3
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

// ProviderState tracks durable per-provider anti-thrash state.
type ProviderState struct {
	LastSwitchAt   *time.Time      `json:"last_switch_at,omitempty"`
	LastFromID     string          `json:"last_from_id,omitempty"`
	LastFromDesc   string          `json:"last_from_desc,omitempty"`
	LastToID       string          `json:"last_to_id,omitempty"`
	LastToDesc     string          `json:"last_to_desc,omitempty"`
	RecentSwitchAt []time.Time     `json:"recent_switch_at,omitempty"`
	PendingReloads []PendingReload `json:"pending_reloads,omitempty"`
}

// Event records a completed auto-failover switch for auditability (zero secrets).
type Event struct {
	At       time.Time `json:"at"`
	Provider string    `json:"provider"`
	FromID   string    `json:"from_id"`
	FromDesc string    `json:"from_desc,omitempty"`
	ToID     string    `json:"to_id"`
	ToDesc   string    `json:"to_desc,omitempty"`
	FromPct  float64   `json:"from_pct"`
	ToPct    float64   `json:"to_pct"`
	Strategy string    `json:"strategy"`
	Bucket   string    `json:"bucket,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Reloaded int       `json:"reloaded,omitempty"`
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
	LimitingGroup     string        `json:"limiting_group,omitempty"`
	TargetID          string        `json:"target_id,omitempty"`
	TargetDesc        string        `json:"target_desc,omitempty"`
	TargetPct         *float64      `json:"target_pct,omitempty"`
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

	activePct, limGrp, avail, availReason := activeEffectiveRemaining(activeRec, quotas, pol.Bucket)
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
	if effectiveFloor > 100 {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = fmt.Sprintf("no candidate can meet required floor (%.0f%%)", effectiveFloor)
		return dec
	}

	bestRes := rank.SelectBest(provName, others, quotas, "", rank.Options{
		Strategy:     pol.Strategy,
		Bucket:       pol.Bucket,
		MinPct:       effectiveFloor,
		HasMin:       true,
		MinInclusive: true,
	})
	if !bestRes.Found || bestRes.Best == nil || bestRes.Best.RemainingPct == nil {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = fmt.Sprintf("no eligible backup account with >= %.0f%% remaining (%s)", effectiveFloor, bestRes.Reason)
		return dec
	}

	target := bestRes.Best
	if target.Record.ID == dec.ActiveID {
		dec.Action = ActionHoldNoCandidate
		dec.Reason = "best candidate matches active account"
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
		At:       ts,
		Provider: dec.Provider,
		FromID:   dec.ActiveID,
		FromDesc: dec.ActiveDesc,
		ToID:     dec.TargetID,
		ToDesc:   dec.TargetDesc,
		FromPct:  fromPct,
		ToPct:    toPct,
		Strategy: string(dec.Strategy),
		Bucket:   dec.Bucket,
		Reason:   dec.Reason,
		Reloaded: reloaded,
	})
	if len(st.History) > MaxHistoryEntries {
		st.History = st.History[len(st.History)-MaxHistoryEntries:]
	}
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
