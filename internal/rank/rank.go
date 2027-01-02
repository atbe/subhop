package rank

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

// Strategy selects how eligible accounts are ordered.
type Strategy string

const (
	StrategyMostHeadroom        Strategy = "most-headroom"
	StrategyWeeklyFirst         Strategy = "weekly-first"
	Strategy5hFirst             Strategy = "5h-first"
	StrategyPriorityWeeklyFirst Strategy = "priority-weekly-first"

	DefaultMinPct = 5.0
)

// ParseStrategy validates and normalizes a strategy flag value.
func ParseStrategy(s string) (Strategy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(StrategyMostHeadroom):
		return StrategyMostHeadroom, nil
	case string(StrategyWeeklyFirst):
		return StrategyWeeklyFirst, nil
	case string(Strategy5hFirst):
		return Strategy5hFirst, nil
	case string(StrategyPriorityWeeklyFirst):
		return StrategyPriorityWeeklyFirst, nil
	default:
		return "", fmt.Errorf("unknown strategy %q (expected most-headroom, weekly-first, 5h-first, or priority-weekly-first)", s)
	}
}

// Options configures candidate filtering and ranking.
type Options struct {
	Strategy      Strategy
	Bucket        string
	MinPct        float64
	HasMin        bool // distinguishes explicit MinPct == 0 from unset default
	MinInclusive  bool // when true, requires remaining >= MinPct (used by rotate --min-remaining)
	IncludeAPIKey bool // when true, API-key accounts are eligible strictly as last-resort fallbacks
}

// Candidate captures the evaluation outcome for a single account.
type Candidate struct {
	Record         store.AccountRecord `json:"account"`
	Active         bool                `json:"active"`
	Eligible       bool                `json:"eligible"`
	Healthy        bool                `json:"healthy"` // true when fresh/no-error; false when stale-with-cached-buckets or ineligible
	APIKeyFallback bool                `json:"api_key_fallback,omitempty"`
	RemainingPct   *float64            `json:"remaining_pct,omitempty"`
	LimitingGroup  string              `json:"limiting_group,omitempty"`
	NextReset      *time.Time          `json:"next_reset,omitempty"`
	FiveHReset     *time.Time          `json:"five_h_reset,omitempty"`
	WeeklyReset    *time.Time          `json:"weekly_reset,omitempty"`
	SkipReason     string              `json:"skip_reason,omitempty"`
}

// IsAPIKeyAccount reports whether rec represents a pay-per-token account
// (such as a Claude/Codex API key or an Antigravity GCP Pay-As-You-Go profile)
// rather than a subscription/OAuth account with quota windows.
func IsAPIKeyAccount(rec store.AccountRecord) bool {
	auth := strings.ToLower(strings.TrimSpace(rec.AuthMethod))
	plan := strings.ToLower(strings.TrimSpace(rec.Plan))
	return auth == "api-key" || auth == "apikey" || plan == "api-key" || plan == "paygo" || plan == "gcp-paygo"
}

// IsPayGoAccount reports whether rec is a GCP Pay-As-You-Go pay-per-token profile.
func IsPayGoAccount(rec store.AccountRecord) bool {
	plan := strings.ToLower(strings.TrimSpace(rec.Plan))
	return plan == "paygo" || plan == "gcp-paygo"
}

func payPerTokenKind(rec store.AccountRecord) string {
	if IsPayGoAccount(rec) {
		return "pay-as-you-go"
	}
	return "api-key"
}

func payPerTokenTitle(rec store.AccountRecord) string {
	if IsPayGoAccount(rec) {
		return "pay-as-you-go"
	}
	return "API-key"
}

// Result is the deterministic output of SelectBest.
type Result struct {
	Provider    string      `json:"provider"`
	Strategy    Strategy    `json:"strategy"`
	Bucket      string      `json:"bucket,omitempty"`
	MinPct      float64     `json:"min_pct"`
	Found       bool        `json:"found"`
	AlreadyBest bool        `json:"already_best"`
	Best        *Candidate  `json:"best,omitempty"`
	Ranked      []Candidate `json:"ranked"`
	Reason      string      `json:"reason"`
}

// FilterBuckets returns buckets matching the canonical/substring bucket filter.
// An empty filter returns all buckets unchanged.
func FilterBuckets(buckets []provider.Bucket, filter string) []provider.Bucket {
	q := strings.ToLower(strings.TrimSpace(filter))
	if q == "" {
		return buckets
	}
	out := make([]provider.Bucket, 0, len(buckets))
	for _, b := range buckets {
		if bucketMatches(b, q) {
			out = append(out, b)
		}
	}
	return out
}

func bucketMatches(b provider.Bucket, q string) bool {
	idLow := strings.ToLower(strings.TrimSpace(b.ID))
	grpLow := strings.ToLower(strings.TrimSpace(b.Group))

	switch q {
	case "gemini":
		return strings.HasPrefix(idLow, "gemini") || strings.Contains(grpLow, "gemini")
	case "3p", "claude/gpt", "claude-gpt", "gpt":
		return strings.HasPrefix(idLow, "3p") ||
			strings.Contains(grpLow, "claude and gpt") ||
			strings.Contains(grpLow, "claude/gpt") ||
			strings.Contains(grpLow, "gpt")
	case "claude":
		return strings.Contains(idLow, "claude") || strings.Contains(grpLow, "claude")
	case "fable":
		return strings.Contains(idLow, "fable") || strings.Contains(grpLow, "fable")
	case "codex":
		return strings.Contains(idLow, "codex") || strings.Contains(grpLow, "codex")
	case "grok":
		return strings.Contains(idLow, "grok") || strings.Contains(grpLow, "grok")
	default:
		return strings.Contains(idLow, q) || strings.Contains(grpLow, q)
	}
}

// IsAuthError reports whether a quota error string indicates broken/expired authentication
// rather than transient rate limiting or network flakiness.
func IsAuthError(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	for _, needle := range []string{
		"401",
		"403",
		"unauthorized",
		"forbidden",
		"invalid_grant",
		"re-login",
		"re-auth",
		"expired",
		"no access token",
		"unauthenticated",
		"setup-token",
		"user:inference",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func effectiveMinPct(opts Options) float64 {
	minPct := opts.MinPct
	if !opts.HasMin && minPct == 0 {
		minPct = DefaultMinPct
	}
	if math.IsNaN(minPct) || minPct < 0 {
		return 0
	}
	if minPct > 100 {
		return 100
	}
	return minPct
}

// SelectBest ranks all accounts for a single provider and picks the best healthy
// candidate according to opts. It is pure and deterministic.
func SelectBest(
	provName string,
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	activeID string,
	opts Options,
) Result {
	strategy := opts.Strategy
	if strategy == "" {
		strategy = StrategyMostHeadroom
	}
	minPct := effectiveMinPct(opts)
	bucketFilter := strings.TrimSpace(opts.Bucket)

	res := Result{
		Provider: provName,
		Strategy: strategy,
		Bucket:   bucketFilter,
		MinPct:   minPct,
	}
	if len(accounts) == 0 {
		res.Reason = "no saved accounts"
		return res
	}

	cands := make([]Candidate, 0, len(accounts))
	for _, acct := range accounts {
		c := evaluateCandidate(acct, quotas, activeID, bucketFilter, minPct, opts.MinInclusive, opts.IncludeAPIKey)
		cands = append(cands, c)
	}

	// Sort deterministically: eligible before ineligible, OAuth before API-key fallback,
	// healthy before stale-errored, then strategy comparator, then deterministic tie-breakers
	// (headroom -> reset -> active -> email -> id).
	sort.Slice(cands, func(i, j int) bool {
		return candidateBefore(cands[i], cands[j], strategy)
	})
	res.Ranked = cands

	if len(cands) == 0 || !cands[0].Eligible {
		res.Reason = summarizeIneligible(cands, bucketFilter, minPct)
		return res
	}

	best := cands[0]
	res.Found = true
	res.Best = &best
	res.AlreadyBest = best.Active
	switch {
	case best.APIKeyFallback && best.Active:
		res.Reason = fmt.Sprintf("already on %s fallback account (%s)", payPerTokenTitle(best.Record), displayID(best.Record))
	case best.APIKeyFallback:
		res.Reason = fmt.Sprintf("selected %s fallback %s (no eligible OAuth accounts)", payPerTokenTitle(best.Record), displayID(best.Record))
	case best.Active && best.RemainingPct != nil:
		res.Reason = fmt.Sprintf("already on best account (%s, %.0f%% remaining)", displayID(best.Record), *best.RemainingPct)
	case best.RemainingPct != nil:
		res.Reason = fmt.Sprintf("selected %s (%.0f%% remaining via %s)", displayID(best.Record), *best.RemainingPct, strategy)
	default:
		res.Reason = fmt.Sprintf("selected %s", displayID(best.Record))
	}
	return res
}

func evaluateCandidate(
	acct store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	activeID string,
	bucketFilter string,
	minPct float64,
	minInclusive bool,
	includeAPIKey bool,
) Candidate {
	c := Candidate{
		Record: acct,
		Active: activeID != "" && acct.ID == activeID,
	}

	if acct.Disabled {
		c.SkipReason = "disabled"
		return c
	}
	if acct.Quarantined {
		c.SkipReason = "quarantined"
		return c
	}

	if IsAPIKeyAccount(acct) {
		if !includeAPIKey {
			c.SkipReason = fmt.Sprintf("%s account (opt-in required)", payPerTokenKind(acct))
			return c
		}
		if q, ok := quotas[acct.ID]; ok {
			if IsAuthError(q.Error) {
				c.SkipReason = "unauthenticated"
				return c
			}
			if IsPayGoAccount(acct) && strings.TrimSpace(q.Error) != "" {
				c.SkipReason = "quota error"
				return c
			}
		}
		c.Eligible = true
		c.Healthy = true
		c.APIKeyFallback = true
		return c
	}

	q, ok := quotas[acct.ID]
	if !ok {
		c.SkipReason = "no quota data"
		return c
	}
	if IsAuthError(q.Error) {
		c.SkipReason = "unauthenticated"
		return c
	}

	buckets := FilterBuckets(q.Buckets, bucketFilter)
	var (
		remPtr *float64
		limGrp string
	)
	if bucketFilter != "" {
		if len(buckets) == 0 {
			if q.Error != "" {
				c.SkipReason = "quota error"
			} else {
				c.SkipReason = fmt.Sprintf("no %q bucket data", bucketFilter)
			}
			return c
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
		if q.Error != "" {
			c.SkipReason = "quota error"
		} else {
			c.SkipReason = "no quota data"
		}
		return c
	}

	rem := *remPtr
	c.RemainingPct = &rem
	c.LimitingGroup = limGrp
	c.NextReset, c.FiveHReset, c.WeeklyReset = extractResets(buckets)

	belowMin := func(v float64) bool {
		if minInclusive {
			return v < minPct
		}
		return v <= minPct
	}

	// On Claude, account-wide 5h/7d buckets gate model-specific buckets (e.g. Fable/Opus/Sonnet):
	// an account with 0% on account-wide 5h cannot serve even if the model bucket is 80%.
	if bucketFilter != "" && strings.EqualFold(acct.Provider, "claude") {
		for _, b := range q.Buckets {
			idLow := strings.ToLower(strings.TrimSpace(b.ID))
			if (idLow == "5h" || idLow == "7d") && belowMin(b.RemainingPct) {
				c.SkipReason = fmt.Sprintf("account-wide %s limit exhausted (%.0f%% <= %.0f%%)", b.ID, b.RemainingPct, minPct)
				return c
			}
		}
	}

	if belowMin(rem) {
		if minInclusive {
			c.SkipReason = fmt.Sprintf("below minimum (%.0f%% < %.0f%%)", rem, minPct)
		} else {
			c.SkipReason = fmt.Sprintf("exhausted (%.0f%% <= %.0f%%)", rem, minPct)
		}
		return c
	}

	c.Eligible = true
	c.Healthy = !q.Stale && strings.TrimSpace(q.Error) == ""
	return c
}

func extractResets(buckets []provider.Bucket) (earliest, fiveH, weekly *time.Time) {
	for _, b := range buckets {
		if b.ResetsAt == nil || b.ResetsAt.IsZero() {
			continue
		}
		t := b.ResetsAt.UTC()
		if earliest == nil || t.Before(*earliest) {
			cp := t
			earliest = &cp
		}
		switch b.Window {
		case "5h":
			if fiveH == nil || t.Before(*fiveH) {
				cp := t
				fiveH = &cp
			}
		case "weekly":
			if weekly == nil || t.Before(*weekly) {
				cp := t
				weekly = &cp
			}
		}
	}
	return earliest, fiveH, weekly
}

func candidateBefore(a, b Candidate, strategy Strategy) bool {
	if a.Eligible != b.Eligible {
		return a.Eligible
	}
	if a.Eligible {
		// Subscription/OAuth accounts ALWAYS rank ahead of pay-per-token API-key fallbacks.
		if a.APIKeyFallback != b.APIKeyFallback {
			return !a.APIKeyFallback
		}
		if a.APIKeyFallback && b.APIKeyFallback {
			if a.Record.Priority != b.Record.Priority {
				return a.Record.Priority > b.Record.Priority
			}
			if a.Active != b.Active {
				return a.Active
			}
			return compareIdentity(a.Record, b.Record)
		}
		// Healthy (fresh, no error) always beats stale/errored cached fallback.
		if a.Healthy != b.Healthy {
			return a.Healthy
		}
		switch strategy {
		case StrategyWeeklyFirst:
			if cmp := compareResetAsc(a.WeeklyReset, b.WeeklyReset); cmp != 0 {
				return cmp < 0
			}
		case Strategy5hFirst:
			if cmp := compareResetAsc(a.FiveHReset, b.FiveHReset); cmp != 0 {
				return cmp < 0
			}
		case StrategyPriorityWeeklyFirst:
			if a.Record.Priority != b.Record.Priority {
				return a.Record.Priority > b.Record.Priority
			}
			if cmp := compareResetAsc(a.WeeklyReset, b.WeeklyReset); cmp != 0 {
				return cmp < 0
			}
		}
		// Tie-breaker 1: higher remaining headroom.
		if cmp := compareRemDesc(a.RemainingPct, b.RemainingPct); cmp != 0 {
			return cmp < 0
		}
		// Tie-breaker 2: earlier next reset.
		if cmp := compareResetAsc(a.NextReset, b.NextReset); cmp != 0 {
			return cmp < 0
		}
		// Tie-breaker 3: active account first (prevents churn on exact ties).
		if a.Active != b.Active {
			return a.Active
		}
		// Tie-breaker 4: email (case-insensitive, then exact), then ID.
		return compareIdentity(a.Record, b.Record)
	}

	// Ineligible candidates: order cleanly for display (with quota before without, then identity).
	if cmp := compareRemDesc(a.RemainingPct, b.RemainingPct); cmp != 0 {
		return cmp < 0
	}
	if a.Active != b.Active {
		return a.Active
	}
	return compareIdentity(a.Record, b.Record)
}

func compareRemDesc(a, b *float64) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	if *a > *b {
		return -1
	}
	if *a < *b {
		return 1
	}
	return 0
}

func compareResetAsc(a, b *time.Time) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	if a.Before(*b) {
		return -1
	}
	if b.Before(*a) {
		return 1
	}
	return 0
}

func compareIdentity(a, b store.AccountRecord) bool {
	ea := strings.ToLower(strings.TrimSpace(a.Email))
	eb := strings.ToLower(strings.TrimSpace(b.Email))
	if ea != eb {
		if ea == "" {
			return false
		}
		if eb == "" {
			return true
		}
		return ea < eb
	}
	if a.Email != b.Email {
		return a.Email < b.Email
	}
	return a.ID < b.ID
}

func displayID(rec store.AccountRecord) string {
	if strings.TrimSpace(rec.Alias) != "" {
		return strings.TrimSpace(rec.Alias)
	}
	if strings.TrimSpace(rec.Email) != "" {
		return strings.TrimSpace(rec.Email)
	}
	return rec.ID
}

func summarizeIneligible(cands []Candidate, bucketFilter string, minPct float64) string {
	if len(cands) == 0 {
		return "no saved accounts"
	}
	if bucketFilter != "" {
		return fmt.Sprintf("no eligible account above %.0f%% remaining for bucket %q", minPct, bucketFilter)
	}
	return fmt.Sprintf("no eligible account above %.0f%% remaining", minPct)
}

// SelectRotation evaluates whether the active account should rotate away and delegates
// backup candidate selection to SelectBest so rotate and best share one ranking engine.
func SelectRotation(
	provName string,
	accounts []store.AccountRecord,
	quotas map[string]provider.QuotaSnapshot,
	activeID string,
	thresholdPct, minBackupPct int,
	force bool,
	opts Options,
) provider.RotateDecision {
	decision := provider.RotateDecision{CurrentID: activeID}
	bucketFilter := strings.TrimSpace(opts.Bucket)

	// Evaluate the active account's filtered remaining quota to decide whether rotation is needed.
	if activeID != "" {
		for _, acct := range accounts {
			if acct.ID == activeID {
				if IsAPIKeyAccount(acct) {
					if !force {
						decision.Reason = fmt.Sprintf("active account is %s (pass --force to rotate away)", payPerTokenTitle(acct))
						return decision
					}
					break
				}
				activeCand := evaluateCandidate(acct, quotas, activeID, bucketFilter, 0, true, opts.IncludeAPIKey)
				if activeCand.RemainingPct != nil && activeCand.Healthy {
					decision.CurrentRem = *activeCand.RemainingPct
					if !force && *activeCand.RemainingPct > float64(thresholdPct) {
						decision.Reason = fmt.Sprintf("active account healthy (%.0f%% remaining > %d%% threshold)", *activeCand.RemainingPct, thresholdPct)
						return decision
					}
				}
				break
			}
		}
	}

	others := make([]store.AccountRecord, 0, len(accounts))
	for _, acct := range accounts {
		if acct.ID != activeID {
			others = append(others, acct)
		}
	}

	rankOpts := opts
	rankOpts.Bucket = bucketFilter
	rankOpts.MinPct = float64(minBackupPct)
	rankOpts.HasMin = true
	rankOpts.MinInclusive = true

	bestRes := SelectBest(provName, others, quotas, "", rankOpts)
	if !bestRes.Found || bestRes.Best == nil {
		decision.Reason = fmt.Sprintf("no eligible backup account with >= %d%% remaining quota", minBackupPct)
		return decision
	}
	if bestRes.Best.APIKeyFallback {
		decision.ShouldSwitch = true
		decision.TargetID = bestRes.Best.Record.ID
		decision.Reason = fmt.Sprintf("selected %s (%s fallback)", bestRes.Best.Record.ID, payPerTokenKind(bestRes.Best.Record))
		return decision
	}
	if bestRes.Best.RemainingPct == nil {
		decision.Reason = fmt.Sprintf("no eligible backup account with >= %d%% remaining quota", minBackupPct)
		return decision
	}

	decision.ShouldSwitch = true
	decision.TargetID = bestRes.Best.Record.ID
	decision.TargetRem = *bestRes.Best.RemainingPct
	decision.Reason = fmt.Sprintf("selected %s (%.0f%% remaining via %s)", bestRes.Best.Record.ID, *bestRes.Best.RemainingPct, bestRes.Strategy)
	return decision
}
