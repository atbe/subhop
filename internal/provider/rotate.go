package provider

import (
	"fmt"
	"sort"
	"time"

	"github.com/atbe/cliswap/internal/store"
)

// RotateDecision summarizes the result of evaluating accounts for quota rotation.
type RotateDecision struct {
	ShouldSwitch bool    `json:"should_switch"`
	CurrentID    string  `json:"current_id,omitempty"`
	CurrentRem   float64 `json:"current_remaining_pct,omitempty"`
	TargetID     string  `json:"target_id,omitempty"`
	TargetRem    float64 `json:"target_remaining_pct,omitempty"`
	Reason       string  `json:"reason"`
}

type candidate struct {
	acct      store.AccountRecord
	remPct    float64
	nextReset time.Time
	hasReset  bool
}

// SelectRotationTarget picks the best eligible account when the active account's
// binding remaining quota is at or below thresholdPct (or when force is true).
// Skips disabled, quarantined, stale/error-only, and below-minBackupPct accounts.
func SelectRotationTarget(
	accounts []store.AccountRecord,
	quotas map[string]QuotaSnapshot,
	activeID string,
	thresholdPct, minBackupPct int,
	force bool,
) RotateDecision {
	decision := RotateDecision{CurrentID: activeID}

	var activeRem *float64
	if activeID != "" {
		if q, ok := quotas[activeID]; ok && q.BindingRemPct != nil && !q.Stale {
			v := *q.BindingRemPct
			activeRem = &v
			decision.CurrentRem = v
		}
	}

	if !force && activeRem != nil && *activeRem > float64(thresholdPct) {
		decision.Reason = fmt.Sprintf("active account healthy (%.0f%% remaining > %d%% threshold)", *activeRem, thresholdPct)
		return decision
	}

	candidates := make([]candidate, 0, len(accounts))
	for _, acct := range accounts {
		if acct.ID == activeID || acct.Disabled || acct.Quarantined {
			continue
		}
		q, ok := quotas[acct.ID]
		if !ok || q.BindingRemPct == nil || q.Stale {
			continue
		}
		rem := *q.BindingRemPct
		if rem < float64(minBackupPct) {
			continue
		}
		var earliest time.Time
		hasReset := false
		for _, b := range q.Buckets {
			if b.ResetsAt != nil && !b.ResetsAt.IsZero() {
				if !hasReset || b.ResetsAt.Before(earliest) {
					earliest = *b.ResetsAt
					hasReset = true
				}
			}
		}
		candidates = append(candidates, candidate{
			acct:      acct,
			remPct:    rem,
			nextReset: earliest,
			hasReset:  hasReset,
		})
	}

	if len(candidates) == 0 {
		decision.Reason = fmt.Sprintf("no eligible backup account with >= %d%% remaining quota", minBackupPct)
		return decision
	}

	// Sort: highest remaining %, then lower priority number, then earlier reset, then ID.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].remPct != candidates[j].remPct {
			return candidates[i].remPct > candidates[j].remPct
		}
		if candidates[i].acct.Priority != candidates[j].acct.Priority {
			return candidates[i].acct.Priority < candidates[j].acct.Priority
		}
		if candidates[i].hasReset && candidates[j].hasReset && !candidates[i].nextReset.Equal(candidates[j].nextReset) {
			return candidates[i].nextReset.Before(candidates[j].nextReset)
		}
		return candidates[i].acct.ID < candidates[j].acct.ID
	})

	best := candidates[0]
	decision.ShouldSwitch = true
	decision.TargetID = best.acct.ID
	decision.TargetRem = best.remPct
	decision.Reason = fmt.Sprintf("selected %s (%.0f%% remaining)", best.acct.ID, best.remPct)
	return decision
}
