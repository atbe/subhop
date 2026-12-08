package cli

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/atbe/cliswap/internal/provider"
	"github.com/atbe/cliswap/internal/store"
)

func freshnessForProvider(provName string) time.Duration {
	if provName == "claude" {
		return provider.DefaultClaudeFreshness
	}
	return provider.DefaultAgyFreshness
}

// loadQuotas coordinates lease-based UsageCache reservations with unlocked FetchQuota calls.
func (a *App) loadQuotas(
	ctx context.Context,
	ps []provider.Provider,
	reg *store.Registry,
	liveByProv map[string]provider.LiveIdentity,
	refresh bool,
) (map[string]provider.QuotaSnapshot, []string) {
	quotas := make(map[string]provider.QuotaSnapshot)
	var warnings []string

	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		if len(accts) == 0 {
			continue
		}
		activeID := liveByProv[p.Name()].MatchedID
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}

		keys := make([]string, 0, len(accts))
		byKey := make(map[string]store.AccountRecord, len(accts))
		for _, acct := range accts {
			k := provider.CacheKey(acct.Provider, acct.ID)
			keys = append(keys, k)
			byKey[k] = acct
		}

		floor := freshnessForProvider(p.Name())
		if a.Cache == nil {
			for _, acct := range accts {
				if !refresh {
					continue
				}
				snap, err := p.FetchQuota(ctx, acct, acct.ID == activeID)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("%s/%s: %s", acct.Provider, acct.ID, ScrubError(err)))
					continue
				}
				quotas[provider.CacheKey(acct.Provider, acct.ID)] = snap
			}
			continue
		}

		if !refresh {
			for _, k := range keys {
				if snap, ok, err := a.Cache.Get(ctx, k); err == nil && ok && snap != nil {
					quotas[k] = *snap
				}
			}
			continue
		}

		toFetch, cached, lease, err := a.Cache.Reserve(ctx, keys, floor, true)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: reserve usage cache: %s", p.Name(), ScrubError(err)))
			continue
		}
		for k, snap := range cached {
			quotas[k] = snap
		}
		for _, k := range toFetch {
			acct := byKey[k]
			snap, fetchErr := p.FetchQuota(ctx, acct, acct.ID == activeID)
			if fetchErr != nil {
				msg := ScrubError(fetchErr)
				is429 := strings.Contains(msg, "429") || strings.Contains(strings.ToLower(msg), "rate limit")
				_ = a.Cache.RecordFailure(ctx, k, lease, msg, is429, 0)
				warnings = append(warnings, fmt.Sprintf("%s/%s: %s", acct.Provider, acct.ID, msg))
				if prev, ok := cached[k]; ok {
					prev.Stale = true
					prev.Error = msg
					quotas[k] = prev
				} else {
					quotas[k] = provider.QuotaSnapshot{
						Provider:  acct.Provider,
						AccountID: acct.ID,
						Source:    "error",
						Stale:     true,
						Error:     msg,
						FetchedAt: a.now(),
					}
				}
				continue
			}
			if snap.BindingRemPct == nil && len(snap.Buckets) > 0 {
				rem, grp := provider.ComputeBinding(snap.Buckets)
				snap.BindingRemPct = rem
				snap.LimitingGroup = grp
			}
			_ = a.Cache.RecordSuccess(ctx, k, lease, snap, floor)
			quotas[k] = snap
		}
	}
	return quotas, warnings
}

func (a *App) cmdUsage(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("usage")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy)")
	refresh := fs.Bool("refresh", false, "fetch fresh quota readings via provider API/CLI")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	ps, err := a.selectedProviders(*provFlag)
	if err != nil {
		return a.fail(g, 2, err)
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}

	liveByProv := make(map[string]provider.LiveIdentity, len(ps))
	var warnings []string
	for _, p := range ps {
		live, err := p.InspectLive(ctx, reg.AccountsForProvider(p.Name()))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: inspect live: %s", p.Name(), ScrubError(err)))
		} else {
			liveByProv[p.Name()] = live
		}
	}

	quotas, fetchWarnings := a.loadQuotas(ctx, ps, reg, liveByProv, *refresh)
	warnings = append(warnings, fetchWarnings...)

	type usageRow struct {
		Provider string                  `json:"provider"`
		Account  store.AccountRecord     `json:"account"`
		Active   bool                    `json:"active"`
		Quota    *provider.QuotaSnapshot `json:"quota,omitempty"`
	}
	var rows []usageRow
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		activeID := liveByProv[p.Name()].MatchedID
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}
		for _, acct := range accts {
			k := provider.CacheKey(acct.Provider, acct.ID)
			var qPtr *provider.QuotaSnapshot
			if q, ok := quotas[k]; ok {
				qCopy := q
				qPtr = &qCopy
			}
			rows = append(rows, usageRow{
				Provider: p.Name(),
				Account:  acct,
				Active:   activeID != "" && acct.ID == activeID,
				Quota:    qPtr,
			})
		}
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"usage":    rows,
			"warnings": warnings,
		})
	}
	if len(rows) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No saved accounts found.")
		return 0
	}

	pal := makePalette(a.useColor(g))
	now := a.now()
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ACTIVE\tPROVIDER\tACCOUNT\tHEADROOM\t5H LEFT\tWEEKLY LEFT\tSOURCE\tFRESHNESS")
	for _, r := range rows {
		mark := ""
		if r.Active {
			mark = "*"
		}
		name := accountDisplayName(r.Account.Alias, r.Account.Email, r.Account.ID)
		headroom := "-"
		fiveH := "-"
		wk := "-"
		src := "-"
		fresh := "uncached"
		if r.Quota != nil {
			if r.Quota.BindingRemPct != nil {
				headroom = RenderQuotaBar(*r.Quota.BindingRemPct, pal)
			}
			fiveH = formatBucketSummary(r.Quota, "5h", now)
			wk = formatBucketSummary(r.Quota, "weekly", now)
			src = r.Quota.Source
			switch {
			case r.Quota.BackoffUntil != nil && now.Before(*r.Quota.BackoffUntil):
				fresh = fmt.Sprintf("backoff (%s)", FormatCountdown(r.Quota.BackoffUntil, now))
			case r.Quota.Stale:
				fresh = "stale"
			case !r.Quota.FetchedAt.IsZero():
				age := now.Sub(r.Quota.FetchedAt).Round(time.Second)
				if age < 0 {
					age = 0
				}
				fresh = fmt.Sprintf("%s ago", age)
			}
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			mark, r.Provider, name, headroom, fiveH, wk, src, fresh)
	}
	_ = tw.Flush()
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}

func filterSnapshotByFamily(q provider.QuotaSnapshot, family string) provider.QuotaSnapshot {
	fam := strings.ToLower(strings.TrimSpace(family))
	if fam == "" {
		return q
	}
	filtered := make([]provider.Bucket, 0, len(q.Buckets))
	for _, b := range q.Buckets {
		idLow := strings.ToLower(b.ID)
		grpLow := strings.ToLower(b.Group)
		switch fam {
		case "gemini":
			if strings.HasPrefix(idLow, "gemini") || strings.Contains(grpLow, "gemini") {
				filtered = append(filtered, b)
			}
		case "3p":
			if strings.HasPrefix(idLow, "3p") || strings.Contains(grpLow, "claude") || strings.Contains(grpLow, "gpt") {
				filtered = append(filtered, b)
			}
		default:
			if strings.Contains(idLow, fam) || strings.Contains(grpLow, fam) {
				filtered = append(filtered, b)
			}
		}
	}
	q.Buckets = filtered
	rem, grp := provider.ComputeBinding(filtered)
	q.BindingRemPct = rem
	q.LimitingGroup = grp
	return q
}

func (a *App) cmdRotate(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("rotate")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to rotate (claude|agy)")
	familyFlag := fs.String("family", "", "optional quota bucket family filter (gemini|3p)")
	minRem := fs.Int("min-remaining", a.Settings.MinBackupQuota, "minimum remaining %% required on target account")
	threshold := fs.Int("threshold", a.Settings.RotateThreshold, "rotate when active account is at or below this remaining %%")
	force := fs.Bool("force", false, "rotate even if active account is above threshold")
	refresh := fs.Bool("refresh", false, "refresh quota readings before selecting rotation target")
	dryRun := fs.Bool("dry-run", false, "preview rotation without switching")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true, "family": true, "min-remaining": true, "threshold": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provName := strings.ToLower(strings.TrimSpace(*provFlag))
	if provName == "" && fs.NArg() > 0 && a.isProviderName(fs.Arg(0)) {
		provName = strings.ToLower(fs.Arg(0))
	}
	p, err := a.providerByName(provName)
	if err != nil {
		return a.fail(g, 2, err)
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	accts := reg.AccountsForProvider(p.Name())
	if len(accts) < 2 {
		return a.fail(g, 1, fmt.Errorf("at least 2 %s accounts are required to rotate (found %d)", p.Name(), len(accts)))
	}

	live, err := p.InspectLive(ctx, accts)
	if err != nil {
		return a.fail(g, 1, err)
	}
	activeID := live.MatchedID
	if activeID == "" {
		activeID = reg.Providers[p.Name()].ActiveID
	}

	rawQuotas, warnings := a.loadQuotas(ctx, []provider.Provider{p}, reg, map[string]provider.LiveIdentity{p.Name(): live}, *refresh)
	byAccountID := make(map[string]provider.QuotaSnapshot, len(accts))
	for _, acct := range accts {
		k := provider.CacheKey(p.Name(), acct.ID)
		if q, ok := rawQuotas[k]; ok {
			byAccountID[acct.ID] = filterSnapshotByFamily(q, *familyFlag)
		}
	}

	decision := provider.SelectRotationTarget(accts, byAccountID, activeID, *threshold, *minRem, *force)
	if !decision.ShouldSwitch {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{
				"ok":       true,
				"provider": p.Name(),
				"decision": decision,
				"switched": false,
				"warnings": warnings,
			})
		}
		if !g.Quiet {
			_, _ = fmt.Fprintf(a.Stdout, "No rotation needed for %s: %s\n", p.Name(), decision.Reason)
		}
		return 0
	}

	if *dryRun {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{
				"ok":       true,
				"dry_run":  true,
				"provider": p.Name(),
				"decision": decision,
				"switched": false,
				"warnings": warnings,
			})
		}
		_, _ = fmt.Fprintf(a.Stdout, "[dry-run] would rotate %s to %s (%s)\n", p.Name(), decision.TargetID, decision.Reason)
		return 0
	}

	res, err := p.Switch(ctx, decision.TargetID, provider.SwitchOptions{Target: "cli"})
	if err != nil {
		return a.fail(g, 1, err)
	}
	warnings = append(warnings, res.Warnings...)
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"provider": p.Name(),
			"decision": decision,
			"result":   res,
			"switched": res.Switched,
			"warnings": warnings,
		})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Rotated %s -> %s (%.0f%% remaining)\n", p.Name(), res.ToDesc, decision.TargetRem)
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}
