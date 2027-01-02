package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

const (
	autoFetchTimeout     = 5 * time.Second
	autoTickFetchTimeout = 15 * time.Second
	forceRefreshTimeout  = 15 * time.Second
	maxQuotaFetchWorkers = 4
)

// claudeFetchStagger spaces consecutive live Claude usage requests from the same
// IP to avoid burst-triggered HTTP 429s when multiple Claude accounts are saved.
var claudeFetchStagger = 300 * time.Millisecond

func (a *App) freshnessForProvider(provName string) time.Duration {
	base := freshnessForProvider(provName)
	if a != nil && a.Settings.UsageFreshnessSec > 0 {
		custom := time.Duration(a.Settings.UsageFreshnessSec) * time.Second
		if custom > base {
			return custom
		}
	}
	return base
}

func freshnessForProvider(provName string) time.Duration {
	switch provName {
	case "claude":
		return provider.DefaultClaudeFreshness
	case "codex":
		return provider.DefaultCodexFreshness
	case "grok":
		return provider.DefaultGrokFreshness
	default:
		return provider.DefaultAgyFreshness
	}
}

type quotaFetchOptions struct {
	AutoFetch    bool
	AutoTick     bool
	ForceRefresh bool
	ShowProgress bool
}

type quotaFetchTask struct {
	prov     provider.Provider
	acct     store.AccountRecord
	key      string
	isActive bool
	floor    time.Duration
}

// loadQuotas coordinates concurrent, bounded-timeout quota fetching across providers
// while honoring UsageCache leases, freshness floors, and rate-limit backoff.
func (a *App) loadQuotas(
	ctx context.Context,
	ps []provider.Provider,
	reg *store.Registry,
	liveByProv map[string]provider.LiveIdentity,
	opts quotaFetchOptions,
) (map[string]provider.QuotaSnapshot, []string) {
	quotas := make(map[string]provider.QuotaSnapshot)
	var warnings []string

	var tasks []quotaFetchTask
	needsProgress := false

	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		if len(accts) == 0 {
			continue
		}
		activeID := liveByProv[p.Name()].MatchedID
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}
		floor := a.freshnessForProvider(p.Name())
		keys := make([]string, 0, len(accts))
		for _, acct := range accts {
			k := provider.CacheKey(acct.Provider, acct.ID)
			keys = append(keys, k)
			tasks = append(tasks, quotaFetchTask{
				prov:     p,
				acct:     acct,
				key:      k,
				isActive: acct.ID == activeID,
				floor:    floor,
			})
		}
		if opts.AutoFetch || opts.ForceRefresh {
			if a.Cache == nil {
				needsProgress = true
			} else if nf, err := a.Cache.NeedsFetch(ctx, keys, floor, opts.ForceRefresh); err == nil && nf {
				needsProgress = true
			}
		}
	}

	if len(tasks) == 0 {
		return quotas, warnings
	}

	// Cache-only mode: read UsageCache without issuing provider calls.
	if !opts.AutoFetch && !opts.ForceRefresh {
		if a.Cache != nil {
			for _, t := range tasks {
				if snap, ok, err := a.Cache.Get(ctx, t.key); err == nil && ok && snap != nil {
					snapCopy := *snap
					sanitizePayGoQuota(t.acct, &snapCopy)
					quotas[t.key] = snapCopy
				} else if entry, ok, perr := a.Cache.Peek(ctx, t.key); perr == nil && ok && entry.LastError != "" {
					quotas[t.key] = provider.QuotaSnapshot{
						Provider:     t.acct.Provider,
						AccountID:    t.acct.ID,
						Plan:         t.acct.Plan,
						Source:       "cache",
						Stale:        true,
						Error:        entry.LastError,
						BackoffUntil: entry.BackoffUntil,
					}
				}
			}
		}
		return quotas, warnings
	}

	showIndicator := opts.ShowProgress && needsProgress && a.stderrIsTTY()
	if showIndicator {
		_, _ = fmt.Fprint(a.Stderr, "Fetching live quotas...")
		defer func() {
			_, _ = fmt.Fprint(a.Stderr, "\r\x1b[K")
		}()
	}

	timeout := autoFetchTimeout
	if opts.ForceRefresh {
		timeout = forceRefreshTimeout
	} else if opts.AutoTick {
		timeout = autoTickFetchTimeout
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, maxQuotaFetchWorkers)
	)

	launchTask := func(t quotaFetchTask) {
		wg.Add(1)
		sem <- struct{}{}
		go func(task quotaFetchTask) {
			defer wg.Done()
			defer func() { <-sem }()

			snap, warn := a.fetchSingleQuota(fetchCtx, task, opts.ForceRefresh)
			mu.Lock()
			if snap != nil {
				quotas[task.key] = *snap
			}
			if warn != "" {
				warnings = append(warnings, warn)
			}
			mu.Unlock()
		}(t)
	}

	var (
		activeImmediate   []quotaFetchTask
		inactiveImmediate []quotaFetchTask
		activeStaggered   []quotaFetchTask
		inactiveStaggered []quotaFetchTask
	)
	for _, task := range tasks {
		if task.prov.Name() == "claude" || task.prov.Name() == "codex" || task.prov.Name() == "grok" {
			if task.isActive {
				activeStaggered = append(activeStaggered, task)
			} else {
				inactiveStaggered = append(inactiveStaggered, task)
			}
			continue
		}
		if task.isActive {
			activeImmediate = append(activeImmediate, task)
		} else {
			inactiveImmediate = append(inactiveImmediate, task)
		}
	}
	// Prioritize active accounts ahead of inactive accounts so an active account
	// never queues behind inactive accounts and gets starved by fetch timeout.
	for _, task := range activeImmediate {
		launchTask(task)
	}
	for _, task := range inactiveImmediate {
		launchTask(task)
	}

	staggeredTasks := make([]quotaFetchTask, 0, len(activeStaggered)+len(inactiveStaggered))
	staggeredTasks = append(staggeredTasks, activeStaggered...)
	staggeredTasks = append(staggeredTasks, inactiveStaggered...)

	// Stagger consecutive Claude and Codex usage requests per provider so multi-account
	// setups never burst usage endpoints from one IP in the same millisecond.
	staggeredLiveByProv := make(map[string]int, 2)
	for _, task := range staggeredTasks {
		willFetch := true
		if a.Cache != nil {
			if nf, err := a.Cache.NeedsFetch(fetchCtx, []string{task.key}, task.floor, opts.ForceRefresh); err == nil {
				willFetch = nf
			}
		}
		if willFetch && staggeredLiveByProv[task.prov.Name()] > 0 && claudeFetchStagger > 0 {
			timer := time.NewTimer(claudeFetchStagger)
			select {
			case <-fetchCtx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
		if willFetch {
			staggeredLiveByProv[task.prov.Name()]++
		}
		launchTask(task)
	}
	wg.Wait()
	return quotas, warnings
}

func (a *App) fetchSingleQuota(ctx context.Context, t quotaFetchTask, force bool) (*provider.QuotaSnapshot, string) {
	// Providers implementing ForceQuotaFetcher own their UsageCache leases directly.
	if fq, ok := t.prov.(provider.ForceQuotaFetcher); ok {
		snap, err := fq.FetchQuotaWithForce(ctx, t.acct, t.isActive, force)
		if err != nil {
			msg := ScrubError(err)
			if snap.Provider == "" {
				snap.Provider = t.acct.Provider
			}
			if snap.AccountID == "" {
				snap.AccountID = t.acct.ID
			}
			if snap.Error == "" {
				snap.Error = msg
			}
			snap.Stale = true
			sanitizePayGoQuota(t.acct, &snap)
			return &snap, fmt.Sprintf("%s/%s: %s", t.acct.Provider, t.acct.ID, msg)
		}
		sanitizePayGoQuota(t.acct, &snap)
		if snap.BindingRemPct == nil && len(snap.Buckets) > 0 {
			rem, grp := provider.ComputeBinding(snap.Buckets)
			snap.BindingRemPct = rem
			snap.LimitingGroup = grp
		}
		return &snap, ""
	}

	// Fallback for providers without built-in UsageCache management (e.g. test doubles).
	if a.Cache == nil {
		snap, err := t.prov.FetchQuota(ctx, t.acct, t.isActive)
		if err != nil {
			msg := ScrubError(err)
			return &provider.QuotaSnapshot{
				Provider:  t.acct.Provider,
				AccountID: t.acct.ID,
				Plan:      t.acct.Plan,
				Source:    "error",
				Stale:     true,
				Error:     msg,
				FetchedAt: a.now(),
			}, fmt.Sprintf("%s/%s: %s", t.acct.Provider, t.acct.ID, msg)
		}
		if snap.BindingRemPct == nil && len(snap.Buckets) > 0 {
			rem, grp := provider.ComputeBinding(snap.Buckets)
			snap.BindingRemPct = rem
			snap.LimitingGroup = grp
		}
		return &snap, ""
	}

	toFetch, cached, lease, err := a.Cache.Reserve(ctx, []string{t.key}, t.floor, force)
	if err != nil {
		return nil, fmt.Sprintf("%s: reserve usage cache: %s", t.acct.Provider, ScrubError(err))
	}
	if len(toFetch) == 0 {
		if snap, ok := cached[t.key]; ok {
			snap.Source = "cache"
			sanitizePayGoQuota(t.acct, &snap)
			return &snap, ""
		}
		if entry, ok, perr := a.Cache.Peek(ctx, t.key); perr == nil && ok {
			return &provider.QuotaSnapshot{
				Provider:     t.acct.Provider,
				AccountID:    t.acct.ID,
				Plan:         t.acct.Plan,
				Source:       "cache",
				Stale:        true,
				Error:        entry.LastError,
				BackoffUntil: entry.BackoffUntil,
			}, ""
		}
		return nil, ""
	}

	snap, fetchErr := t.prov.FetchQuota(ctx, t.acct, t.isActive)
	cacheCtx, cacheCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cacheCancel()
	if fetchErr != nil {
		msg := ScrubError(fetchErr)
		if errors.Is(ctx.Err(), context.Canceled) {
			_ = a.Cache.ReleaseLease(cacheCtx, t.key, lease)
		} else {
			is429 := strings.Contains(msg, "429") || strings.Contains(strings.ToLower(msg), "rate limit")
			_ = a.Cache.RecordFailure(cacheCtx, t.key, lease, msg, is429, 0)
		}
		var backoff *time.Time
		if entry, ok, perr := a.Cache.Peek(cacheCtx, t.key); perr == nil && ok {
			backoff = entry.BackoffUntil
		}
		if prev, ok := cached[t.key]; ok {
			prev.Stale = true
			prev.Error = msg
			prev.BackoffUntil = backoff
			sanitizePayGoQuota(t.acct, &prev)
			return &prev, fmt.Sprintf("%s/%s: %s", t.acct.Provider, t.acct.ID, msg)
		}
		return &provider.QuotaSnapshot{
			Provider:     t.acct.Provider,
			AccountID:    t.acct.ID,
			Plan:         t.acct.Plan,
			Source:       "error",
			Stale:        true,
			Error:        msg,
			BackoffUntil: backoff,
			FetchedAt:    a.now(),
		}, fmt.Sprintf("%s/%s: %s", t.acct.Provider, t.acct.ID, msg)
	}
	sanitizePayGoQuota(t.acct, &snap)
	if snap.BindingRemPct == nil && len(snap.Buckets) > 0 {
		rem, grp := provider.ComputeBinding(snap.Buckets)
		snap.BindingRemPct = rem
		snap.LimitingGroup = grp
	}
	_ = a.Cache.RecordSuccess(cacheCtx, t.key, lease, snap, t.floor)
	return &snap, ""
}

func (a *App) cmdUsage(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("usage")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy|codex|grok)")
	refresh := fs.Bool("refresh", false, "bypass cache freshness floor and fetch live quota")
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
	reg = a.autoAdoptLiveProviders(ctx, reg, ps)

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

	quotas, fetchWarnings := a.loadQuotas(ctx, ps, reg, liveByProv, quotaFetchOptions{
		AutoFetch:    true,
		ForceRefresh: *refresh,
		ShowProgress: !g.JSON && !g.Quiet,
	})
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
				if strings.TrimSpace(acct.Plan) == "" && strings.TrimSpace(qCopy.Plan) != "" {
					acct.Plan = strings.TrimSpace(qCopy.Plan)
				}
				sanitizePayGoQuota(acct, &qCopy)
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
	_, _ = fmt.Fprintf(a.Stdout, "%sQUOTA HEADROOM%s\n", pal.bold, pal.reset)
	for i, r := range rows {
		if i > 0 {
			_, _ = fmt.Fprintln(a.Stdout)
		}
		activeBadge := " "
		if r.Active {
			activeBadge = pal.green + "●" + pal.reset
		}
		name := accountDisplayName(r.Account.Alias, r.Account.Email, r.Account.ID)
		planBadge := RenderPlanBadge(r.Account.Plan, r.Account.AuthMethod, pal)
		meta := ""
		if r.Quota != nil && !r.Quota.FetchedAt.IsZero() && len(r.Quota.Buckets) > 0 {
			meta = fmt.Sprintf(" %s(%s, %s)%s", pal.dim, r.Quota.Source, FormatAge(r.Quota.FetchedAt, now), pal.reset)
		}
		line := fmt.Sprintf("%s %s  %s%s%s", activeBadge, RenderProviderTag(r.Provider, pal), pal.bold, name, pal.reset)
		if planBadge != "" {
			line += " " + planBadge
		}
		if r.Active {
			line += " " + pal.green + "active" + pal.reset
		}
		line += meta
		_, _ = fmt.Fprintln(a.Stdout, line)
		for _, ql := range RenderQuotaLines(r.Provider, r.Quota, pal, now, "  ") {
			_, _ = fmt.Fprintln(a.Stdout, ql)
		}
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}

func (a *App) cmdRotate(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("rotate")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to rotate (claude|agy|codex|grok)")
	familyFlag := fs.String("family", "", "optional quota bucket family filter (gemini|3p|claude|fable|codex|grok)")
	bucketFlag := fs.String("bucket", "", "optional quota bucket filter (alias for --family)")
	strategyFlag := fs.String("strategy", string(a.defaultRankStrategy()), "ranking strategy (most-headroom|weekly-first|5h-first|priority-weekly-first)")
	minRem := fs.Int("min-remaining", a.Settings.MinBackupQuota, "minimum remaining %% required on target account")
	threshold := fs.Int("threshold", a.Settings.RotateThreshold, "rotate when active account is at or below this remaining %%")
	force := fs.Bool("force", false, "rotate even if active account is above threshold")
	refresh := fs.Bool("refresh", false, "refresh quota readings before selecting rotation target")
	dryRun := fs.Bool("dry-run", false, "preview rotation without switching")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true, "family": true, "bucket": true, "strategy": true, "min-remaining": true, "threshold": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	strategy, err := rank.ParseStrategy(*strategyFlag)
	if err != nil {
		return a.fail(g, 2, err)
	}
	bucket := strings.TrimSpace(*bucketFlag)
	if fam := strings.TrimSpace(*familyFlag); fam != "" {
		if bucket != "" && !strings.EqualFold(bucket, fam) {
			return a.fail(g, 2, fmt.Errorf("conflicting --family %q and --bucket %q", fam, bucket))
		}
		bucket = fam
	}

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
	if !*dryRun {
		reg = a.autoAdoptLiveProviders(ctx, reg, []provider.Provider{p})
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

	rawQuotas, warnings := a.loadQuotas(ctx, []provider.Provider{p}, reg, map[string]provider.LiveIdentity{p.Name(): live}, quotaFetchOptions{
		AutoFetch:    true,
		ForceRefresh: *refresh,
		ShowProgress: !g.JSON && !g.Quiet,
	})
	byAccountID := make(map[string]provider.QuotaSnapshot, len(accts))
	for i, acct := range accts {
		k := provider.CacheKey(p.Name(), acct.ID)
		if q, ok := rawQuotas[k]; ok {
			byAccountID[acct.ID] = q
			if strings.TrimSpace(acct.Plan) == "" && strings.TrimSpace(q.Plan) != "" {
				accts[i].Plan = strings.TrimSpace(q.Plan)
			}
		}
	}

	decision := rank.SelectRotation(p.Name(), accts, byAccountID, activeID, *threshold, *minRem, *force, rank.Options{
		Strategy: strategy,
		Bucket:   bucket,
	})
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

	res, err := p.Switch(ctx, decision.TargetID, provider.SwitchOptions{Target: "cli", SkipDisabled: true})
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
