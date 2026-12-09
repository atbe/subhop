package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

type bestCommandOptions struct {
	Provider   string
	Strategy   string
	Bucket     string
	MinPct     float64
	HasMinPct  bool
	DryRun     bool
	SwitchOpts provider.SwitchOptions
	ReloadReq  *reloadRequest
}

func (a *App) defaultRankStrategy() rank.Strategy {
	if a != nil && strings.TrimSpace(a.Settings.DefaultStrategy) != "" {
		if st, err := rank.ParseStrategy(a.Settings.DefaultStrategy); err == nil {
			return st
		}
	}
	return rank.StrategyMostHeadroom
}

func (a *App) cmdBest(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("best")
	provFlag := fs.String("provider", "", "target provider (claude|agy|codex)")
	strategyFlag := fs.String("strategy", string(a.defaultRankStrategy()), "ranking strategy (most-headroom|weekly-first|5h-first)")
	bucketFlag := fs.String("bucket", "", "optional quota bucket filter (gemini|claude|fable|claude/gpt|codex)")
	minPctFlag := fs.Float64("min-pct", rank.DefaultMinPct, "skip accounts at or below this remaining %%")
	dryRun := fs.Bool("dry-run", false, "preview ranked best account without switching")
	force := fs.Bool("force", false, "quarantine corrupt/foreign live credentials and (with --reload) interrupt busy panes")
	syncDesktop := fs.Bool("sync-desktop", false, "sync Antigravity Desktop profile in addition to CLI")
	closeDesktop := fs.Bool("close-desktop", false, "stop running Antigravity Desktop before switching")
	relaunch := fs.Bool("relaunch", false, "relaunch Antigravity Desktop after switching")
	reloadFlag := fs.Bool("reload", false, "after switching agy, reload live multiplexer panes with exact conversation resume")
	muxFlag := fs.String("mux", "auto", "multiplexer backend for --reload (auto|rex|tmux)")
	sessionFlag := fs.String("session", "", "restrict --reload to a specific multiplexer session")
	var paneFlags stringSliceFlag
	fs.Var(&paneFlags, "pane", "restrict --reload to specific pane/block ID (repeatable)")
	fs.Var(&paneFlags, "block", "alias for --pane when using --reload (repeatable)")
	allFlag := fs.Bool("all", false, "with --reload, also interrupt and reload busy panes")
	includeSelf := fs.Bool("include-self", false, "with --reload, include caller's own block/pane if running agy")
	promptFlag := fs.String("prompt", mux.DefaultContinuationPrompt, "continuation prompt sent after --reload resume")
	noPrompt := fs.Bool("no-prompt", false, "skip sending continuation prompt after --reload resume")
	timeoutFlag := fs.Duration("timeout", 0, "per-pane timeout override for --reload")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")

	valueFlags := map[string]bool{
		"provider": true,
		"strategy": true,
		"bucket":   true,
		"min-pct":  true,
		"mux":      true,
		"session":  true,
		"pane":     true,
		"block":    true,
		"prompt":   true,
		"timeout":  true,
	}
	if err := fs.Parse(reorderFlags(args, valueFlags)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	hasMin := flagWasSet(fs, "min-pct")
	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	switch len(pos) {
	case 0:
	case 1:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra positional argument when --provider is already set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q (available: %s)", pos[0], strings.Join(a.Registry.Names(), ", ")))
		}
		provFilter = strings.ToLower(pos[0])
	default:
		return a.fail(g, 2, errors.New("usage: subhop best [provider] [--strategy ...] [--bucket ...] [--min-pct ...] [--dry-run] [--reload]"))
	}

	swOpts := provider.SwitchOptions{
		Force:        *force,
		CloseDesktop: *closeDesktop,
		Relaunch:     *relaunch,
		DryRun:       *dryRun,
		Target:       a.defaultSwitchTarget(),
	}
	if *syncDesktop {
		swOpts.Target = "all"
	}
	var reloadReq *reloadRequest
	if *reloadFlag {
		reloadReq = &reloadRequest{
			MuxKind:     *muxFlag,
			Session:     *sessionFlag,
			PaneIDs:     paneFlags,
			Force:       *force || *allFlag,
			IncludeSelf: *includeSelf,
			Prompt:      *promptFlag,
			NoPrompt:    *noPrompt,
			DryRun:      *dryRun,
			Timeout:     *timeoutFlag,
		}
	}

	return a.executeBest(ctx, g, bestCommandOptions{
		Provider:   provFilter,
		Strategy:   *strategyFlag,
		Bucket:     *bucketFlag,
		MinPct:     *minPctFlag,
		HasMinPct:  hasMin,
		DryRun:     *dryRun,
		SwitchOpts: swOpts,
		ReloadReq:  reloadReq,
	})
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func (a *App) executeBest(ctx context.Context, g GlobalFlags, opts bestCommandOptions) int {
	strategy, err := rank.ParseStrategy(opts.Strategy)
	if err != nil {
		return a.fail(g, 2, err)
	}
	if opts.MinPct < 0 || opts.MinPct > 100 {
		return a.fail(g, 2, fmt.Errorf("--min-pct must be between 0 and 100 (got %v)", opts.MinPct))
	}

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}

	targetProviders, err := a.resolveBestProviders(reg, opts.Provider, opts.DryRun)
	if err != nil {
		return a.fail(g, 2, err)
	}

	// Strictly reuse UsageCache + stagger + 429 backoff (ForceRefresh is always false).
	slots, liveByProv, warnings := a.buildSlotsWithOptions(ctx, reg, targetProviders, true, quotaFetchOptions{
		AutoFetch:    true,
		ForceRefresh: false,
		ShowProgress: !g.JSON && !g.Quiet,
	})

	rankOpts := rank.Options{
		Strategy: strategy,
		Bucket:   strings.TrimSpace(opts.Bucket),
		MinPct:   opts.MinPct,
		HasMin:   opts.HasMinPct,
	}

	results := make([]rank.Result, 0, len(targetProviders))
	for _, p := range targetProviders {
		results = append(results, a.rankProviderSlots(p.Name(), reg, slots, liveByProv, rankOpts))
	}

	if opts.DryRun {
		return a.outputBestDryRun(g, rankOpts, results, warnings)
	}

	res := results[0]
	if !res.Found || res.Best == nil {
		return a.fail(g, 1, fmt.Errorf("%s: %s", res.Provider, res.Reason))
	}

	if res.AlreadyBest {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{
				"ok":           true,
				"provider":     res.Provider,
				"strategy":     res.Strategy,
				"bucket":       res.Bucket,
				"min_pct":      res.MinPct,
				"already_best": true,
				"switched":     false,
				"best":         res.Best,
				"ranked":       res.Ranked,
				"reason":       res.Reason,
				"warnings":     warnings,
			})
		}
		if !g.Quiet {
			name := accountDisplayName(res.Best.Record.Alias, res.Best.Record.Email, res.Best.Record.ID)
			_, _ = fmt.Fprintf(a.Stdout, "%s already on best account: %s (%.0f%% remaining)\n", res.Provider, name, *res.Best.RemainingPct)
		}
		return 0
	}

	p, err := a.providerByName(res.Provider)
	if err != nil {
		return a.fail(g, 1, err)
	}
	swRes, err := p.Switch(ctx, res.Best.Record.ID, opts.SwitchOpts)
	if err != nil {
		return a.fail(g, 1, err)
	}
	warnings = append(warnings, swRes.Warnings...)

	reloadReq := opts.ReloadReq
	if reloadReq == nil && (res.Provider == "agy" || res.Provider == "codex") && a.Settings.AutoReload && (swRes.Switched || opts.SwitchOpts.Force) {
		reloadReq = &reloadRequest{
			Provider: res.Provider,
			MuxKind:  "auto",
			Prompt:   mux.DefaultContinuationPrompt,
		}
	}

	var (
		reloadOut    *reloadOutcome
		reloadFailed bool
	)
	if reloadReq != nil {
		req := *reloadReq
		req.Provider = res.Provider
		req.DryRun = false
		out, rerr := a.executeReload(ctx, req)
		if rerr != nil {
			if g.JSON {
				_ = writeJSON(a.Stdout, map[string]any{
					"ok":           false,
					"provider":     res.Provider,
					"strategy":     res.Strategy,
					"bucket":       res.Bucket,
					"min_pct":      res.MinPct,
					"already_best": false,
					"best":         res.Best,
					"ranked":       res.Ranked,
					"result":       swRes,
					"reload_error": ScrubError(rerr),
					"warnings":     warnings,
				})
				return 1
			}
			a.printSwitchResultText(g, res.Best.Record, swRes, opts.SwitchOpts, true)
			_, _ = fmt.Fprintf(a.Stderr, "error: reload failed after switch: %s\n", ScrubError(rerr))
			return 1
		}
		reloadOut = &out
		if out.Report != nil && out.Report.Summary.Failed > 0 {
			reloadFailed = true
		}
	}

	if g.JSON {
		payload := map[string]any{
			"ok":           !reloadFailed,
			"provider":     res.Provider,
			"strategy":     res.Strategy,
			"bucket":       res.Bucket,
			"min_pct":      res.MinPct,
			"already_best": false,
			"switched":     swRes.Switched,
			"best":         res.Best,
			"ranked":       res.Ranked,
			"result":       swRes,
			"warnings":     warnings,
		}
		if reloadOut != nil {
			payload["reload"] = reloadOut
		}
		code := writeJSON(a.Stdout, payload)
		if code != 0 {
			return code
		}
		if reloadFailed {
			return 1
		}
		return 0
	}

	a.printSwitchResultText(g, res.Best.Record, swRes, opts.SwitchOpts, reloadOut != nil)
	if !g.Quiet && res.Best.RemainingPct != nil {
		_, _ = fmt.Fprintf(a.Stdout, "Selected via %s (%.0f%% remaining)\n", res.Strategy, *res.Best.RemainingPct)
	}
	if reloadOut != nil {
		if reloadOut.Skipped {
			if !g.Quiet {
				_, _ = fmt.Fprintln(a.Stdout, reloadOut.Note)
			}
		} else {
			a.printReloadReport(g, reloadOut.Report)
		}
	}
	if reloadFailed {
		return 1
	}
	return 0
}

func (a *App) resolveBestProviders(reg *store.Registry, provFilter string, dryRun bool) ([]provider.Provider, error) {
	if provFilter != "" {
		p, err := a.providerByName(provFilter)
		if err != nil {
			return nil, err
		}
		return []provider.Provider{p}, nil
	}
	if a.Registry == nil {
		return nil, errors.New("no providers configured")
	}

	var withAccounts []provider.Provider
	for _, p := range a.Registry.All() {
		if len(reg.AccountsForProvider(p.Name())) > 0 {
			withAccounts = append(withAccounts, p)
		}
	}
	if len(withAccounts) == 0 {
		return nil, errors.New("no saved accounts found (run 'subhop init' or 'subhop add')")
	}
	if dryRun {
		return withAccounts, nil
	}
	if len(withAccounts) == 1 {
		return withAccounts, nil
	}
	if def := strings.ToLower(strings.TrimSpace(a.Settings.DefaultProvider)); def != "" {
		for _, p := range withAccounts {
			if p.Name() == def {
				return []provider.Provider{p}, nil
			}
		}
	}

	hints := make([]string, 0, len(withAccounts))
	for _, p := range withAccounts {
		hints = append(hints, fmt.Sprintf("subhop best %s", p.Name()))
	}
	return nil, fmt.Errorf("multiple providers have accounts; specify provider: %s", strings.Join(hints, " or "))
}

func (a *App) rankProviderSlots(
	provName string,
	reg *store.Registry,
	slots []provider.Slot,
	liveByProv map[string]provider.LiveIdentity,
	opts rank.Options,
) rank.Result {
	accts := reg.AccountsForProvider(provName)
	// Require a clean, verified live credential match for AlreadyBest so native logouts,
	// wiped credentials, unmanaged logins, or keyring/file drift are never skipped as no-ops.
	live := liveByProv[provName]
	activeID := ""
	if live.Found && !live.Wiped && !live.KeyringFileDrift && live.MatchedID != "" {
		activeID = live.MatchedID
	}
	quotasByID := make(map[string]provider.QuotaSnapshot, len(accts))
	for _, s := range slots {
		if s.Record.Provider == provName && s.Quota != nil {
			quotasByID[s.Record.ID] = *s.Quota
		}
	}
	return rank.SelectBest(provName, accts, quotasByID, activeID, opts)
}

func (a *App) outputBestDryRun(g GlobalFlags, opts rank.Options, results []rank.Result, warnings []string) int {
	if g.JSON {
		payload := map[string]any{
			"ok":        true,
			"dry_run":   true,
			"strategy":  opts.Strategy,
			"bucket":    opts.Bucket,
			"min_pct":   opts.MinPct,
			"providers": results,
			"warnings":  warnings,
		}
		if len(results) == 1 {
			r := results[0]
			payload["provider"] = r.Provider
			payload["found"] = r.Found
			payload["already_best"] = r.AlreadyBest
			payload["switched"] = false
			payload["best"] = r.Best
			payload["ranked"] = r.Ranked
			payload["reason"] = r.Reason
		}
		return writeJSON(a.Stdout, payload)
	}

	pal := makePalette(a.useColor(g))
	now := a.now()
	for i, r := range results {
		if i > 0 {
			_, _ = fmt.Fprintln(a.Stdout)
		}
		header := fmt.Sprintf("[dry-run] %s%s%s (strategy=%s, min=%.0f%%", pal.bold, strings.ToUpper(r.Provider), pal.reset, r.Strategy, r.MinPct)
		if r.Bucket != "" {
			header += fmt.Sprintf(", bucket=%s", r.Bucket)
		}
		header += ")"
		_, _ = fmt.Fprintln(a.Stdout, header)
		if r.Found && r.Best != nil {
			bestName := accountDisplayName(r.Best.Record.Alias, r.Best.Record.Email, r.Best.Record.ID)
			if r.AlreadyBest {
				_, _ = fmt.Fprintf(a.Stdout, "  %sbest (already active):%s %s (%.0f%% remaining)\n", pal.green, pal.reset, bestName, *r.Best.RemainingPct)
			} else {
				_, _ = fmt.Fprintf(a.Stdout, "  %swould switch to:%s %s (%.0f%% remaining)\n", pal.cyan, pal.reset, bestName, *r.Best.RemainingPct)
			}
		} else {
			_, _ = fmt.Fprintf(a.Stdout, "  %sno eligible account:%s %s\n", pal.amber, pal.reset, r.Reason)
		}

		for idx, c := range r.Ranked {
			name := accountDisplayName(c.Record.Alias, c.Record.Email, c.Record.ID)
			var tags []string
			if idx == 0 && c.Eligible {
				tags = append(tags, pal.green+"best"+pal.reset)
			}
			if c.Active {
				tags = append(tags, pal.cyan+"active"+pal.reset)
			}
			if !c.Eligible {
				tags = append(tags, pal.amber+"skip:"+c.SkipReason+pal.reset)
			} else if !c.Healthy {
				tags = append(tags, pal.amber+"stale"+pal.reset)
			}
			remStr := "?"
			if c.RemainingPct != nil {
				remStr = fmt.Sprintf("%.0f%%", *c.RemainingPct)
			}
			resetStr := ""
			switch r.Strategy {
			case rank.StrategyWeeklyFirst:
				if c.WeeklyReset != nil {
					resetStr = " weekly:" + FormatCountdown(c.WeeklyReset, now)
				}
			case rank.Strategy5hFirst:
				if c.FiveHReset != nil {
					resetStr = " 5h:" + FormatCountdown(c.FiveHReset, now)
				}
			default:
				if c.NextReset != nil {
					resetStr = " reset:" + FormatCountdown(c.NextReset, now)
				}
			}
			tagText := ""
			if len(tags) > 0 {
				tagText = " [" + strings.Join(tags, ", ") + "]"
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %d. %s  %s%s%s\n", idx+1, name, remStr, resetStr, tagText)
		}
	}
	return 0
}
