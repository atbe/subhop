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
	Provider      string
	AllProviders  bool
	Strategy      string
	Bucket        string
	MinPct        float64
	HasMinPct     bool
	IncludeAPIKey bool
	DryRun        bool
	SwitchOpts    provider.SwitchOptions
	ReloadReq     *reloadRequest
}

type bestProviderOutcome struct {
	Provider          string                 `json:"provider"`
	SkippedSingleAcct bool                   `json:"skipped_single_account,omitempty"`
	SkipReason        string                 `json:"skip_reason,omitempty"`
	Found             bool                   `json:"found"`
	AlreadyBest       bool                   `json:"already_best"`
	Switched          bool                   `json:"switched"`
	Best              *rank.Candidate        `json:"best,omitempty"`
	Ranked            []rank.Candidate       `json:"ranked,omitempty"`
	Result            *provider.SwitchResult `json:"result,omitempty"`
	Reload            *reloadOutcome         `json:"reload,omitempty"`
	Reason            string                 `json:"reason,omitempty"`
	Error             string                 `json:"error,omitempty"`
	ReloadError       string                 `json:"reload_error,omitempty"`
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
	provFlag := fs.String("provider", "", "target provider (claude|agy|codex|grok)")
	strategyFlag := fs.String("strategy", string(a.defaultRankStrategy()), "ranking strategy (most-headroom|weekly-first|5h-first|priority-weekly-first)")
	bucketFlag := fs.String("bucket", "", "optional quota bucket filter (gemini|claude|fable|claude/gpt|codex|grok)")
	minPctFlag := fs.Float64("min-pct", rank.DefaultMinPct, "skip accounts at or below this remaining %%")
	includeAPIKey := fs.Bool("include-api-key", a.Settings.AutoIncludeAPIKey, "allow API-key accounts strictly as last-resort fallback when no OAuth account is eligible")
	dryRun := fs.Bool("dry-run", false, "preview ranked best account without switching")
	force := fs.Bool("force", false, "quarantine corrupt/foreign live credentials and (with --reload) interrupt busy panes")
	syncDesktop := fs.Bool("sync-desktop", false, "sync Antigravity Desktop profile in addition to CLI")
	closeDesktop := fs.Bool("close-desktop", false, "stop running Antigravity Desktop before switching")
	relaunch := fs.Bool("relaunch", false, "relaunch Antigravity Desktop after switching")
	reloadFlag := fs.Bool("reload", false, "after switching agy/codex/grok, reload live multiplexer panes with exact conversation resume")
	muxFlag := fs.String("mux", "auto", "multiplexer backend for --reload (auto|rex|tmux)")
	sessionFlag := fs.String("session", "", "restrict --reload to a specific multiplexer session")
	var paneFlags stringSliceFlag
	fs.Var(&paneFlags, "pane", "restrict --reload to specific pane/block ID (repeatable)")
	fs.Var(&paneFlags, "block", "alias for --pane when using --reload (repeatable)")
	allFlag := fs.Bool("all", false, "switch every multi-account provider to its best healthy account (or with provider + --reload, also reload busy and idle panes)")
	includeIdle := fs.Bool("include-idle", false, "with --reload, also reload idle panes that are not currently working")
	includeSelf := fs.Bool("include-self", false, "with --reload, include caller's own block/pane if running agy/codex/grok")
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
		return a.fail(g, 2, errors.New("usage: subhop best [provider|--all] [--strategy ...] [--bucket ...] [--min-pct ...] [--dry-run] [--reload]"))
	}

	allProviders := false
	reloadBusyAll := false
	if *allFlag {
		if provFilter == "" {
			allProviders = true
		} else if *reloadFlag {
			reloadBusyAll = true
		} else {
			return a.fail(g, 2, errors.New("cannot combine --all with a specific provider"))
		}
	}

	swOpts := provider.SwitchOptions{
		Force:        *force,
		CloseDesktop: *closeDesktop,
		Relaunch:     *relaunch,
		DryRun:       *dryRun,
		Target:       a.defaultSwitchTarget(),
		SkipDisabled: true,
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
			Force:       *force || reloadBusyAll,
			IncludeIdle: *includeIdle || reloadBusyAll,
			IncludeSelf: *includeSelf,
			Prompt:      *promptFlag,
			NoPrompt:    *noPrompt,
			DryRun:      *dryRun,
			Timeout:     *timeoutFlag,
		}
	}

	return a.executeBest(ctx, g, bestCommandOptions{
		Provider:      provFilter,
		AllProviders:  allProviders,
		Strategy:      *strategyFlag,
		Bucket:        *bucketFlag,
		MinPct:        *minPctFlag,
		HasMinPct:     hasMin,
		IncludeAPIKey: *includeAPIKey,
		DryRun:        *dryRun,
		SwitchOpts:    swOpts,
		ReloadReq:     reloadReq,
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
	if !opts.DryRun && a.Registry != nil {
		if opts.Provider != "" && !opts.AllProviders {
			if ps, perr := a.selectedProviders(opts.Provider); perr == nil {
				reg = a.autoAdoptLiveProviders(ctx, reg, ps)
			}
		} else {
			reg = a.autoAdoptLiveProviders(ctx, reg, a.Registry.All())
		}
	}

	rankOpts := rank.Options{
		Strategy:      strategy,
		Bucket:        strings.TrimSpace(opts.Bucket),
		MinPct:        opts.MinPct,
		HasMin:        opts.HasMinPct,
		IncludeAPIKey: opts.IncludeAPIKey,
	}

	if opts.AllProviders {
		return a.executeBestAll(ctx, g, reg, opts, rankOpts)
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

	outcome, ok := a.switchBestCandidate(ctx, g, res, opts, &warnings)
	if g.JSON {
		payload := map[string]any{
			"ok":           ok,
			"provider":     res.Provider,
			"strategy":     res.Strategy,
			"bucket":       res.Bucket,
			"min_pct":      res.MinPct,
			"already_best": outcome.AlreadyBest,
			"switched":     outcome.Switched,
			"best":         res.Best,
			"ranked":       res.Ranked,
			"reason":       res.Reason,
			"warnings":     warnings,
		}
		if outcome.Result != nil {
			payload["result"] = outcome.Result
		}
		if outcome.Reload != nil {
			payload["reload"] = outcome.Reload
		}
		if outcome.Error != "" {
			payload["error"] = outcome.Error
		}
		if outcome.ReloadError != "" {
			payload["reload_error"] = outcome.ReloadError
		}
		code := writeJSON(a.Stdout, payload)
		if code != 0 {
			return code
		}
		if !ok {
			return 1
		}
		return 0
	}
	if !ok {
		return 1
	}
	return 0
}

func (a *App) executeBestAll(
	ctx context.Context,
	g GlobalFlags,
	reg *store.Registry,
	opts bestCommandOptions,
	rankOpts rank.Options,
) int {
	if a.Registry == nil {
		return a.fail(g, 2, errors.New("no providers configured"))
	}

	var (
		allWithAccts   []provider.Provider
		multiProviders []provider.Provider
		singleNames    = make(map[string]bool)
	)
	for _, p := range a.Registry.All() {
		n := len(reg.AccountsForProvider(p.Name()))
		if n == 0 {
			continue
		}
		allWithAccts = append(allWithAccts, p)
		if n > 1 {
			multiProviders = append(multiProviders, p)
		} else {
			singleNames[p.Name()] = true
		}
	}
	if len(allWithAccts) == 0 {
		return a.fail(g, 2, errors.New("no saved accounts found (run 'subhop init' or 'subhop add')"))
	}

	var (
		slots      []provider.Slot
		liveByProv map[string]provider.LiveIdentity
		warnings   []string
	)
	if len(multiProviders) > 0 {
		// Strictly reuse UsageCache + stagger + 429 backoff (ForceRefresh is always false).
		slots, liveByProv, warnings = a.buildSlotsWithOptions(ctx, reg, multiProviders, true, quotaFetchOptions{
			AutoFetch:    true,
			ForceRefresh: false,
			ShowProgress: !g.JSON && !g.Quiet,
		})
	}

	outcomes := make([]bestProviderOutcome, 0, len(allWithAccts))
	if opts.DryRun {
		var dryResults []rank.Result
		for _, p := range allWithAccts {
			if singleNames[p.Name()] {
				outcomes = append(outcomes, bestProviderOutcome{
					Provider:          p.Name(),
					SkippedSingleAcct: true,
					SkipReason:        "skipped_single_account",
					Reason:            "only 1 saved account",
				})
				continue
			}
			r := a.rankProviderSlots(p.Name(), reg, slots, liveByProv, rankOpts)
			dryResults = append(dryResults, r)
			outcomes = append(outcomes, bestProviderOutcome{
				Provider:    r.Provider,
				Found:       r.Found,
				AlreadyBest: r.AlreadyBest,
				Best:        r.Best,
				Ranked:      r.Ranked,
				Reason:      r.Reason,
			})
		}
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{
				"ok":        true,
				"dry_run":   true,
				"all":       true,
				"strategy":  rankOpts.Strategy,
				"bucket":    rankOpts.Bucket,
				"min_pct":   rankOpts.MinPct,
				"providers": outcomes,
				"warnings":  warnings,
			})
		}
		printedAny := false
		if len(dryResults) > 0 {
			_ = a.outputBestDryRun(g, rankOpts, dryResults, warnings)
			printedAny = true
		}
		for _, o := range outcomes {
			if o.SkippedSingleAcct {
				if printedAny {
					_, _ = fmt.Fprintln(a.Stdout)
				}
				_, _ = fmt.Fprintf(a.Stdout, "[dry-run] %s: skipped (only 1 saved account)\n", o.Provider)
				printedAny = true
			}
		}
		return 0
	}

	allOK := true
	switchedCount := 0
	for idx, p := range allWithAccts {
		if !g.JSON && !g.Quiet && idx > 0 {
			_, _ = fmt.Fprintln(a.Stdout)
		}
		if singleNames[p.Name()] {
			outcomes = append(outcomes, bestProviderOutcome{
				Provider:          p.Name(),
				SkippedSingleAcct: true,
				SkipReason:        "skipped_single_account",
				Reason:            "only 1 saved account",
			})
			if !g.JSON && !g.Quiet {
				_, _ = fmt.Fprintf(a.Stdout, "%s: skipped (only 1 saved account)\n", p.Name())
			}
			continue
		}

		res := a.rankProviderSlots(p.Name(), reg, slots, liveByProv, rankOpts)
		if !res.Found || res.Best == nil {
			allOK = false
			errMsg := fmt.Sprintf("%s: %s", res.Provider, res.Reason)
			outcomes = append(outcomes, bestProviderOutcome{
				Provider: res.Provider,
				Found:    false,
				Ranked:   res.Ranked,
				Reason:   res.Reason,
				Error:    errMsg,
			})
			if !g.JSON {
				_, _ = fmt.Fprintf(a.Stderr, "error: %s\n", errMsg)
			}
			continue
		}

		outcome, ok := a.switchBestCandidate(ctx, g, res, opts, &warnings)
		if outcome.Switched {
			switchedCount++
		}
		if !ok {
			allOK = false
		}
		outcomes = append(outcomes, outcome)
	}

	if g.JSON {
		code := writeJSON(a.Stdout, map[string]any{
			"ok":             allOK,
			"all":            true,
			"strategy":       rankOpts.Strategy,
			"bucket":         rankOpts.Bucket,
			"min_pct":        rankOpts.MinPct,
			"switched_count": switchedCount,
			"providers":      outcomes,
			"warnings":       warnings,
		})
		if code != 0 {
			return code
		}
		if !allOK {
			return 1
		}
		return 0
	}
	if !allOK {
		return 1
	}
	return 0
}

func (a *App) switchBestCandidate(
	ctx context.Context,
	g GlobalFlags,
	res rank.Result,
	opts bestCommandOptions,
	warnings *[]string,
) (bestProviderOutcome, bool) {
	out := bestProviderOutcome{
		Provider:    res.Provider,
		Found:       true,
		AlreadyBest: res.AlreadyBest,
		Best:        res.Best,
		Ranked:      res.Ranked,
		Reason:      res.Reason,
	}

	if res.AlreadyBest {
		if !g.JSON && !g.Quiet {
			name := accountDisplayName(res.Best.Record.Alias, res.Best.Record.Email, res.Best.Record.ID)
			if res.Best.APIKeyFallback {
				label := "API-key"
				if rank.IsPayGoAccount(res.Best.Record) {
					label = "pay-as-you-go"
				}
				_, _ = fmt.Fprintf(a.Stdout, "%s already on %s fallback account: %s\n", res.Provider, label, name)
			} else if res.Best.RemainingPct != nil {
				_, _ = fmt.Fprintf(a.Stdout, "%s already on best account: %s (%.0f%% remaining)\n", res.Provider, name, *res.Best.RemainingPct)
			}
		}
		return out, true
	}

	p, err := a.providerByName(res.Provider)
	if err != nil {
		out.Error = ScrubError(err)
		if !g.JSON {
			_, _ = fmt.Fprintf(a.Stderr, "error: %s\n", out.Error)
		}
		return out, false
	}
	swRes, err := p.Switch(ctx, res.Best.Record.ID, opts.SwitchOpts)
	if err != nil {
		out.Error = ScrubError(err)
		if !g.JSON {
			_, _ = fmt.Fprintf(a.Stderr, "error: %s\n", out.Error)
		}
		return out, false
	}
	*warnings = append(*warnings, swRes.Warnings...)
	out.Switched = swRes.Switched
	swResCopy := swRes
	out.Result = &swResCopy

	reloadReq := opts.ReloadReq
	if reloadReq == nil && (res.Provider == "agy" || res.Provider == "codex" || res.Provider == "grok") && a.Settings.AutoReload && (swRes.Switched || opts.SwitchOpts.Force) {
		reloadReq = &reloadRequest{
			Provider: res.Provider,
			MuxKind:  "auto",
			Prompt:   mux.DefaultContinuationPrompt,
		}
	}

	printedSwitch := false
	// Mirror `subhop use`: on interactive TTY switches for agy/codex/grok without explicit --reload
	// or auto_reload, probe live quota-stalled panes and offer inline [Y/n] reload.
	if reloadReq == nil && (res.Provider == "agy" || res.Provider == "codex" || res.Provider == "grok") && (swRes.Switched || opts.SwitchOpts.Force) &&
		!g.JSON && !g.Quiet && a.IsTTY() {
		if n := a.probeReloadablePanes(ctx, res.Provider); n > 0 {
			a.printSwitchResultText(g, res.Best.Record, swRes, opts.SwitchOpts, true)
			if res.Best.RemainingPct != nil {
				_, _ = fmt.Fprintf(a.Stdout, "Selected via %s (%.0f%% remaining)\n", res.Strategy, *res.Best.RemainingPct)
			}
			printedSwitch = true
			prompt := fmt.Sprintf("Reload %d quota-stalled %s session(s) now?", n, res.Provider)
			ok, cerr := ConfirmDefaultYes(a.Stdin, a.Stdout, prompt, true)
			if cerr == nil && ok {
				reloadReq = &reloadRequest{
					Provider: res.Provider,
					MuxKind:  "auto",
					Prompt:   mux.DefaultContinuationPrompt,
				}
			} else {
				a.printSwitchAdoptionNote(swRes.Provider)
			}
		}
	}

	var (
		reloadOut    *reloadOutcome
		reloadFailed bool
	)
	if reloadReq != nil {
		req := *reloadReq
		req.Provider = res.Provider
		req.ExpectedActiveID = res.Best.Record.ID
		if swRes.FromID != "" && swRes.FromID != res.Best.Record.ID {
			req.StaleSourceIDs = map[string]bool{swRes.FromID: true}
		}
		req.DryRun = false
		rOut, rerr := a.executeReload(ctx, req)
		if rerr != nil {
			out.ReloadError = ScrubError(rerr)
			if !g.JSON {
				if !printedSwitch {
					a.printSwitchResultText(g, res.Best.Record, swRes, opts.SwitchOpts, true)
				}
				_, _ = fmt.Fprintf(a.Stderr, "error: reload failed after switch: %s\n", out.ReloadError)
			}
			return out, false
		}
		reloadOut = &rOut
		out.Reload = reloadOut
		if rOut.Report != nil && rOut.Report.Summary.Failed > 0 {
			reloadFailed = true
		}
	}

	if !g.JSON {
		if !printedSwitch {
			a.printSwitchResultText(g, res.Best.Record, swRes, opts.SwitchOpts, reloadOut != nil)
			if !g.Quiet {
				if res.Best.APIKeyFallback {
					label := "API-key"
					if rank.IsPayGoAccount(res.Best.Record) {
						label = "pay-as-you-go"
					}
					_, _ = fmt.Fprintf(a.Stdout, "Selected %s fallback (no eligible OAuth accounts)\n", label)
				} else if res.Best.RemainingPct != nil {
					_, _ = fmt.Fprintf(a.Stdout, "Selected via %s (%.0f%% remaining)\n", res.Strategy, *res.Best.RemainingPct)
				}
			}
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
	}
	return out, !reloadFailed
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

	var (
		withAccounts []provider.Provider
		multiAccount []provider.Provider
	)
	for _, p := range a.Registry.All() {
		n := len(reg.AccountsForProvider(p.Name()))
		if n > 0 {
			withAccounts = append(withAccounts, p)
		}
		if n > 1 {
			multiAccount = append(multiAccount, p)
		}
	}
	if len(withAccounts) == 0 {
		return nil, errors.New("no saved accounts found (run 'subhop init' or 'subhop add')")
	}
	// Smart bare `subhop best`: when exactly one provider has >1 saved account,
	// auto-target that provider directly.
	if len(multiAccount) == 1 {
		return multiAccount, nil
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

	hintProvs := multiAccount
	if len(hintProvs) == 0 {
		hintProvs = withAccounts
	}
	hints := make([]string, 0, len(hintProvs))
	for _, p := range hintProvs {
		hints = append(hints, fmt.Sprintf("subhop best %s", p.Name()))
	}
	return nil, fmt.Errorf("multiple providers have accounts; use --all or specify provider: %s", strings.Join(hints, " or "))
}

func (a *App) rankProviderSlots(
	provName string,
	reg *store.Registry,
	slots []provider.Slot,
	liveByProv map[string]provider.LiveIdentity,
	opts rank.Options,
) rank.Result {
	accts, quotasByID := providerAccountsAndQuotas(provName, reg, slots)
	// Require a clean, verified live credential match for AlreadyBest so native logouts,
	// wiped credentials, unmanaged logins, or keyring/file drift are never skipped as no-ops.
	live := liveByProv[provName]
	activeID := ""
	if live.Found && !live.Wiped && !live.KeyringFileDrift && live.MatchedID != "" {
		activeID = live.MatchedID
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
			bestDetail := "api-key fallback"
			if r.Best.RemainingPct != nil {
				bestDetail = fmt.Sprintf("%.0f%% remaining", *r.Best.RemainingPct)
			}
			if r.AlreadyBest {
				_, _ = fmt.Fprintf(a.Stdout, "  %sbest (already active):%s %s (%s)\n", pal.green, pal.reset, bestName, bestDetail)
			} else {
				_, _ = fmt.Fprintf(a.Stdout, "  %swould switch to:%s %s (%s)\n", pal.cyan, pal.reset, bestName, bestDetail)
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
			if c.APIKeyFallback {
				tag := "api-key-fallback"
				if rank.IsPayGoAccount(c.Record) {
					tag = "paygo-fallback"
				}
				tags = append(tags, pal.amber+tag+pal.reset)
			}
			if c.Record.Priority > 0 {
				tags = append(tags, fmt.Sprintf("%sp%d%s", pal.dim, c.Record.Priority, pal.reset))
			}
			if !c.Eligible {
				tags = append(tags, pal.amber+"skip:"+c.SkipReason+pal.reset)
			} else if !c.Healthy {
				tags = append(tags, pal.amber+"stale"+pal.reset)
			}
			remStr := "?"
			if c.APIKeyFallback {
				remStr = "api-key"
				if rank.IsPayGoAccount(c.Record) {
					remStr = "paygo"
				}
			} else if c.RemainingPct != nil {
				remStr = fmt.Sprintf("%.0f%%", *c.RemainingPct)
			}
			resetStr := ""
			switch r.Strategy {
			case rank.StrategyWeeklyFirst, rank.StrategyPriorityWeeklyFirst:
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
