package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

const toolLockTimeout = 10 * time.Second

// reorderFlags moves flag tokens before positional arguments while preserving
// everything after "--" intact so users can place flags before or after positionals.
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		pos = append(pos, arg)
	}
	return append(flags, pos...)
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	return fs
}

// autoAdoptLiveProviders automatically captures currently authenticated live CLI sessions
// into the vault for any provider in ps that currently has zero saved accounts.
// Only called by non-dry-run commands; read-only queries (whoami, statusline, doctor)
// and dry-run previews never mutate the vault.
func (a *App) autoAdoptLiveProviders(ctx context.Context, reg *store.Registry, ps []provider.Provider) *store.Registry {
	if a == nil || a.Vault == nil || reg == nil || len(ps) == 0 {
		return reg
	}
	adopted := false
	for _, p := range ps {
		if p == nil || len(reg.AccountsForProvider(p.Name())) > 0 {
			continue
		}
		if j, jErr := a.Vault.PendingJournalFor(p.Name()); jErr != nil || j != nil {
			continue
		}
		live, err := p.InspectLive(ctx, nil)
		if err != nil || !live.Found || live.Wiped || live.Corrupt || live.KeyringFileDrift || live.MatchedID != "" {
			continue
		}
		if _, cerr := p.CaptureLive(ctx, ""); cerr == nil {
			adopted = true
		}
	}
	if adopted {
		if updated, err := a.Vault.LoadRegistry(); err == nil && updated != nil {
			return updated
		}
	}
	return reg
}

func (a *App) cmdStatus(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("status")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy|codex|grok)")
	noUsage := fs.Bool("no-usage", false, "skip reading cached quota headroom")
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

	slots, liveByProv, warnings := a.buildSlotsWithOptions(ctx, reg, ps, !*noUsage, quotaFetchOptions{
		AutoFetch:    !*noUsage,
		ForceRefresh: false,
		ShowProgress: !g.JSON && !g.Quiet,
	})
	if journals, err := a.Vault.PendingJournals(); err == nil {
		for _, j := range journals {
			if *provFlag != "" && !strings.EqualFold(j.Provider, *provFlag) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("pending crash journal for %s (target=%s); run 'subhop rebuild --recover-journal' or 'subhop doctor'", j.Provider, j.TargetID))
		}
	}

	type providerStatus struct {
		Provider      string                  `json:"provider"`
		ActiveAccount *store.AccountRecord    `json:"active_account,omitempty"`
		Live          provider.LiveIdentity   `json:"live"`
		Quota         *provider.QuotaSnapshot `json:"quota,omitempty"`
		TotalAccounts int                     `json:"total_accounts"`
		Quarantined   int                     `json:"quarantined,omitempty"`
	}
	summaries := make([]providerStatus, 0, len(ps))
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		psRow := providerStatus{
			Provider:      p.Name(),
			Live:          liveByProv[p.Name()],
			TotalAccounts: len(accts),
		}
		for i := range slots {
			s := &slots[i]
			if s.Record.Provider != p.Name() {
				continue
			}
			if s.Record.Quarantined {
				psRow.Quarantined++
			}
			if s.Active {
				recCopy := s.Record
				psRow.ActiveAccount = &recCopy
				psRow.Quota = s.Quota
			}
		}
		if psRow.Live.Wiped {
			warnings = append(warnings, fmt.Sprintf("%s: live credential appears wiped (re-login or switch to a healthy account)", p.Name()))
		}
		if psRow.Live.KeyringFileDrift {
			warnings = append(warnings, fmt.Sprintf("%s: keyring/file storage drift detected (run 'subhop doctor')", p.Name()))
		}
		summaries = append(summaries, psRow)
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":        true,
			"providers": summaries,
			"warnings":  warnings,
		})
	}

	pal := makePalette(a.useColor(g))
	now := a.now()
	for i, s := range summaries {
		if i > 0 {
			_, _ = fmt.Fprintln(a.Stdout)
		}
		_, _ = fmt.Fprintf(a.Stdout, "%s%s%s", pal.bold, strings.ToUpper(s.Provider), pal.reset)
		if s.ActiveAccount != nil {
			label := accountDisplayName(s.ActiveAccount.Alias, s.ActiveAccount.Email, s.ActiveAccount.ID)
			_, _ = fmt.Fprintf(a.Stdout, "  %s● active%s  %s%s%s", pal.green, pal.reset, pal.bold, label, pal.reset)
			if badge := RenderPlanBadge(s.ActiveAccount.Plan, s.ActiveAccount.AuthMethod, pal); badge != "" {
				_, _ = fmt.Fprintf(a.Stdout, " %s", badge)
			}
			_, _ = fmt.Fprintln(a.Stdout)
			if !*noUsage {
				for _, ql := range RenderQuotaLines(s.Provider, s.Quota, pal, now, "  ") {
					_, _ = fmt.Fprintln(a.Stdout, ql)
				}
			}
		} else if s.Live.Found {
			liveDesc := s.Live.Email
			if liveDesc == "" {
				liveDesc = s.Live.Source
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %sunmanaged live session%s (%s) - run 'subhop add --provider %s'\n", pal.amber, pal.reset, liveDesc, s.Provider)
		} else {
			_, _ = fmt.Fprintf(a.Stdout, "  %sno active session%s (%d saved)\n", pal.dim, pal.reset, s.TotalAccounts)
		}
		_, _ = fmt.Fprintf(a.Stdout, "  %saccounts: %d saved%s", pal.dim, s.TotalAccounts, pal.reset)
		if s.Quarantined > 0 {
			_, _ = fmt.Fprintf(a.Stdout, ", %s%d quarantined%s", pal.red, s.Quarantined, pal.reset)
		}
		_, _ = fmt.Fprintln(a.Stdout)
	}
	for _, w := range warnings {
		if strings.Contains(w, "/") && !strings.Contains(w, "journal") {
			continue
		}
		_, _ = fmt.Fprintf(a.Stdout, "%swarning:%s %s\n", pal.amber, pal.reset, ScrubSecrets(w))
	}
	return 0
}

func (a *App) cmdList(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("list")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy|codex|grok)")
	noUsage := fs.Bool("no-usage", false, "skip reading cached quota headroom")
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
	slots, _, warnings := a.buildSlotsWithOptions(ctx, reg, ps, !*noUsage, quotaFetchOptions{
		AutoFetch:    !*noUsage,
		ForceRefresh: false,
		ShowProgress: !g.JSON && !g.Quiet,
	})

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"accounts": slots,
			"warnings": warnings,
		})
	}
	if len(slots) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No saved accounts. Run 'subhop init' or 'subhop add --provider <claude|agy|codex|grok>'.")
		return 0
	}

	pal := makePalette(a.useColor(g))
	now := a.now()
	globalIdx := 0
	lastProv := ""
	for _, s := range slots {
		globalIdx++
		if s.Record.Provider != lastProv {
			if lastProv != "" {
				_, _ = fmt.Fprintln(a.Stdout)
			}
			_, _ = fmt.Fprintf(a.Stdout, "%s%s%s\n", pal.bold, strings.ToUpper(s.Record.Provider), pal.reset)
			lastProv = s.Record.Provider
		}
		mark := " "
		nameStyle := pal.dim
		if s.Active {
			mark = pal.green + "●" + pal.reset
			nameStyle = pal.bold
		}
		name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
		var badges []string
		if badge := RenderPlanBadge(s.Record.Plan, s.Record.AuthMethod, pal); badge != "" {
			badges = append(badges, badge)
		}
		if s.Active {
			badges = append(badges, pal.green+"active"+pal.reset)
		}
		if s.Record.Quarantined {
			badges = append(badges, pal.red+"[quarantined]"+pal.reset)
		}
		if s.Record.Priority > 0 {
			badges = append(badges, fmt.Sprintf("%s[p%d]%s", pal.dim, s.Record.Priority, pal.reset))
		}
		if s.Record.Disabled {
			badges = append(badges, pal.dim+"[disabled]"+pal.reset)
		}
		row := fmt.Sprintf("  %s %s%d.%s %s%s%s", mark, pal.dim, globalIdx, pal.reset, nameStyle, name, pal.reset)
		if len(badges) > 0 {
			row += " " + strings.Join(badges, " ")
		}
		_, _ = fmt.Fprintln(a.Stdout, row)
		if !*noUsage {
			for _, ql := range RenderQuotaLines(s.Record.Provider, s.Quota, pal, now, "       ") {
				_, _ = fmt.Fprintln(a.Stdout, ql)
			}
		}
	}
	return 0
}

func (a *App) runInteractivePicker(ctx context.Context, g GlobalFlags, reg *store.Registry, title, explicitFilter string) (provider.Slot, error) {
	initialLayout, err := a.resolveTUILayout(g.Layout)
	if err != nil {
		return provider.Slot{}, err
	}
	initialTab, explicitTab := a.resolveTUITab(explicitFilter)
	initialSort := a.resolveTUISort()
	pickerProviders := a.Registry.All()
	// Instant 0ms first frame from cache; live quotas stream in asynchronously.
	cachedSlots, _, _ := a.buildSlotsWithOptions(ctx, reg, pickerProviders, true, quotaFetchOptions{
		AutoFetch:    false,
		ForceRefresh: false,
		ShowProgress: false,
	})
	var initialFetch func(context.Context) ([]provider.Slot, error)
	if a.needsAnyQuotaFetch(ctx, pickerProviders, reg) {
		initialFetch = func(fctx context.Context) ([]provider.Slot, error) {
			freshSlots, _, _ := a.buildSlotsWithOptions(fctx, reg, pickerProviders, true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: false,
				ShowProgress: false,
			})
			return freshSlots, nil
		}
	}
	return PickAccountInteractive(ctx, a.Stdin, a.Stdout, PickOptions{
		Title:          title,
		InitialFilter:  initialTab,
		DefaultFilter:  a.Settings.DefaultProvider,
		ExplicitFilter: explicitTab,
		InitialLayout:  initialLayout,
		InitialSort:    initialSort,
		OnViewChange:   a.persistTUIView,
		ProviderNames:  a.Registry.Names(),
		Slots:          cachedSlots,
		UseColor:       a.useColor(g),
		Now:            a.Now,
		InitialFetch:   initialFetch,
		ProbePanes:     a.probePaneSummary,
		ReloadPanes:    a.reloadStalledPanesInline,
		ResolveBest: func(bctx context.Context, provName string, curSlots []provider.Slot) (provider.Slot, string, error) {
			return a.tuiResolveBestSlot(bctx, provName, curSlots)
		},
		OnAlias: func(actx context.Context, slot provider.Slot, newAlias string) (string, []provider.Slot, error) {
			return a.tuiUpdateAlias(actx, pickerProviders, slot, newAlias)
		},
		OnToggleDisabled: func(dctx context.Context, slot provider.Slot) (string, []provider.Slot, error) {
			return a.tuiToggleDisabled(dctx, pickerProviders, slot)
		},
		Refresh: func(rctx context.Context) ([]provider.Slot, error) {
			latestReg, rerr := a.Vault.LoadRegistry()
			if rerr != nil {
				return nil, rerr
			}
			refreshed, _, _ := a.buildSlotsWithOptions(rctx, latestReg, pickerProviders, true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: true,
				ShowProgress: false,
			})
			return refreshed, nil
		},
	})
}

func (a *App) tuiResolveBestSlot(ctx context.Context, provName string, curSlots []provider.Slot) (provider.Slot, string, error) {
	p, err := a.providerByName(provName)
	if err != nil {
		return provider.Slot{}, "", err
	}
	latestReg, err := a.Vault.LoadRegistry()
	if err != nil {
		return provider.Slot{}, "", err
	}
	needFetch := false
	for _, s := range curSlots {
		if strings.EqualFold(s.Record.Provider, p.Name()) && (s.Quota == nil || s.Quota.Source == "loading") {
			needFetch = true
			break
		}
	}
	slots := curSlots
	liveByProv := make(map[string]provider.LiveIdentity, 1)
	if needFetch || len(slots) == 0 {
		slots, liveByProv, _ = a.buildSlotsWithOptions(ctx, latestReg, []provider.Provider{p}, true, quotaFetchOptions{
			AutoFetch:    true,
			ForceRefresh: false,
			ShowProgress: false,
		})
	} else {
		if live, lerr := p.InspectLive(ctx, latestReg.AccountsForProvider(p.Name())); lerr == nil {
			liveByProv[p.Name()] = live
		}
	}
	bestRes := a.rankProviderSlots(p.Name(), latestReg, slots, liveByProv, rank.Options{
		Strategy: a.defaultRankStrategy(),
		MinPct:   rank.DefaultMinPct,
	})
	if !bestRes.Found || bestRes.Best == nil {
		return provider.Slot{}, fmt.Sprintf("%s: %s", p.Name(), bestRes.Reason), nil
	}
	for _, s := range slots {
		if s.Record.Provider == p.Name() && s.Record.ID == bestRes.Best.Record.ID {
			return s, "", nil
		}
	}
	return provider.Slot{Record: bestRes.Best.Record, Active: bestRes.Best.Active}, "", nil
}

func (a *App) tuiUpdateAlias(ctx context.Context, ps []provider.Provider, slot provider.Slot, newAlias string) (string, []provider.Slot, error) {
	newAlias = strings.TrimSpace(newAlias)
	if newAlias == "-" {
		return "", nil, errors.New("alias '-' is reserved for switching to previous account")
	}
	if newAlias != "" {
		if err := a.Vault.ValidateID(newAlias); err != nil {
			return "", nil, fmt.Errorf("invalid alias %q (use letters, digits, '-' or '_')", newAlias)
		}
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = h.Unlock() }()

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return "", nil, err
	}
	rec, ok := reg.FindAccount(slot.Record.Provider, slot.Record.ID)
	if !ok {
		return "", nil, fmt.Errorf("account %s/%s not found", slot.Record.Provider, slot.Record.ID)
	}
	if newAlias != "" {
		for _, other := range reg.AccountsForProvider(rec.Provider) {
			if other.ID != rec.ID && strings.EqualFold(other.Alias, newAlias) {
				return "", nil, fmt.Errorf("alias %q is already assigned to %s/%s", newAlias, other.Provider, other.ID)
			}
		}
	}
	rec.Alias = newAlias
	reg.UpsertAccount(rec)
	if err := a.Vault.SaveRegistry(reg); err != nil {
		return "", nil, err
	}
	updated, _, _ := a.buildSlotsWithOptions(ctx, reg, ps, true, quotaFetchOptions{
		AutoFetch:    false,
		ForceRefresh: false,
		ShowProgress: false,
	})
	if newAlias == "" {
		return fmt.Sprintf("Cleared alias for %s/%s", rec.Provider, accountDisplayName("", rec.Email, rec.ID)), updated, nil
	}
	return fmt.Sprintf("Alias updated: %s/%s -> %s", rec.Provider, rec.ID, newAlias), updated, nil
}

func (a *App) tuiToggleDisabled(ctx context.Context, ps []provider.Provider, slot provider.Slot) (string, []provider.Slot, error) {
	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = h.Unlock() }()

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return "", nil, err
	}
	rec, ok := reg.FindAccount(slot.Record.Provider, slot.Record.ID)
	if !ok {
		return "", nil, fmt.Errorf("account %s/%s not found", slot.Record.Provider, slot.Record.ID)
	}
	rec.Disabled = !rec.Disabled
	reg.UpsertAccount(rec)
	if err := a.Vault.SaveRegistry(reg); err != nil {
		return "", nil, err
	}
	updated, _, _ := a.buildSlotsWithOptions(ctx, reg, ps, true, quotaFetchOptions{
		AutoFetch:    false,
		ForceRefresh: false,
		ShowProgress: false,
	})
	label := accountDisplayName(rec.Alias, rec.Email, rec.ID)
	if rec.Disabled {
		return fmt.Sprintf("Disabled %s/%s", rec.Provider, label), updated, nil
	}
	return fmt.Sprintf("Enabled %s/%s", rec.Provider, label), updated, nil
}

func (a *App) needsAnyQuotaFetch(ctx context.Context, ps []provider.Provider, reg *store.Registry) bool {
	if a.Cache == nil {
		return len(reg.Accounts) > 0
	}
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		if len(accts) == 0 {
			continue
		}
		keys := make([]string, 0, len(accts))
		for _, acct := range accts {
			keys = append(keys, provider.CacheKey(acct.Provider, acct.ID))
		}
		if nf, err := a.Cache.NeedsFetch(ctx, keys, a.freshnessForProvider(p.Name()), false); err == nil && nf {
			return true
		}
	}
	return false
}

// cmdInteractiveDashboard handles bare `subhop` on a TTY: opens the live-quota
// interactive switcher directly, exiting 0 cleanly if the user cancels.
func (a *App) cmdInteractiveDashboard(ctx context.Context, g GlobalFlags) int {
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	if a.Registry != nil {
		reg = a.autoAdoptLiveProviders(ctx, reg, a.Registry.All())
	}
	if len(reg.Accounts) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No saved accounts yet. Run 'subhop init' to adopt your live logins, or 'subhop --help' for all commands.")
		return 0
	}
	if _, err := a.resolveTUILayout(g.Layout); err != nil {
		return a.fail(g, 2, err)
	}
	picked, err := a.runInteractivePicker(ctx, g, reg, "Switch account", "")
	if err != nil {
		if errors.Is(err, ErrSelectionCancelled) {
			return 0
		}
		return a.fail(g, 1, err)
	}
	return a.executeSwitchWithReload(ctx, g, picked.Record, provider.SwitchOptions{
		Target: a.defaultSwitchTarget(),
	}, nil, true)
}

func (a *App) defaultSwitchTarget() string {
	if a.Settings.AgyDesktopSync {
		return "all"
	}
	return "cli"
}

func (a *App) executeSwitchWithReload(
	ctx context.Context,
	g GlobalFlags,
	rec store.AccountRecord,
	opts provider.SwitchOptions,
	reloadReq *reloadRequest,
	offerInteractiveReload bool,
) int {
	p, err := a.providerByName(rec.Provider)
	if err != nil {
		return a.fail(g, 1, err)
	}
	res, err := p.Switch(ctx, rec.ID, opts)
	if err != nil {
		return a.fail(g, 1, err)
	}

	// Honor persisted auto_reload setting on real agy/codex/grok switches when --reload wasn't explicitly set.
	if reloadReq == nil && (rec.Provider == "agy" || rec.Provider == "codex" || rec.Provider == "grok") && a.Settings.AutoReload && (res.Switched || opts.Force) && !opts.DryRun {
		reloadReq = &reloadRequest{
			Provider: rec.Provider,
			MuxKind:  "auto",
			Prompt:   mux.DefaultContinuationPrompt,
		}
	}

	printedSwitch := false
	// Interactive one-flow reload UX for agy/codex/grok switches in TUI/interactive `subhop use`:
	// probe live quota-stalled panes and offer inline [Y/n] reload without a second command.
	if reloadReq == nil && offerInteractiveReload && (rec.Provider == "agy" || rec.Provider == "codex" || rec.Provider == "grok") && (res.Switched || opts.Force) &&
		!opts.DryRun && !g.JSON && !g.Quiet && a.IsTTY() {
		if n := a.probeReloadablePanes(ctx, rec.Provider); n > 0 {
			a.printSwitchResultText(g, rec, res, opts, true)
			printedSwitch = true
			prompt := fmt.Sprintf("Reload %d quota-stalled %s session(s) now?", n, rec.Provider)
			ok, cerr := ConfirmDefaultYes(a.Stdin, a.Stdout, prompt, true)
			if cerr == nil && ok {
				reloadReq = &reloadRequest{
					Provider: rec.Provider,
					MuxKind:  "auto",
					Prompt:   mux.DefaultContinuationPrompt,
				}
			} else {
				a.printSwitchAdoptionNote(res.Provider)
			}
		}
	}

	var reloadOut *reloadOutcome
	reloadFailed := false
	if reloadReq != nil {
		req := *reloadReq
		req.Provider = rec.Provider
		req.ExpectedActiveID = rec.ID
		if res.FromID != "" && res.FromID != rec.ID {
			req.StaleSourceIDs = map[string]bool{res.FromID: true}
		}
		req.DryRun = opts.DryRun
		out, rerr := a.executeReload(ctx, req)
		if rerr != nil {
			if g.JSON {
				_ = writeJSON(a.Stdout, map[string]any{
					"ok":           false,
					"dry_run":      opts.DryRun,
					"result":       res,
					"reload_error": ScrubError(rerr),
				})
				return 1
			}
			if !printedSwitch {
				a.printSwitchResultText(g, rec, res, opts, true)
			}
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
			"ok":      !reloadFailed,
			"dry_run": opts.DryRun,
			"result":  res,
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

	if !printedSwitch {
		a.printSwitchResultText(g, rec, res, opts, reloadOut != nil)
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

func (a *App) printSwitchResultText(g GlobalFlags, rec store.AccountRecord, res provider.SwitchResult, opts provider.SwitchOptions, reloading bool) {
	if !g.Quiet {
		toLabel := res.ToDesc
		if toLabel == "" {
			toLabel = accountDisplayName(rec.Alias, rec.Email, rec.ID)
		}
		switch {
		case opts.DryRun:
			_, _ = fmt.Fprintf(a.Stdout, "[dry-run] would switch %s to %s\n", res.Provider, toLabel)
		case !res.Switched:
			_, _ = fmt.Fprintf(a.Stdout, "%s already active: %s\n", res.Provider, toLabel)
		case res.FromDesc != "":
			_, _ = fmt.Fprintf(a.Stdout, "Switched %s: %s -> %s\n", res.Provider, res.FromDesc, toLabel)
			if !reloading {
				a.printSwitchAdoptionNote(res.Provider)
			}
		default:
			_, _ = fmt.Fprintf(a.Stdout, "Switched %s -> %s\n", res.Provider, toLabel)
			if !reloading {
				a.printSwitchAdoptionNote(res.Provider)
			}
		}
	}
	for _, w := range res.Warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
}

func (a *App) printSwitchAdoptionNote(prov string) {
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "claude":
		_, _ = fmt.Fprintln(a.Stdout, "credentials committed (running claude sessions adopt automatically on next check)")
	case "agy":
		_, _ = fmt.Fprintln(a.Stdout, "active account updated for new agy launches (already-running unmanaged agy keeps its in-memory session; run 'subhop reload', pass '--reload', or use 'subhop run agy' for managed handoff)")
	case "codex":
		_, _ = fmt.Fprintln(a.Stdout, "active account updated for new codex launches (already-running codex keeps its in-memory session; run 'subhop reload --provider codex', pass '--reload', or use 'subhop run codex' for isolated sessions)")
	case "grok":
		_, _ = fmt.Fprintln(a.Stdout, "active account updated for new grok launches (already-running grok keeps its in-memory session; run 'subhop reload --provider grok', pass '--reload', or use 'subhop run grok' for isolated sessions)")
	}
}

func (a *App) cmdUse(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("use")
	provFlag := fs.String("provider", "", "target provider (claude|agy|codex|grok)")
	bestFlag := fs.Bool("best", false, "select and switch to the best healthy account")
	strategyFlag := fs.String("strategy", string(a.defaultRankStrategy()), "with --best, ranking strategy (most-headroom|weekly-first|5h-first|priority-weekly-first)")
	bucketFlag := fs.String("bucket", "", "with --best, optional quota bucket filter (gemini|claude|fable|claude/gpt|codex|grok)")
	minPctFlag := fs.Float64("min-pct", rank.DefaultMinPct, "with --best, skip accounts at or below this remaining %%")
	includeAPIKey := fs.Bool("include-api-key", a.Settings.AutoIncludeAPIKey, "with --best, allow API-key accounts strictly as last-resort fallback")
	dryRun := fs.Bool("dry-run", false, "preview switch without mutating live credentials")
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
	allFlag := fs.Bool("all", false, "with --reload, also interrupt busy panes and include idle panes")
	includeIdle := fs.Bool("include-idle", false, "with --reload, also reload idle panes that are not currently working")
	includeSelf := fs.Bool("include-self", false, "with --reload, include caller's own block/pane if running agy")
	promptFlag := fs.String("prompt", mux.DefaultContinuationPrompt, "continuation prompt sent after --reload resume")
	noPrompt := fs.Bool("no-prompt", false, "skip sending continuation prompt after --reload resume")
	timeoutFlag := fs.Duration("timeout", 0, "per-pane timeout override for --reload")
	layoutFlag := fs.String("layout", g.Layout, "interactive TUI layout (matrix|table|split|cards|classic)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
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
		"layout":   true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor
	g.Layout = *layoutFlag
	if strings.TrimSpace(g.Layout) != "" {
		if _, err := a.resolveTUILayout(g.Layout); err != nil {
			return a.fail(g, 2, err)
		}
	}

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()

	if *bestFlag {
		switch len(pos) {
		case 0:
		case 1:
			if provFilter != "" {
				return a.fail(g, 2, errors.New("cannot specify an account target with --best"))
			}
			if !a.isProviderName(pos[0]) {
				return a.fail(g, 2, fmt.Errorf("cannot specify target %q with --best (expected provider name or no positional arg)", pos[0]))
			}
			provFilter = strings.ToLower(pos[0])
		default:
			return a.fail(g, 2, errors.New("usage: subhop use [provider] --best [--strategy ...] [--bucket ...] [--min-pct ...] [--dry-run] [--reload]"))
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
			HasMinPct:     flagWasSet(fs, "min-pct"),
			IncludeAPIKey: *includeAPIKey,
			DryRun:        *dryRun,
			SwitchOpts:    swOpts,
			ReloadReq:     reloadReq,
		})
	}

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	if !*dryRun && a.Registry != nil {
		if provFilter != "" {
			if ps, perr := a.selectedProviders(provFilter); perr == nil {
				reg = a.autoAdoptLiveProviders(ctx, reg, ps)
			}
		} else {
			reg = a.autoAdoptLiveProviders(ctx, reg, a.Registry.All())
		}
	}

	var target string
	pickedInteractively := false
	switch len(pos) {
	case 0:
		if !a.IsTTY() {
			return a.fail(g, 2, errors.New("account target required in non-interactive mode (usage: subhop use [provider] <alias|email|id|->)"))
		}
		if provFilter != "" {
			if _, err := a.selectedProviders(provFilter); err != nil {
				return a.fail(g, 2, err)
			}
		}
		picked, err := a.runInteractivePicker(ctx, g, reg, "Switch account", provFilter)
		if err != nil {
			return a.fail(g, 1, err)
		}
		provFilter = picked.Record.Provider
		target = picked.Record.ID
		pickedInteractively = true
	case 1:
		if provFilter == "" && a.isProviderName(pos[0]) {
			if !a.IsTTY() {
				return a.fail(g, 2, fmt.Errorf("account target required for provider %q", pos[0]))
			}
			provFilter = strings.ToLower(pos[0])
			if _, err := a.selectedProviders(provFilter); err != nil {
				return a.fail(g, 2, err)
			}
			picked, err := a.runInteractivePicker(ctx, g, reg, "Switch "+provFilter+" account", provFilter)
			if err != nil {
				return a.fail(g, 1, err)
			}
			provFilter = picked.Record.Provider
			target = picked.Record.ID
			pickedInteractively = true
		} else {
			target = pos[0]
		}
	case 2:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra positional argument when --provider is already set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q", pos[0]))
		}
		provFilter = strings.ToLower(pos[0])
		target = pos[1]
	default:
		return a.fail(g, 2, errors.New("usage: subhop use [provider] <alias|email|id|->"))
	}

	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}

	opts := provider.SwitchOptions{
		Force:        *force,
		CloseDesktop: *closeDesktop,
		Relaunch:     *relaunch,
		DryRun:       *dryRun,
	}
	if *syncDesktop || a.Settings.AgyDesktopSync {
		opts.Target = "all"
	} else {
		opts.Target = "cli"
	}
	var reloadReq *reloadRequest
	if *reloadFlag {
		reloadReq = &reloadRequest{
			MuxKind:     *muxFlag,
			Session:     *sessionFlag,
			PaneIDs:     paneFlags,
			Force:       *force || *allFlag,
			IncludeIdle: *includeIdle || *allFlag,
			IncludeSelf: *includeSelf,
			Prompt:      *promptFlag,
			NoPrompt:    *noPrompt,
			DryRun:      *dryRun,
			Timeout:     *timeoutFlag,
		}
	}
	return a.executeSwitchWithReload(ctx, g, rec, opts, reloadReq, pickedInteractively)
}

func (a *App) cmdAdd(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("add")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to adopt live session from (claude|agy|codex|grok)")
	aliasFlag := fs.String("alias", "", "short alias for the account")
	apiKeyFlag := fs.Bool("api-key", false, "add a managed API-key account (reads key from --api-key-env, stdin, or no-echo prompt)")
	apiKeyEnv := fs.String("api-key-env", "", "environment variable containing the API key (implies --api-key)")
	apiKeyStdin := fs.Bool("api-key-stdin", false, "read the API key from stdin (implies --api-key)")
	activate := fs.Bool("activate", false, "with --api-key, immediately switch to the newly added API-key account")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider":    true,
		"alias":       true,
		"api-key-env": true,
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

	useAPIKey := *apiKeyFlag || strings.TrimSpace(*apiKeyEnv) != "" || *apiKeyStdin
	if useAPIKey {
		adder, ok := p.(provider.APIKeyAdder)
		if !ok {
			return a.fail(g, 2, fmt.Errorf("provider %q does not support --api-key", p.Name()))
		}
		rawKey, rerr := ReadAPIKey(a.Stdin, a.Stderr, *apiKeyEnv, *apiKeyStdin, a.Getenv, a.IsTTY())
		if rerr != nil {
			return a.fail(g, 2, rerr)
		}
		rec, aerr := adder.AddAPIKey(ctx, rawKey, strings.TrimSpace(*aliasFlag))
		if aerr != nil {
			return a.fail(g, 1, aerr)
		}
		var swRes *provider.SwitchResult
		if *activate {
			res, swErr := p.Switch(ctx, rec.ID, provider.SwitchOptions{
				Target: a.defaultSwitchTarget(),
			})
			if swErr != nil {
				return a.fail(g, 1, fmt.Errorf("stored %s API-key account %s but activation failed: %w", rec.Provider, rec.ID, swErr))
			}
			swRes = &res
		}
		if g.JSON {
			out := map[string]any{"ok": true, "account": rec}
			if swRes != nil {
				out["activated"] = true
				out["result"] = swRes
			}
			return writeJSON(a.Stdout, out)
		}
		if !g.Quiet {
			_, _ = fmt.Fprintf(a.Stdout, "Added %s API-key account: %s (id: %s)\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID)
			if swRes != nil {
				a.printSwitchAdoptionNote(rec.Provider)
			}
		}
		if swRes != nil {
			for _, w := range swRes.Warnings {
				_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
			}
		}
		return 0
	}

	rec, err := p.CaptureLive(ctx, strings.TrimSpace(*aliasFlag))
	if err != nil {
		return a.fail(g, 1, err)
	}

	// Best-effort live quota warm-up for the newly adopted account (bounded 5s, non-fatal).
	var quotaSnap *provider.QuotaSnapshot
	warmCtx, warmCancel := context.WithTimeout(ctx, autoFetchTimeout)
	defer warmCancel()
	if snap, _ := a.fetchSingleQuota(warmCtx, quotaFetchTask{
		prov:     p,
		acct:     rec,
		key:      provider.CacheKey(rec.Provider, rec.ID),
		isActive: true,
		floor:    a.freshnessForProvider(rec.Provider),
	}, false); snap != nil {
		quotaSnap = snap
	}

	if g.JSON {
		out := map[string]any{"ok": true, "account": rec}
		if quotaSnap != nil {
			out["quota"] = quotaSnap
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		pal := makePalette(a.useColor(g))
		_, _ = fmt.Fprintf(a.Stdout, "Adopted %s account: %s (id: %s)\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID)
		if quotaSnap != nil && len(quotaSnap.Buckets) > 0 {
			for _, ql := range RenderQuotaLines(rec.Provider, quotaSnap, pal, a.now(), "  ") {
				_, _ = fmt.Fprintln(a.Stdout, ql)
			}
		}
	}
	return 0
}

func (a *App) cmdLogin(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("login")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to log into (claude|agy|codex|grok)")
	aliasFlag := fs.String("alias", "", "short alias for the account")
	methodFlag := fs.String("method", "native", "login method (native|oauth)")
	gcpFlag := fs.Bool("gcp", false, "agy: authenticate as GCP PayGo account")
	projectFlag := fs.String("project", "", "agy: GCP project ID")
	regionFlag := fs.String("region", "global", "agy: GCP region (global|us|eu)")
	noBrowser := fs.Bool("no-browser", false, "do not automatically open browser")
	activate := fs.Bool("activate", false, "switch to the newly logged-in account immediately")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true, "alias": true, "method": true, "project": true, "region": true,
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
	rec, err := p.Login(ctx, provider.LoginOptions{
		Method:    strings.ToLower(strings.TrimSpace(*methodFlag)),
		GCP:       *gcpFlag,
		ProjectID: strings.TrimSpace(*projectFlag),
		Region:    strings.TrimSpace(*regionFlag),
		NoBrowser: *noBrowser,
		Activate:  false,
		Alias:     strings.TrimSpace(*aliasFlag),
	})
	if err != nil {
		return a.fail(g, 1, err)
	}

	var swRes *provider.SwitchResult
	if *activate {
		res, swErr := p.Switch(ctx, rec.ID, provider.SwitchOptions{
			Target: a.defaultSwitchTarget(),
		})
		if swErr != nil {
			return a.fail(g, 1, fmt.Errorf("logged in %s (%s) but activation failed: %w", rec.Provider, rec.ID, swErr))
		}
		swRes = &res
	}

	if g.JSON {
		out := map[string]any{"ok": true, "account": rec}
		if swRes != nil {
			out["activated"] = true
			out["result"] = swRes
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Logged in %s account: %s (id: %s)\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID)
		if swRes != nil {
			a.printSwitchAdoptionNote(rec.Provider)
		}
	}
	if swRes != nil {
		for _, w := range swRes.Warnings {
			_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
		}
	}
	return 0
}

func (a *App) cmdRemove(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("remove")
	provFlag := fs.String("provider", "", "provider (claude|agy|codex|grok)")
	yes := fs.Bool("yes", false, "skip confirmation prompt")
	yesShort := fs.Bool("y", false, "skip confirmation prompt")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	confirmedYes := *yes || *yesShort

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target string
	switch len(pos) {
	case 1:
		target = pos[0]
	case 2:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra argument when --provider is set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q", pos[0]))
		}
		provFilter = strings.ToLower(pos[0])
		target = pos[1]
	default:
		return a.fail(g, 2, errors.New("usage: subhop remove [provider] <target> [--yes]"))
	}

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}

	ok, err := Confirm(a.Stdin, a.Stderr, fmt.Sprintf("Remove %s account %s?", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID)), confirmedYes, a.IsTTY())
	if err != nil {
		return a.fail(g, 1, err)
	}
	if !ok {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "removed": false, "cancelled": true})
		}
		_, _ = fmt.Fprintln(a.Stdout, "Cancelled.")
		return 0
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	reg, err = a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	if err := a.Vault.DeleteSnapshot(rec.Provider, rec.ID); err != nil {
		return a.fail(g, 1, err)
	}
	_ = a.Vault.DeleteSidecar(rec.Provider, rec.ID, "installation_id")
	_ = a.Vault.ClearRefreshIntent(rec.Provider, rec.ID)
	reg.RemoveAccount(rec.Provider, rec.ID)
	if err := a.Vault.SaveRegistry(reg); err != nil {
		return a.fail(g, 1, err)
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{"ok": true, "removed": true, "provider": rec.Provider, "id": rec.ID})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Removed %s account %s\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID))
	}
	return 0
}

func (a *App) cmdAlias(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("alias")
	provFlag := fs.String("provider", "", "provider (claude|agy|codex|grok)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target, newAlias string
	switch len(pos) {
	case 2:
		target = pos[0]
		newAlias = strings.TrimSpace(pos[1])
	case 3:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra argument when --provider is set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q", pos[0]))
		}
		provFilter = strings.ToLower(pos[0])
		target = pos[1]
		newAlias = strings.TrimSpace(pos[2])
	default:
		return a.fail(g, 2, errors.New("usage: subhop alias [provider] <target> <new-alias>"))
	}

	if newAlias == "-" {
		return a.fail(g, 2, errors.New("alias '-' is reserved for switching to previous account"))
	}
	if newAlias != "" {
		if err := a.Vault.ValidateID(newAlias); err != nil {
			return a.fail(g, 2, fmt.Errorf("invalid alias %q (use letters, digits, '-' or '_')", newAlias))
		}
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if newAlias != "" {
		for _, other := range reg.AccountsForProvider(rec.Provider) {
			if other.ID != rec.ID && strings.EqualFold(other.Alias, newAlias) {
				return a.fail(g, 1, fmt.Errorf("alias %q is already assigned to %s/%s", newAlias, other.Provider, other.ID))
			}
		}
	}
	rec.Alias = newAlias
	reg.UpsertAccount(rec)
	if err := a.Vault.SaveRegistry(reg); err != nil {
		return a.fail(g, 1, err)
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{"ok": true, "account": rec})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Updated alias for %s/%s -> %q\n", rec.Provider, rec.ID, rec.Alias)
	}
	return 0
}

func (a *App) cmdRun(ctx context.Context, g GlobalFlags, args []string) int {
	var cliPart, childArgs []string
	for i, arg := range args {
		if arg == "--" {
			cliPart = args[:i]
			childArgs = args[i+1:]
			break
		}
	}
	if cliPart == nil {
		cliPart = args
	}

	fs := a.newFlagSet("run")
	provFlag := fs.String("provider", "", "provider supporting isolated sessions (claude|agy|codex|grok)")
	bestFlag := fs.Bool("best", false, "resolve and launch the best healthy account for the provider")
	strategyFlag := fs.String("strategy", string(a.defaultRankStrategy()), "with --best, ranking strategy (most-headroom|weekly-first|5h-first|priority-weekly-first)")
	bucketFlag := fs.String("bucket", "", "with --best, optional quota bucket filter (gemini|claude|fable|claude/gpt|codex|grok)")
	minPctFlag := fs.Float64("min-pct", rank.DefaultMinPct, "with --best, skip accounts at or below this remaining %%")
	shareHist := fs.Bool("share-history", a.Settings.ShareHistoryOnRun, "share Claude history and project dirs")
	followActive := fs.Bool("follow-active", false, "follow active account switches on clean exit (default when account omitted on agy)")
	crossAccountResume := fs.Bool("cross-account-resume", false, "explicit opt-in to pass --resume <id> across distinct accounts on handoff")
	resumeID := fs.String("resume", "", "explicit conversation ID to resume and track across managed handoffs")
	if err := fs.Parse(reorderFlags(cliPart, map[string]bool{
		"provider": true,
		"strategy": true,
		"bucket":   true,
		"min-pct":  true,
		"resume":   true,
	})); err != nil {
		return 2
	}

	provName := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target string
	follow := *followActive

	if *bestFlag {
		strategy, err := rank.ParseStrategy(*strategyFlag)
		if err != nil {
			return a.fail(g, 2, err)
		}
		if *minPctFlag < 0 || *minPctFlag > 100 {
			return a.fail(g, 2, fmt.Errorf("--min-pct must be between 0 and 100 (got %v)", *minPctFlag))
		}
		switch len(pos) {
		case 0:
		case 1:
			if provName != "" {
				return a.fail(g, 2, errors.New("cannot specify an account target with --best"))
			}
			if !a.isProviderName(pos[0]) {
				return a.fail(g, 2, fmt.Errorf("cannot specify target %q with --best (expected provider name)", pos[0]))
			}
			provName = strings.ToLower(pos[0])
		default:
			return a.fail(g, 2, errors.New("usage: subhop run [provider] --best [--strategy ...] [--bucket ...] [--min-pct ...] -- [args...]"))
		}

		reg, err := a.Vault.LoadRegistry()
		if err != nil {
			return a.fail(g, 1, err)
		}
		targetProviders, err := a.resolveBestProviders(reg, provName, false)
		if err != nil {
			return a.fail(g, 2, err)
		}
		p := targetProviders[0]
		if !p.SupportsRun() {
			return a.fail(g, 2, fmt.Errorf("provider %q does not support isolated parallel 'run' sessions", p.Name()))
		}
		// Strictly reuse UsageCache + stagger + 429 backoff (ForceRefresh is always false).
		slots, liveByProv, _ := a.buildSlotsWithOptions(ctx, reg, []provider.Provider{p}, true, quotaFetchOptions{
			AutoFetch:    true,
			ForceRefresh: false,
			ShowProgress: !g.JSON && !g.Quiet,
		})
		rankRes := a.rankProviderSlots(p.Name(), reg, slots, liveByProv, rank.Options{
			Strategy: strategy,
			Bucket:   strings.TrimSpace(*bucketFlag),
			MinPct:   *minPctFlag,
			HasMin:   flagWasSet(fs, "min-pct"),
		})
		if !rankRes.Found || rankRes.Best == nil {
			return a.fail(g, 1, fmt.Errorf("%s: %s", p.Name(), rankRes.Reason))
		}
		rec := rankRes.Best.Record
		if !g.Quiet && rankRes.Best.RemainingPct != nil {
			_, _ = fmt.Fprintf(a.Stderr, "subhop run: selected %s %s (%.0f%% remaining via %s)\n",
				p.Name(), accountDisplayName(rec.Alias, rec.Email, rec.ID), *rankRes.Best.RemainingPct, rankRes.Strategy)
		}
		return a.execIsolatedRun(ctx, g, p, rec, provider.RunOptions{
			Args:               childArgs,
			ShareHistory:       *shareHist,
			FollowActive:       follow,
			CrossAccountResume: *crossAccountResume,
			ResumeID:           strings.TrimSpace(*resumeID),
		})
	}
	switch len(pos) {
	case 0:
		if provName == "" {
			return a.fail(g, 2, errors.New("usage: subhop run [provider] [target] [--follow-active] [--cross-account-resume] [--resume <id>] -- [args...]"))
		}
		if provName == "agy" {
			follow = true
		} else {
			return a.fail(g, 2, errors.New("usage: subhop run [provider] <target> -- [args...]"))
		}
	case 1:
		if provName == "" && a.isProviderName(pos[0]) {
			provName = strings.ToLower(pos[0])
			if provName == "agy" {
				follow = true
			} else {
				return a.fail(g, 2, fmt.Errorf("account target required for provider %q", provName))
			}
		} else {
			if provName == "" {
				provName = "claude"
			}
			target = pos[0]
		}
	case 2:
		if provName != "" {
			return a.fail(g, 2, errors.New("unexpected extra positional argument when --provider is already set"))
		}
		if a.isProviderName(pos[0]) {
			provName = strings.ToLower(pos[0])
			target = pos[1]
		} else {
			return a.fail(g, 2, errors.New("usage: subhop run [provider] [target] -- [args...]"))
		}
	default:
		return a.fail(g, 2, errors.New("usage: subhop run [provider] [target] -- [args...]"))
	}

	p, err := a.providerByName(provName)
	if err != nil {
		return a.fail(g, 2, err)
	}
	if !p.SupportsRun() {
		return a.fail(g, 2, fmt.Errorf("provider %q does not support isolated parallel 'run' sessions", p.Name()))
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	reg = a.autoAdoptLiveProviders(ctx, reg, []provider.Provider{p})

	var rec store.AccountRecord
	if target == "" {
		activeID := reg.Providers[p.Name()].ActiveID
		if activeID == "" {
			if live, lerr := p.InspectLive(ctx, reg.AccountsForProvider(p.Name())); lerr == nil && live.MatchedID != "" {
				activeID = live.MatchedID
			}
		}
		if activeID == "" {
			accts := reg.AccountsForProvider(p.Name())
			if len(accts) == 0 {
				return a.fail(g, 1, fmt.Errorf("no saved accounts for %s (run 'subhop init' or 'subhop add --provider %s')", p.Name(), p.Name()))
			}
			activeID = accts[0].ID
		}
		foundRec, ok := reg.FindAccount(p.Name(), activeID)
		if !ok {
			return a.fail(g, 1, fmt.Errorf("active %s account %q not found in registry", p.Name(), activeID))
		}
		rec = foundRec
	} else {
		rec, err = a.resolveAccount(reg, p.Name(), target)
		if err != nil {
			return a.fail(g, 1, err)
		}
	}

	return a.execIsolatedRun(ctx, g, p, rec, provider.RunOptions{
		Args:               childArgs,
		ShareHistory:       *shareHist,
		FollowActive:       follow,
		CrossAccountResume: *crossAccountResume,
		ResumeID:           strings.TrimSpace(*resumeID),
	})
}

func (a *App) execIsolatedRun(ctx context.Context, g GlobalFlags, p provider.Provider, rec store.AccountRecord, opts provider.RunOptions) int {
	var (
		exitCode int
		err      error
	)
	if mr, ok := p.(provider.ManagedRunner); ok {
		exitCode, err = mr.Run(ctx, rec, opts)
	} else {
		exitCode, err = p.RunIsolated(ctx, rec, opts.Args, opts.ShareHistory)
	}
	if err != nil {
		if exitCode == 0 {
			exitCode = 1
		}
		return a.fail(g, exitCode, err)
	}
	return exitCode
}
