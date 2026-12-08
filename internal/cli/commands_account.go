package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/atbe/cliswap/internal/lock"
	"github.com/atbe/cliswap/internal/provider"
	"github.com/atbe/cliswap/internal/store"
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

func (a *App) cmdStatus(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("status")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy)")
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

	slots, liveByProv, warnings := a.buildSlots(ctx, reg, ps, !*noUsage)
	if journals, err := a.Vault.PendingJournals(); err == nil {
		for _, j := range journals {
			if *provFlag != "" && !strings.EqualFold(j.Provider, *provFlag) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("pending crash journal for %s (target=%s); run 'cliswap rebuild --recover-journal' or 'cliswap doctor'", j.Provider, j.TargetID))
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
			warnings = append(warnings, fmt.Sprintf("%s: keyring/file storage drift detected (run 'cliswap doctor')", p.Name()))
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
	for _, s := range summaries {
		_, _ = fmt.Fprintf(a.Stdout, "%s%s%s", pal.bold, strings.ToUpper(s.Provider), pal.reset)
		if s.ActiveAccount != nil {
			label := accountDisplayName(s.ActiveAccount.Alias, s.ActiveAccount.Email, s.ActiveAccount.ID)
			_, _ = fmt.Fprintf(a.Stdout, "  %s*%s %s", pal.green, pal.reset, label)
			if s.ActiveAccount.Plan != "" {
				_, _ = fmt.Fprintf(a.Stdout, " %s[%s]%s", pal.dim, s.ActiveAccount.Plan, pal.reset)
			}
			if s.ActiveAccount.AuthMethod != "" && s.ActiveAccount.AuthMethod != s.ActiveAccount.Plan {
				_, _ = fmt.Fprintf(a.Stdout, " %s(%s)%s", pal.dim, s.ActiveAccount.AuthMethod, pal.reset)
			}
			_, _ = fmt.Fprintln(a.Stdout)
			if !*noUsage {
				if s.Quota != nil && s.Quota.BindingRemPct != nil {
					_, _ = fmt.Fprintf(a.Stdout, "  quota: %s", RenderQuotaBar(*s.Quota.BindingRemPct, pal))
					if s.Quota.LimitingGroup != "" {
						_, _ = fmt.Fprintf(a.Stdout, " %s(%s)%s", pal.dim, s.Quota.LimitingGroup, pal.reset)
					}
					if s.Quota.Stale {
						_, _ = fmt.Fprintf(a.Stdout, " %s[stale]%s", pal.amber, pal.reset)
					}
					_, _ = fmt.Fprintln(a.Stdout)
					fiveH := formatBucketSummary(s.Quota, "5h", now)
					wk := formatBucketSummary(s.Quota, "weekly", now)
					if fiveH != "-" || wk != "-" {
						_, _ = fmt.Fprintf(a.Stdout, "  windows: 5h %s | weekly %s\n", fiveH, wk)
					}
				} else {
					_, _ = fmt.Fprintf(a.Stdout, "  quota: %snot cached (run 'cliswap usage --refresh')%s\n", pal.dim, pal.reset)
				}
			}
		} else if s.Live.Found {
			liveDesc := s.Live.Email
			if liveDesc == "" {
				liveDesc = s.Live.Source
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %sunmanaged live session%s (%s) - run 'cliswap add --provider %s'\n", pal.amber, pal.reset, liveDesc, s.Provider)
		} else {
			_, _ = fmt.Fprintf(a.Stdout, "  %sno active session%s (%d saved)\n", pal.dim, pal.reset, s.TotalAccounts)
		}
		_, _ = fmt.Fprintf(a.Stdout, "  accounts: %d saved", s.TotalAccounts)
		if s.Quarantined > 0 {
			_, _ = fmt.Fprintf(a.Stdout, ", %s%d quarantined%s", pal.red, s.Quarantined, pal.reset)
		}
		_, _ = fmt.Fprintln(a.Stdout)
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stdout, "%swarning:%s %s\n", pal.amber, pal.reset, ScrubSecrets(w))
	}
	return 0
}

func (a *App) cmdList(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("list")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy)")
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
	slots, _, warnings := a.buildSlots(ctx, reg, ps, !*noUsage)

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"accounts": slots,
			"warnings": warnings,
		})
	}
	if len(slots) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No saved accounts. Run 'cliswap init' or 'cliswap add --provider <claude|agy>'.")
		return 0
	}

	now := a.now()
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ACTIVE\t#\tPROVIDER\tALIAS\tACCOUNT\tPLAN\t5H LEFT\tWEEKLY LEFT\tSTATUS")
	for _, s := range slots {
		mark := ""
		if s.Active {
			mark = "*"
		}
		alias := s.Record.Alias
		if alias == "" {
			alias = "-"
		}
		acctName := s.Record.Email
		if acctName == "" {
			acctName = s.Record.ID
		}
		plan := s.Record.Plan
		if plan == "" {
			plan = s.Record.AuthMethod
		}
		if plan == "" {
			plan = "-"
		}
		fiveH := "-"
		wk := "-"
		if !*noUsage && s.Quota != nil {
			fiveH = formatBucketSummary(s.Quota, "5h", now)
			wk = formatBucketSummary(s.Quota, "weekly", now)
		}
		status := "ok"
		switch {
		case s.Record.Quarantined:
			status = "quarantined"
		case s.Record.Disabled:
			status = "disabled"
		case s.Quota != nil && s.Quota.Stale:
			status = "stale"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			mark, s.Number, s.Record.Provider, alias, acctName, plan, fiveH, wk, status)
	}
	_ = tw.Flush()
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}

func (a *App) cmdUse(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("use")
	provFlag := fs.String("provider", "", "target provider (claude|agy)")
	dryRun := fs.Bool("dry-run", false, "preview switch without mutating live credentials")
	force := fs.Bool("force", false, "quarantine corrupt/foreign live credentials and proceed")
	syncDesktop := fs.Bool("sync-desktop", false, "sync Antigravity Desktop profile in addition to CLI")
	closeDesktop := fs.Bool("close-desktop", false, "stop running Antigravity Desktop before switching")
	relaunch := fs.Bool("relaunch", false, "relaunch Antigravity Desktop after switching")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target string
	switch len(pos) {
	case 0:
		if !a.IsTTY() {
			return a.fail(g, 2, errors.New("account target required in non-interactive mode (usage: cliswap use [provider] <alias|email|id|->)"))
		}
		ps, err := a.selectedProviders(provFilter)
		if err != nil {
			return a.fail(g, 2, err)
		}
		slots, _, _ := a.buildSlots(ctx, reg, ps, true)
		picked, err := PickAccount(a.Stdin, a.Stdout, "Switch account", slots, a.useColor(g), a.now())
		if err != nil {
			return a.fail(g, 1, err)
		}
		provFilter = picked.Record.Provider
		target = picked.Record.ID
	case 1:
		if provFilter == "" && a.isProviderName(pos[0]) {
			if !a.IsTTY() {
				return a.fail(g, 2, fmt.Errorf("account target required for provider %q", pos[0]))
			}
			provFilter = strings.ToLower(pos[0])
			ps, err := a.selectedProviders(provFilter)
			if err != nil {
				return a.fail(g, 2, err)
			}
			slots, _, _ := a.buildSlots(ctx, reg, ps, true)
			picked, err := PickAccount(a.Stdin, a.Stdout, "Switch "+provFilter+" account", slots, a.useColor(g), a.now())
			if err != nil {
				return a.fail(g, 1, err)
			}
			target = picked.Record.ID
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
		return a.fail(g, 2, errors.New("usage: cliswap use [provider] <alias|email|id|->"))
	}

	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}
	p, err := a.providerByName(rec.Provider)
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

	res, err := p.Switch(ctx, rec.ID, opts)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":      true,
			"dry_run": *dryRun,
			"result":  res,
		})
	}
	if !g.Quiet {
		toLabel := res.ToDesc
		if toLabel == "" {
			toLabel = accountDisplayName(rec.Alias, rec.Email, rec.ID)
		}
		switch {
		case *dryRun:
			_, _ = fmt.Fprintf(a.Stdout, "[dry-run] would switch %s to %s\n", res.Provider, toLabel)
		case !res.Switched:
			_, _ = fmt.Fprintf(a.Stdout, "%s already active: %s\n", res.Provider, toLabel)
		case res.FromDesc != "":
			_, _ = fmt.Fprintf(a.Stdout, "Switched %s: %s -> %s\n", res.Provider, res.FromDesc, toLabel)
		default:
			_, _ = fmt.Fprintf(a.Stdout, "Switched %s -> %s\n", res.Provider, toLabel)
		}
	}
	for _, w := range res.Warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}

func (a *App) cmdAdd(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("add")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to adopt live session from (claude|agy)")
	aliasFlag := fs.String("alias", "", "short alias for the account")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true, "alias": true})); err != nil {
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
	rec, err := p.CaptureLive(ctx, strings.TrimSpace(*aliasFlag))
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{"ok": true, "account": rec})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Adopted %s account: %s (id: %s)\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID)
	}
	return 0
}

func (a *App) cmdLogin(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("login")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider to log into (claude|agy)")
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
		Activate:  *activate,
		Alias:     strings.TrimSpace(*aliasFlag),
	})
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{"ok": true, "account": rec})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Logged in %s account: %s (id: %s)\n", rec.Provider, accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID)
	}
	return 0
}

func (a *App) cmdRemove(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("remove")
	provFlag := fs.String("provider", "", "provider (claude|agy)")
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
		return a.fail(g, 2, errors.New("usage: cliswap remove [provider] <target> [--yes]"))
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
	provFlag := fs.String("provider", "", "provider (claude|agy)")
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
		return a.fail(g, 2, errors.New("usage: cliswap alias [provider] <target> <new-alias>"))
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
	provFlag := fs.String("provider", "claude", "provider supporting isolated sessions (claude)")
	shareHist := fs.Bool("share-history", a.Settings.ShareHistoryOnRun, "share Claude history and project dirs")
	if err := fs.Parse(reorderFlags(cliPart, map[string]bool{"provider": true})); err != nil {
		return 2
	}

	provName := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target string
	switch len(pos) {
	case 1:
		target = pos[0]
	case 2:
		if a.isProviderName(pos[0]) {
			provName = strings.ToLower(pos[0])
			target = pos[1]
		} else {
			return a.fail(g, 2, errors.New("usage: cliswap run [--provider claude] <target> -- [args...]"))
		}
	default:
		return a.fail(g, 2, errors.New("usage: cliswap run [--provider claude] <target> -- [args...]"))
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
	rec, err := a.resolveAccount(reg, p.Name(), target)
	if err != nil {
		return a.fail(g, 1, err)
	}

	exitCode, err := p.RunIsolated(ctx, rec, childArgs, *shareHist)
	if err != nil {
		if exitCode == 0 {
			exitCode = 1
		}
		return a.fail(g, exitCode, err)
	}
	return exitCode
}
