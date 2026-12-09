package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func (a *App) cmdInit(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("init")
	dryRun := fs.Bool("dry-run", false, "preview onboarding actions without modifying files")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	type initAction struct {
		Step   string `json:"step"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	var actions []initAction

	// 1) Starter config.json
	_, statErr := os.Stat(a.Paths.ConfigFile)
	cfgExists := statErr == nil
	switch {
	case cfgExists:
		actions = append(actions, initAction{Step: "config", Status: "ok", Detail: a.Paths.ConfigFile + " (already exists)"})
	case *dryRun:
		actions = append(actions, initAction{Step: "config", Status: "dry-run", Detail: "would create " + a.Paths.ConfigFile})
	default:
		if err := config.SaveSettings(a.Paths.ConfigFile, a.Settings); err != nil {
			return a.fail(g, 1, err)
		}
		actions = append(actions, initAction{Step: "config", Status: "created", Detail: a.Paths.ConfigFile})
	}

	// 2) Adopt live sessions per registered provider if present and not already managed.
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	for _, p := range a.Registry.All() {
		accts := reg.AccountsForProvider(p.Name())
		live, err := p.InspectLive(ctx, accts)
		if err != nil {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "warn", Detail: ScrubError(err)})
			continue
		}
		if !live.Found {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "skip", Detail: "no active login detected"})
			continue
		}
		if live.MatchedID != "" {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "ok", Detail: "already managed (" + live.MatchedID + ")"})
			continue
		}
		if *dryRun {
			desc := live.Email
			if desc == "" {
				desc = live.Source
			}
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "dry-run", Detail: "would adopt live session (" + desc + ")"})
			continue
		}
		rec, err := p.CaptureLive(ctx, "")
		if err != nil {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "warn", Detail: ScrubError(err)})
			continue
		}
		actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "adopted", Detail: accountDisplayName(rec.Alias, rec.Email, rec.ID)})
	}

	// 3) Warm live quotas concurrently for managed accounts (best-effort, non-fatal).
	var initSlots []provider.Slot
	if !*dryRun {
		if latestReg, rerr := a.Vault.LoadRegistry(); rerr == nil && len(latestReg.Accounts) > 0 {
			initSlots, _, _ = a.buildSlotsWithOptions(ctx, latestReg, a.Registry.All(), true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: false,
				ShowProgress: !g.JSON && !g.Quiet,
			})
		}
	}

	// 4) Read-only doctor summary.
	checks := a.collectDoctorChecks(ctx, "")
	hasFail := false
	for _, c := range checks {
		if c.Status == "fail" {
			hasFail = true
		}
	}

	if g.JSON {
		out := map[string]any{
			"ok":      !hasFail,
			"dry_run": *dryRun,
			"actions": actions,
			"checks":  checks,
		}
		if len(initSlots) > 0 {
			out["accounts"] = initSlots
		}
		code := writeJSON(a.Stdout, out)
		if hasFail {
			return 1
		}
		return code
	}

	pal := makePalette(a.useColor(g))
	_, _ = fmt.Fprintln(a.Stdout, "1) Onboarding")
	for _, act := range actions {
		_, _ = fmt.Fprintf(a.Stdout, "   [%s] %s: %s\n", act.Status, act.Step, act.Detail)
	}
	if len(initSlots) > 0 {
		now := a.now()
		_, _ = fmt.Fprintln(a.Stdout, "\n2) Live quotas")
		for _, s := range initSlots {
			name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
			_, _ = fmt.Fprintf(a.Stdout, "   %s  %s%s%s\n", RenderProviderTag(s.Record.Provider, pal), pal.bold, name, pal.reset)
			for _, ql := range RenderQuotaLines(s.Record.Provider, s.Quota, pal, now, "     ") {
				_, _ = fmt.Fprintln(a.Stdout, ql)
			}
		}
		_, _ = fmt.Fprintln(a.Stdout, "\n3) Health checks")
	} else {
		_, _ = fmt.Fprintln(a.Stdout, "\n2) Health checks")
	}
	a.renderDoctorChecks(checks, a.useColor(g))
	if hasFail {
		return 1
	}
	return 0
}

func (a *App) collectDoctorChecks(ctx context.Context, provFilter string) []provider.DoctorCheck {
	var checks []provider.DoctorCheck

	// Vault directory permissions.
	if info, err := os.Lstat(a.Paths.DataDir); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s does not exist yet", a.Paths.DataDir),
			Remediation: "subhop init",
		})
	} else if info.Mode()&os.ModeSymlink != 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir",
			Status:      "fail",
			Detail:      fmt.Sprintf("%s is a symlink", a.Paths.DataDir),
			Remediation: "Replace SUBHOP_HOME with a regular private directory (chmod 0700)",
		})
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir.perms",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s has permissive mode %04o (expected 0700)", a.Paths.DataDir, info.Mode().Perm()),
			Remediation: fmt.Sprintf("chmod 0700 %q", a.Paths.DataDir),
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "vault.dir",
			Status: "ok",
			Detail: fmt.Sprintf("%s (%04o)", a.Paths.DataDir, info.Mode().Perm()),
		})
	}

	// Sensitive vault files: encryption.key, config.json, registry.json.
	for _, item := range []struct {
		name string
		path string
	}{
		{"vault.encryption_key", a.Paths.EncryptionKey},
		{"vault.config", a.Paths.ConfigFile},
		{"vault.registry", a.Paths.RegistryFile},
	} {
		info, err := os.Lstat(item.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			checks = append(checks, provider.DoctorCheck{
				Name:   item.name,
				Status: "fail",
				Detail: ScrubError(err),
			})
			continue
		}
		if !info.Mode().IsRegular() {
			checks = append(checks, provider.DoctorCheck{
				Name:        item.name,
				Status:      "fail",
				Detail:      fmt.Sprintf("%s is not a regular file", item.path),
				Remediation: fmt.Sprintf("Remove symlink/special file at %q and run 'subhop rebuild'", item.path),
			})
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			checks = append(checks, provider.DoctorCheck{
				Name:        item.name,
				Status:      "warn",
				Detail:      fmt.Sprintf("%s has mode %04o (expected 0600)", item.path, info.Mode().Perm()),
				Remediation: fmt.Sprintf("chmod 0600 %q", item.path),
			})
			continue
		}
		checks = append(checks, provider.DoctorCheck{
			Name:   item.name,
			Status: "ok",
			Detail: fmt.Sprintf("%s (%04o)", filepath.Base(item.path), info.Mode().Perm()),
		})
	}

	// Pending switch journals (per-provider namespaced + legacy).
	if a.Vault != nil {
		journals, err := a.Vault.PendingJournals()
		if err != nil {
			checks = append(checks, provider.DoctorCheck{
				Name:        "vault.journal",
				Status:      "fail",
				Detail:      "corrupt journal file: " + ScrubError(err),
				Remediation: "Inspect backups with 'subhop backup list' then run 'subhop rebuild'",
			})
		} else {
			matched := 0
			for _, j := range journals {
				if provFilter != "" && !strings.EqualFold(j.Provider, provFilter) {
					continue
				}
				matched++
				checkName := "vault.journal"
				if j.Provider != "" {
					checkName = "vault.journal." + j.Provider
				}
				checks = append(checks, provider.DoctorCheck{
					Name:        checkName,
					Status:      "warn",
					Detail:      fmt.Sprintf("pending switch journal for %s (phase=%s, target=%s)", j.Provider, j.Phase, j.TargetID),
					Remediation: "subhop rebuild --recover-journal",
				})
			}
			if matched == 0 {
				checks = append(checks, provider.DoctorCheck{
					Name:   "vault.journal",
					Status: "ok",
					Detail: "no pending crash journal",
				})
			}
		}
	}

	// Load registry & check unresolved refresh intents.
	var reg *store.Registry
	if a.Vault != nil {
		var err error
		reg, err = a.Vault.LoadRegistry()
		if err != nil {
			checks = append(checks, provider.DoctorCheck{
				Name:        "vault.registry.parse",
				Status:      "fail",
				Detail:      ScrubError(err),
				Remediation: "subhop rebuild",
			})
			reg = store.NewRegistry()
		}
	} else {
		reg = store.NewRegistry()
	}

	ps, err := a.selectedProviders(provFilter)
	if err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:   "providers",
			Status: "fail",
			Detail: ScrubError(err),
		})
		return checks
	}

	for _, p := range ps {
		if a.Vault != nil {
			for _, acct := range reg.AccountsForProvider(p.Name()) {
				if intent, err := a.Vault.ReadRefreshIntent(p.Name(), acct.ID); err == nil && intent != nil {
					checks = append(checks, provider.DoctorCheck{
						Name:        fmt.Sprintf("vault.refresh_intent.%s.%s", p.Name(), acct.ID),
						Status:      "warn",
						Detail:      fmt.Sprintf("unresolved refresh intent since %s", intent.StartedAt.Format("2006-01-02T15:04:05Z")),
						Remediation: fmt.Sprintf("Re-authenticate %s account %s: subhop login --provider %s", p.Name(), accountDisplayName(acct.Alias, acct.Email, acct.ID), p.Name()),
					})
				}
			}
		}
		for _, c := range p.Doctor(ctx, reg) {
			c.Detail = ScrubSecrets(c.Detail)
			c.Remediation = ScrubSecrets(c.Remediation)
			checks = append(checks, c)
		}
	}
	return checks
}

func (a *App) renderDoctorChecks(checks []provider.DoctorCheck, useColor bool) {
	pal := makePalette(useColor)
	for _, c := range checks {
		tag := "[ok]"
		col := pal.green
		switch c.Status {
		case "warn":
			tag = "[warn]"
			col = pal.amber
		case "fail":
			tag = "[fail]"
			col = pal.red
		}
		_, _ = fmt.Fprintf(a.Stdout, "  %s%-6s%s %-30s %s\n", col, tag, pal.reset, c.Name, ScrubSecrets(c.Detail))
		if c.Remediation != "" {
			_, _ = fmt.Fprintf(a.Stdout, "         %sfix: %s%s\n", pal.dim, ScrubSecrets(c.Remediation), pal.reset)
		}
	}
}

func (a *App) cmdDoctor(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("doctor")
	provFlag := fs.String("provider", "", "limit provider checks to claude, agy, or codex")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	checks := a.collectDoctorChecks(ctx, *provFlag)
	okCount, warnCount, failCount := 0, 0, 0
	for _, c := range checks {
		switch c.Status {
		case "ok":
			okCount++
		case "warn":
			warnCount++
		case "fail":
			failCount++
		}
	}

	if g.JSON {
		rc := writeJSON(a.Stdout, map[string]any{
			"ok":      failCount == 0,
			"summary": map[string]int{"ok": okCount, "warn": warnCount, "fail": failCount},
			"checks":  checks,
		})
		if failCount > 0 {
			return 1
		}
		return rc
	}

	a.renderDoctorChecks(checks, a.useColor(g))
	_, _ = fmt.Fprintf(a.Stdout, "\nSummary: %d ok, %d warn, %d fail\n", okCount, warnCount, failCount)
	if failCount > 0 {
		return 1
	}
	return 0
}

func (a *App) cmdConfig(g GlobalFlags, args []string) int {
	fs := a.newFlagSet("config")
	initCfg := fs.Bool("init", false, "write starter config.json if missing")
	force := fs.Bool("force", false, "overwrite existing config.json when used with --init")
	pathOnly := fs.Bool("path", false, "print only the config file path")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	if *pathOnly {
		_, _ = fmt.Fprintln(a.Stdout, a.Paths.ConfigFile)
		return 0
	}

	_, statErr := os.Stat(a.Paths.ConfigFile)
	exists := statErr == nil
	created := false
	if *initCfg && (!exists || *force) {
		if err := config.SaveSettings(a.Paths.ConfigFile, config.DefaultSettings()); err != nil {
			return a.fail(g, 1, err)
		}
		exists = true
		created = true
	}

	settings, err := config.LoadSettings(a.Paths.ConfigFile)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"path":     a.Paths.ConfigFile,
			"data_dir": a.Paths.DataDir,
			"exists":   exists,
			"created":  created,
			"settings": settings,
		})
	}
	status := "missing (using defaults)"
	if created {
		status = "created"
	} else if exists {
		status = "present"
	}
	_, _ = fmt.Fprintf(a.Stdout, "Config file:      %s (%s)\n", a.Paths.ConfigFile, status)
	_, _ = fmt.Fprintf(a.Stdout, "Data directory:   %s\n", a.Paths.DataDir)
	_, _ = fmt.Fprintf(a.Stdout, "Encrypt vault:    %v\n", settings.EncryptSnapshots)
	_, _ = fmt.Fprintf(a.Stdout, "Agy storage mode: %s\n", settings.AgyStorageMode)
	_, _ = fmt.Fprintf(a.Stdout, "Agy desktop sync: %v\n", settings.AgyDesktopSync)
	_, _ = fmt.Fprintf(a.Stdout, "Auto reload:      %v\n", settings.AutoReload)
	_, _ = fmt.Fprintf(a.Stdout, "Rotate threshold: %d%% (min backup: %d%%)\n", settings.RotateThreshold, settings.MinBackupQuota)
	return 0
}

func (a *App) cmdExport(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("export")
	outFlag := fs.String("out", "", "output path for encrypted archive")
	outShort := fs.String("o", "", "output path for encrypted archive")
	provFlag := fs.String("provider", "", "export only accounts for one provider (claude|agy|codex)")
	provShort := fs.String("p", "", "export only accounts for one provider (claude|agy|codex)")
	passFile := fs.String("passphrase-file", "", "read passphrase from regular file")
	passStdin := fs.Bool("passphrase-stdin", false, "read passphrase from stdin")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"out": true, "o": true, "provider": true, "p": true, "passphrase-file": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.TrimSpace(*provFlag)
	if provFilter == "" {
		provFilter = strings.TrimSpace(*provShort)
	}
	if provFilter != "" {
		p, err := a.providerByName(provFilter)
		if err != nil {
			return a.fail(g, 2, err)
		}
		provFilter = p.Name()
	}

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		outPath = strings.TrimSpace(*outShort)
	}
	if outPath == "" && fs.NArg() > 0 {
		outPath = strings.TrimSpace(fs.Arg(0))
	}
	if outPath == "" {
		return a.fail(g, 2, errors.New("output path required (usage: subhop export [-p claude|agy] -o <file> [--passphrase-file <path> | --passphrase-stdin])"))
	}

	passphrase, err := ReadPassphrase(a.Stdin, a.Stderr, *passFile, *passStdin, a.Getenv, a.IsTTY(), true)
	if err != nil {
		return a.fail(g, 1, err)
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	res, err := store.ExportBundleWithOptions(a.Vault, passphrase, outPath, store.ExportOptions{Provider: provFilter})
	if err != nil {
		return a.fail(g, 1, err)
	}
	var warnings []string
	if res.Providers["claude"] > 0 {
		warnings = append(warnings, fmt.Sprintf("archive includes %d Claude account(s): Anthropic refresh tokens are single-use and must not be active on multiple machines simultaneously (use --provider agy for cross-machine sync)", res.Providers["claude"]))
	}
	if res.Providers["codex"] > 0 {
		warnings = append(warnings, fmt.Sprintf("archive includes %d Codex account(s): OpenAI OAuth refresh tokens are single-use and must not be active on multiple machines simultaneously", res.Providers["codex"]))
	}
	if g.JSON {
		out := map[string]any{
			"ok":        true,
			"path":      outPath,
			"format":    "subhop-export:v1",
			"count":     res.Count,
			"providers": res.Providers,
		}
		if provFilter != "" {
			out["provider"] = provFilter
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Exported %d account(s) to %s\n", res.Count, outPath)
	}
	return 0
}

func (a *App) cmdImport(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("import")
	inFlag := fs.String("in", "", "input path of encrypted archive")
	inShort := fs.String("i", "", "input path of encrypted archive")
	provFlag := fs.String("provider", "", "import only accounts for one provider (claude|agy|codex)")
	provShort := fs.String("p", "", "import only accounts for one provider (claude|agy|codex)")
	purge := fs.Bool("purge", false, "replace existing vault accounts (scoped to --provider when set) with imported archive")
	yes := fs.Bool("yes", false, "confirm destructive --purge without prompting")
	yesShort := fs.Bool("y", false, "confirm destructive --purge without prompting")
	passFile := fs.String("passphrase-file", "", "read passphrase from regular file")
	passStdin := fs.Bool("passphrase-stdin", false, "read passphrase from stdin")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"in": true, "i": true, "provider": true, "p": true, "passphrase-file": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.TrimSpace(*provFlag)
	if provFilter == "" {
		provFilter = strings.TrimSpace(*provShort)
	}
	if provFilter != "" {
		p, err := a.providerByName(provFilter)
		if err != nil {
			return a.fail(g, 2, err)
		}
		provFilter = p.Name()
	}

	inPath := strings.TrimSpace(*inFlag)
	if inPath == "" {
		inPath = strings.TrimSpace(*inShort)
	}
	if inPath == "" && fs.NArg() > 0 {
		inPath = strings.TrimSpace(fs.Arg(0))
	}
	if inPath == "" {
		return a.fail(g, 2, errors.New("input archive path required (usage: subhop import [-p claude|agy] <file> [--purge --yes])"))
	}

	if *purge {
		prompt := "Purge all existing vault accounts and replace from archive?"
		if provFilter != "" {
			prompt = fmt.Sprintf("Purge existing %s vault accounts and replace from archive?", provFilter)
		}
		ok, err := Confirm(a.Stdin, a.Stderr, prompt, *yes || *yesShort, a.IsTTY())
		if err != nil {
			return a.fail(g, 1, err)
		}
		if !ok {
			if g.JSON {
				return writeJSON(a.Stdout, map[string]any{"ok": true, "imported": 0, "cancelled": true})
			}
			_, _ = fmt.Fprintln(a.Stdout, "Cancelled.")
			return 0
		}
	}

	passphrase, err := ReadPassphrase(a.Stdin, a.Stderr, *passFile, *passStdin, a.Getenv, a.IsTTY(), false)
	if err != nil {
		return a.fail(g, 1, err)
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	res, err := store.ImportBundleWithOptions(a.Vault, passphrase, inPath, store.ImportOptions{
		Provider: provFilter,
		Purge:    *purge,
	})
	if err != nil {
		return a.fail(g, 1, err)
	}
	var warnings []string
	if res.Providers["claude"] > 0 {
		warnings = append(warnings, fmt.Sprintf("imported %d Claude account(s): Anthropic refresh tokens are single-use and must not be active on multiple machines simultaneously", res.Providers["claude"]))
	}
	if g.JSON {
		out := map[string]any{
			"ok":        true,
			"imported":  res.Imported,
			"skipped":   res.Skipped,
			"purged":    *purge,
			"providers": res.Providers,
		}
		if provFilter != "" {
			out["provider"] = provFilter
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Imported %d account(s) from %s\n", res.Imported, inPath)
	}
	return 0
}

func (a *App) cmdBackup(ctx context.Context, g GlobalFlags, args []string) int {
	sub := "list"
	rest := args
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		sub = strings.ToLower(rest[0])
		rest = rest[1:]
	}
	switch sub {
	case "list", "ls":
		fs := a.newFlagSet("backup list")
		provFlag := fs.String("provider", "", "filter backups by provider (claude|agy)")
		jsonOut := fs.Bool("json", g.JSON, "output JSON")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"provider": true})); err != nil {
			return 2
		}
		g.JSON = *jsonOut
		backups, err := a.Vault.ListBackups(strings.ToLower(strings.TrimSpace(*provFlag)))
		if err != nil {
			return a.fail(g, 1, err)
		}
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "backups": backups})
		}
		if len(backups) == 0 {
			_, _ = fmt.Fprintln(a.Stdout, "No backups found.")
			return 0
		}
		for _, b := range backups {
			_, _ = fmt.Fprintln(a.Stdout, b)
		}
		return 0

	case "create":
		fs := a.newFlagSet("backup create")
		provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider whose active snapshot to back up (claude|agy)")
		jsonOut := fs.Bool("json", g.JSON, "output JSON")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"provider": true})); err != nil {
			return 2
		}
		g.JSON = *jsonOut
		p, err := a.providerByName(*provFlag)
		if err != nil {
			return a.fail(g, 2, err)
		}
		reg, err := a.Vault.LoadRegistry()
		if err != nil {
			return a.fail(g, 1, err)
		}
		activeID := ""
		if live, err := p.InspectLive(ctx, reg.AccountsForProvider(p.Name())); err == nil && live.MatchedID != "" {
			activeID = live.MatchedID
		}
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}
		if activeID == "" {
			return a.fail(g, 1, fmt.Errorf("no active %s account found to back up", p.Name()))
		}
		snap, err := a.Vault.ReadSnapshot(p.Name(), activeID)
		if err != nil {
			return a.fail(g, 1, err)
		}
		rel, err := a.Vault.SaveBackup("active", p.Name(), snap)
		if err != nil {
			return a.fail(g, 1, err)
		}
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "provider": p.Name(), "account_id": activeID, "backup": rel})
		}
		_, _ = fmt.Fprintf(a.Stdout, "Created backup: %s\n", rel)
		return 0

	case "restore":
		return a.cmdRestore(ctx, g, rest)

	default:
		return a.fail(g, 2, fmt.Errorf("unknown backup subcommand %q (expected list, create, or restore)", sub))
	}
}

func (a *App) cmdRestore(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("restore")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider for the backup (claude|agy)")
	latest := fs.Bool("latest", false, "restore the newest backup for the provider")
	yes := fs.Bool("yes", false, "skip confirmation prompt")
	yesShort := fs.Bool("y", false, "skip confirmation prompt")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provName := strings.ToLower(strings.TrimSpace(*provFlag))
	var relPath string
	if fs.NArg() > 0 {
		relPath = strings.TrimSpace(fs.Arg(0))
	}
	if relPath == "" && *latest {
		backups, err := a.Vault.ListBackups(provName)
		if err != nil {
			return a.fail(g, 1, err)
		}
		if len(backups) == 0 {
			return a.fail(g, 1, errors.New("no backups available to restore"))
		}
		relPath = backups[0]
	}
	if relPath == "" {
		return a.fail(g, 2, errors.New("backup path or --latest is required (run 'subhop backup list')"))
	}
	if !strings.HasPrefix(relPath, "backups"+string(os.PathSeparator)) && !strings.HasPrefix(relPath, "backups/") {
		relPath = filepath.Join("backups", relPath)
	}
	if provName == "" {
		for _, cand := range a.Registry.Names() {
			if strings.Contains(relPath, "-"+cand+"-") {
				provName = cand
				break
			}
		}
	}
	p, err := a.providerByName(provName)
	if err != nil {
		return a.fail(g, 2, err)
	}

	ok, err := Confirm(a.Stdin, a.Stderr, fmt.Sprintf("Restore %s snapshot from %s into vault?", p.Name(), relPath), *yes || *yesShort, a.IsTTY())
	if err != nil {
		return a.fail(g, 1, err)
	}
	if !ok {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "restored": false, "cancelled": true})
		}
		_, _ = fmt.Fprintln(a.Stdout, "Cancelled.")
		return 0
	}

	raw, err := a.Vault.ReadBackup(relPath)
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := p.RebuildAccountFromSnapshot("restored", raw)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if err := a.Vault.ValidateID(rec.ID); err != nil {
		return a.fail(g, 1, err)
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	if err := a.Vault.WriteSnapshot(p.Name(), rec.ID, raw); err != nil {
		return a.fail(g, 1, err)
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	reg.UpsertAccount(rec)
	if err := a.Vault.SaveRegistry(reg); err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{"ok": true, "restored": true, "backup": relPath, "account": rec})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Restored %s account %s from %s (run 'subhop use %s %s' to activate)\n",
		p.Name(), accountDisplayName(rec.Alias, rec.Email, rec.ID), relPath, p.Name(), rec.ID)
	return 0
}

func (a *App) cmdRebuild(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("rebuild")
	recoverJournal := fs.Bool("recover-journal", false, "also recover any pending switch journal first")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	recovered := false
	if *recoverJournal {
		journals, err := a.Vault.PendingJournals()
		if err != nil {
			return a.fail(g, 1, err)
		}
		for _, j := range journals {
			p, err := a.providerByName(j.Provider)
			if err != nil {
				return a.fail(g, 1, err)
			}
			// RecoverJournal acquires ToolLock and re-reads its journal authoritatively under lock.
			if err := p.RecoverJournal(ctx, j); err != nil {
				return a.fail(g, 1, err)
			}
			recovered = true
		}
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	reg, warnings, err := a.Vault.RebuildRegistry(a.Registry.Names(), func(provName, id string, plaintext []byte) (store.AccountRecord, error) {
		p, ok := a.Registry.Get(provName)
		if !ok {
			return store.AccountRecord{}, fmt.Errorf("unknown provider %q", provName)
		}
		return p.RebuildAccountFromSnapshot(id, plaintext)
	})
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":                true,
			"recovered_journal": recovered,
			"accounts_count":    len(reg.Accounts),
			"warnings":          warnings,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Rebuilt registry with %d account(s).\n", len(reg.Accounts))
	if recovered {
		_, _ = fmt.Fprintln(a.Stdout, "Recovered pending switch journal.")
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}
