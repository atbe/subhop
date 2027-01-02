package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atbe/subhop/internal/autofailover"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

const autoTickLockTimeout = 100 * time.Millisecond

type autoTickOptions struct {
	Providers             []string
	Strategy              rank.Strategy
	Bucket                string
	TriggerPct            float64
	MinPct                float64
	MinGainPct            float64
	Cooldown              time.Duration
	MaxPerHour            int
	Reload                bool
	IncludeAPIKey         bool
	IncludeAPIKeyExplicit bool
	Include3P             bool
	Include3PExplicit     bool
	MuxKind               string
	Prompt                string
	NoPrompt              bool
	DryRun                bool
	Daemon                bool
	RespectCfgOn          bool
}

type autoProviderTickResult struct {
	Provider        string                 `json:"provider"`
	Decision        autofailover.Decision  `json:"decision"`
	Switched        bool                   `json:"switched"`
	DriftHealed     bool                   `json:"drift_healed,omitempty"`
	DriftHealReason string                 `json:"drift_heal_reason,omitempty"`
	CatchUpReloaded int                    `json:"catch_up_reloaded,omitempty"`
	PendingReloads  int                    `json:"pending_reloads,omitempty"`
	Result          *provider.SwitchResult `json:"result,omitempty"`
	Reload          *reloadOutcome         `json:"reload,omitempty"`
	ReloadNote      string                 `json:"reload_note,omitempty"`
	ReloadError     string                 `json:"reload_error,omitempty"`
	Error           string                 `json:"error,omitempty"`
}

type autoTickReport struct {
	OK               bool                     `json:"ok"`
	At               time.Time                `json:"at"`
	DryRun           bool                     `json:"dry_run"`
	Daemon           bool                     `json:"daemon,omitempty"`
	KillSwitched     bool                     `json:"kill_switched,omitempty"`
	LockedSkipped    bool                     `json:"locked_skipped,omitempty"`
	ConfigEnabled    bool                     `json:"config_enabled"`
	SwitchedCount    int                      `json:"switched_count"`
	DriftHealedCount int                      `json:"drift_healed_count,omitempty"`
	CatchUpReloaded  int                      `json:"catch_up_reloaded,omitempty"`
	Providers        []autoProviderTickResult `json:"providers"`
	Warnings         []string                 `json:"warnings,omitempty"`
	Note             string                   `json:"note,omitempty"`
}

func (a *App) autoKillSwitched() bool {
	if a == nil || a.Getenv == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(a.Getenv("SUBHOP_AUTO_DISABLE"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (a *App) autoStrategyFromSettings(s config.Settings) rank.Strategy {
	if st, err := rank.ParseStrategy(s.AutoStrategy); err == nil && strings.TrimSpace(s.AutoStrategy) != "" {
		return st
	}
	if st, err := rank.ParseStrategy(s.DefaultStrategy); err == nil && strings.TrimSpace(s.DefaultStrategy) != "" {
		return st
	}
	return rank.StrategyMostHeadroom
}

func (a *App) defaultAutoTickOptions(s config.Settings) autoTickOptions {
	var provs []string
	if strings.TrimSpace(s.AutoProviders) != "" {
		for _, part := range strings.Split(s.AutoProviders, ",") {
			if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
				provs = append(provs, p)
			}
		}
	}
	return autoTickOptions{
		Providers:     provs,
		Strategy:      a.autoStrategyFromSettings(s),
		Bucket:        strings.TrimSpace(s.AutoBucket),
		TriggerPct:    float64(s.AutoTriggerPct),
		MinPct:        float64(s.AutoMinPct),
		MinGainPct:    float64(s.AutoMinGainPct),
		Cooldown:      time.Duration(s.AutoCooldownSec) * time.Second,
		MaxPerHour:    s.AutoMaxSwitchesPerHour,
		Reload:        s.AutoFailoverReload,
		IncludeAPIKey: s.AutoIncludeAPIKey,
		Include3P:     s.AutoInclude3P,
		MuxKind:       "auto",
		Prompt:        mux.DefaultContinuationPrompt,
	}
}

func (a *App) serviceConfig(interval time.Duration) autofailover.ServiceConfig {
	binPath := ""
	if a.ExecutablePath != nil {
		p, err := a.ExecutablePath()
		if err == nil && strings.TrimSpace(p) != "" {
			if abs, aerr := filepath.Abs(p); aerr == nil {
				binPath = abs
			} else {
				binPath = p
			}
		}
	}
	if interval < autofailover.MinInterval {
		interval = time.Duration(a.Settings.AutoIntervalSec) * time.Second
	}
	if interval < autofailover.MinInterval {
		interval = autofailover.DefaultInterval
	}
	return autofailover.ServiceConfig{
		BinaryPath: binPath,
		SubhopHome: strings.TrimSpace(a.Getenv("SUBHOP_HOME")),
		HomeDir:    a.Paths.Home,
		DataDir:    a.Paths.DataDir,
		PathEnv:    a.Getenv("PATH"),
		Interval:   interval,
		RunCmd:     a.ServiceRunner,
	}
}

func (a *App) cmdAuto(ctx context.Context, g GlobalFlags, args []string) int {
	if len(args) == 0 {
		return a.cmdAutoStatus(ctx, g, nil)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if sub == "-h" || sub == "--help" || sub == "help" {
		printAutoHelp(a.Stdout)
		return 0
	}
	if strings.HasPrefix(sub, "-") {
		return a.cmdAutoStatus(ctx, g, args)
	}
	switch sub {
	case "status":
		return a.cmdAutoStatus(ctx, g, args[1:])
	case "tick":
		return a.cmdAutoTick(ctx, g, args[1:])
	case "run":
		return a.cmdAutoRun(ctx, g, args[1:])
	case "on", "enable":
		return a.cmdAutoToggle(ctx, g, true, args[1:])
	case "off", "disable":
		return a.cmdAutoToggle(ctx, g, false, args[1:])
	case "install":
		return a.cmdAutoInstall(ctx, g, args[1:])
	case "uninstall":
		return a.cmdAutoUninstall(ctx, g, args[1:])
	default:
		return a.fail(g, 2, fmt.Errorf("unknown auto subcommand %q (expected status, tick, run, on, off, install, or uninstall)", args[0]))
	}
}

func printAutoHelp(w interface{ Write([]byte) (int, error) }) {
	_, _ = fmt.Fprint(w, `subhop auto - automatic subscription limit detection and failover

Usage:
  subhop auto [status|tick|run|on|off|install|uninstall] [flags]

Subcommands:
  status     Show auto-failover config, daemon state, per-provider preview, and recent switches
  tick       Run one non-blocking limit check and failover pass (--dry-run, --daemon, --json)
  run        Run a foreground polling loop until SIGINT/SIGTERM (--interval 60s)
  on         Enable auto-failover in config.json (alias: enable; resumes installed daemon)
  off        Disable auto-failover in config.json (alias: disable; pauses installed daemon)
  install    Install user background scheduler (systemd --user on Linux, launchd on macOS)
  uninstall  Remove installed background scheduler

Kill Switch:
  SUBHOP_AUTO_DISABLE=1 immediately disables all auto-failover ticks without editing config.json.

Examples:
  subhop auto status
  subhop auto tick --dry-run
  subhop auto tick --provider agy --trigger-pct 1 --min-pct 5
  subhop auto run --interval 60s --provider agy,claude
  subhop auto install --interval 60s --provider all --include-3p
  subhop auto off
`)
}

type autoCommonFlags struct {
	providers     stringSliceFlag
	strategy      *string
	bucket        *string
	triggerPct    *float64
	minPct        *float64
	minGainPct    *float64
	cooldown      *time.Duration
	maxPerHour    *int
	reload        *bool
	noReload      *bool
	includeAPIKey *bool
	include3P     *bool
	muxKind       *string
	prompt        *string
	noPrompt      *bool
	dryRun        *bool
	daemon        *bool
	jsonOut       *bool
	noColor       *bool
	forceColor    *bool
}

func registerAutoPolicyFlags(fs *flag.FlagSet, g GlobalFlags, defaults autoTickOptions, includeDaemon bool) (*autoCommonFlags, map[string]bool) {
	cf := &autoCommonFlags{}
	fs.Var(&cf.providers, "provider", "target provider(s), comma-separated or repeatable (claude|agy|codex|grok|all)")
	cf.strategy = fs.String("strategy", string(defaults.Strategy), "ranking strategy (most-headroom|weekly-first|5h-first|priority-weekly-first)")
	cf.bucket = fs.String("bucket", defaults.Bucket, "optional quota bucket filter (gemini|claude|fable|claude/gpt|codex|grok)")
	cf.triggerPct = fs.Float64("trigger-pct", defaults.TriggerPct, "switch when active account remaining %% is at or below this value")
	cf.minPct = fs.Float64("min-pct", defaults.MinPct, "minimum remaining %% required on candidate account")
	cf.minGainPct = fs.Float64("min-gain-pct", defaults.MinGainPct, "minimum %% headroom gain over active account required to switch")
	cf.cooldown = fs.Duration("cooldown", defaults.Cooldown, "minimum time between automatic switches per provider")
	cf.maxPerHour = fs.Int("max-per-hour", defaults.MaxPerHour, "maximum automatic switches per provider in a rolling 1h window")
	cf.reload = fs.Bool("reload", defaults.Reload, "reload active/quota-stalled agy/codex/grok multiplexer panes after switching")
	cf.noReload = fs.Bool("no-reload", false, "skip reloading multiplexer panes after switching")
	cf.include3P = fs.Bool("include-3p", defaults.Include3P, "on agy, also auto-switch when 3p (Claude/GPT) quota runs out")
	cf.includeAPIKey = fs.Bool("include-api-key", defaults.IncludeAPIKey, "allow pay-per-token API-key fallback when no OAuth account is eligible (auto-returns to OAuth on recovery)")
	cf.muxKind = fs.String("mux", defaults.MuxKind, "multiplexer backend for reload (auto|rex|tmux)")
	cf.prompt = fs.String("prompt", defaults.Prompt, "continuation prompt sent after reload resume")
	cf.noPrompt = fs.Bool("no-prompt", false, "skip sending continuation prompt after reload resume")
	cf.dryRun = fs.Bool("dry-run", false, "evaluate failover decisions without switching or mutating state")
	if includeDaemon {
		cf.daemon = fs.Bool("daemon", false, "daemon mode: honor config auto_failover flag and stay quiet on no-ops")
	}
	cf.jsonOut = fs.Bool("json", g.JSON, "output JSON")
	cf.noColor = fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	cf.forceColor = fs.Bool("color", g.Color, "force ANSI colors")

	vf := map[string]bool{
		"provider":     true,
		"strategy":     true,
		"bucket":       true,
		"trigger-pct":  true,
		"min-pct":      true,
		"min-gain-pct": true,
		"cooldown":     true,
		"max-per-hour": true,
		"mux":          true,
		"prompt":       true,
	}
	return cf, vf
}

func (a *App) buildAutoTickOptions(fs *flag.FlagSet, cf *autoCommonFlags, base autoTickOptions) (autoTickOptions, error) {
	opts := base
	if len(cf.providers) > 0 {
		var provs []string
		for _, p := range cf.providers {
			low := strings.ToLower(strings.TrimSpace(p))
			if low == "" || low == "all" {
				provs = nil
				break
			}
			if _, err := a.providerByName(low); err != nil {
				return autoTickOptions{}, err
			}
			provs = append(provs, low)
		}
		opts.Providers = provs
	}
	st, err := rank.ParseStrategy(*cf.strategy)
	if err != nil {
		return autoTickOptions{}, err
	}
	opts.Strategy = st
	opts.Bucket = strings.ToLower(strings.TrimSpace(*cf.bucket))
	if *cf.triggerPct < 0 || *cf.triggerPct > 99 {
		return autoTickOptions{}, fmt.Errorf("--trigger-pct must be between 0 and 99 (got %v)", *cf.triggerPct)
	}
	if *cf.minPct <= 0 || *cf.minPct > 100 {
		return autoTickOptions{}, fmt.Errorf("--min-pct must be between 1 and 100 (got %v)", *cf.minPct)
	}
	if *cf.minGainPct <= 0 || *cf.minGainPct > 100 {
		return autoTickOptions{}, fmt.Errorf("--min-gain-pct must be between 1 and 100 (got %v)", *cf.minGainPct)
	}
	if *cf.cooldown < 30*time.Second || *cf.cooldown > 24*time.Hour {
		return autoTickOptions{}, fmt.Errorf("--cooldown must be between 30s and 24h (got %s)", *cf.cooldown)
	}
	if *cf.maxPerHour < 1 || *cf.maxPerHour > 60 {
		return autoTickOptions{}, fmt.Errorf("--max-per-hour must be between 1 and 60 (got %d)", *cf.maxPerHour)
	}
	opts.TriggerPct = *cf.triggerPct
	opts.MinPct = *cf.minPct
	opts.MinGainPct = *cf.minGainPct
	opts.Cooldown = *cf.cooldown
	opts.MaxPerHour = *cf.maxPerHour
	if *cf.noReload {
		opts.Reload = false
	} else if flagWasSet(fs, "reload") {
		opts.Reload = *cf.reload
	}
	if flagWasSet(fs, "include-api-key") {
		opts.IncludeAPIKey = *cf.includeAPIKey
		opts.IncludeAPIKeyExplicit = true
	}
	if flagWasSet(fs, "include-3p") {
		opts.Include3P = *cf.include3P
		opts.Include3PExplicit = true
	}
	opts.MuxKind = strings.TrimSpace(*cf.muxKind)
	opts.Prompt = *cf.prompt
	opts.NoPrompt = *cf.noPrompt
	opts.DryRun = *cf.dryRun
	if cf.daemon != nil && *cf.daemon {
		opts.Daemon = true
		opts.RespectCfgOn = true
	}
	return opts, nil
}

func (a *App) resolveAutoProviders(reg *store.Registry, filter []string) ([]provider.Provider, error) {
	if a.Registry == nil {
		return nil, errors.New("no providers configured")
	}
	if len(filter) > 0 {
		out := make([]provider.Provider, 0, len(filter))
		seen := make(map[string]bool, len(filter))
		for _, name := range filter {
			p, err := a.providerByName(name)
			if err != nil {
				return nil, err
			}
			if !seen[p.Name()] {
				seen[p.Name()] = true
				out = append(out, p)
			}
		}
		return out, nil
	}
	var out []provider.Provider
	for _, p := range a.Registry.All() {
		if len(reg.AccountsForProvider(p.Name())) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *App) executeAutoTick(ctx context.Context, opts autoTickOptions) (autoTickReport, error) {
	now := a.now()
	latestCfg := a.Settings
	if a.Paths.ConfigFile != "" {
		if loaded, err := config.LoadSettings(a.Paths.ConfigFile); err == nil {
			latestCfg = loaded
		}
	}
	rep := autoTickReport{
		OK:            true,
		At:            now,
		DryRun:        opts.DryRun,
		Daemon:        opts.Daemon,
		ConfigEnabled: latestCfg.AutoFailover,
	}

	if a.autoKillSwitched() {
		rep.KillSwitched = true
		rep.Note = "SUBHOP_AUTO_DISABLE is set; skipping auto-failover tick"
		return rep, nil
	}
	if opts.RespectCfgOn && !latestCfg.AutoFailover {
		rep.Note = "auto_failover is disabled in config.json (run 'subhop auto on')"
		return rep, nil
	}

	if a.Paths.AutoLock != "" {
		h, err := lock.AcquireFile(ctx, a.Paths.AutoLock, autoTickLockTimeout)
		if err != nil {
			if errors.Is(err, lock.ErrLockTimeout) {
				rep.LockedSkipped = true
				rep.Note = "another auto-failover tick is already running"
				return rep, nil
			}
			return rep, fmt.Errorf("acquire auto lock: %w", err)
		}
		defer func() { _ = h.Unlock() }()
	}

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return rep, err
	}
	if !opts.DryRun && a.Registry != nil {
		if len(opts.Providers) > 0 {
			if adoptPS, perr := a.resolveAutoProviders(reg, opts.Providers); perr == nil {
				reg = a.autoAdoptLiveProviders(ctx, reg, adoptPS)
			}
		} else {
			reg = a.autoAdoptLiveProviders(ctx, reg, a.Registry.All())
		}
	}
	ps, err := a.resolveAutoProviders(reg, opts.Providers)
	if err != nil {
		return rep, err
	}
	if len(ps) == 0 {
		rep.Note = "no saved accounts found"
		return rep, nil
	}

	st := autofailover.NewState()
	if a.Paths.AutoState != "" {
		loadedState, serr := autofailover.LoadState(a.Paths.AutoState)
		if serr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("auto state unreadable (%s); starting fresh", ScrubError(serr)))
		} else {
			st = loadedState
		}
	}

	// Strictly obey UsageCache freshness floors and 429 backoff (ForceRefresh=false, no ToolLock held).
	slots, liveByProv, fetchWarnings := a.buildSlotsWithOptions(ctx, reg, ps, true, quotaFetchOptions{
		AutoFetch:    true,
		AutoTick:     true,
		ForceRefresh: false,
		ShowProgress: false,
	})
	rep.Warnings = append(rep.Warnings, fetchWarnings...)

	includeAPIKey := opts.IncludeAPIKey
	if !opts.IncludeAPIKeyExplicit {
		includeAPIKey = latestCfg.AutoIncludeAPIKey
	}
	include3P := opts.Include3P
	if !opts.Include3PExplicit {
		include3P = latestCfg.AutoInclude3P
	}

	pol := autofailover.Policy{
		Enabled:              true,
		Strategy:             opts.Strategy,
		Bucket:               opts.Bucket,
		TriggerPct:           opts.TriggerPct,
		MinPct:               opts.MinPct,
		MinGainPct:           opts.MinGainPct,
		Cooldown:             opts.Cooldown,
		RateWindow:           autofailover.DefaultRateWindow,
		MaxSwitchesPerWindow: opts.MaxPerHour,
		IncludeAPIKey:        includeAPIKey,
		Include3P:            include3P,
	}

	stateDirty := false
	for _, p := range ps {
		accts, quotasByID := providerAccountsAndQuotas(p.Name(), reg, slots)
		live := liveByProv[p.Name()]
		activeID := ""
		if live.Found && !live.Wiped && !live.KeyringFileDrift && live.MatchedID != "" {
			activeID = live.MatchedID
		}

		// Self-heal stale background agy OAuth token clobbers (e.g. an old running agy process
		// refreshing an exhausted account's token and overwriting antigravity-oauth-token while
		// the vault's active account is already healthy) using lock-protected CAS guards so
		// concurrent manual `subhop use` or healthy logins are never overwritten and switch
		// cooldown/rate-cap budget is not consumed.
		driftHealed := false
		driftHealReason := ""
		vaultActiveID := strings.TrimSpace(reg.Providers[p.Name()].ActiveID)
		if !opts.DryRun && p.Name() == "agy" && live.Found && !live.Wiped && vaultActiveID != "" {
			if live.KeyringFileDrift && live.MatchedID == vaultActiveID {
				if shouldHeal, reason := autofailover.ShouldHealKeyringFileDrift(accts, quotasByID, vaultActiveID, pol); shouldHeal {
					swRes, serr := p.Switch(ctx, vaultActiveID, provider.SwitchOptions{
						Target:              a.defaultSwitchTarget(),
						SkipDisabled:        true,
						ExpectVaultActiveID: vaultActiveID,
						ExpectLiveID:        vaultActiveID,
					})
					if serr != nil {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s drift heal (%s): %s", p.Name(), reason, ScrubError(serr)))
					} else if swRes.Switched {
						rep.Warnings = append(rep.Warnings, swRes.Warnings...)
						activeID = vaultActiveID
						driftHealed = true
						driftHealReason = reason
						rep.DriftHealedCount++
					}
				}
			} else if !live.KeyringFileDrift && activeID != "" && activeID != vaultActiveID {
				if shouldHeal, reason := autofailover.ShouldHealStaleTokenDrift(accts, quotasByID, activeID, vaultActiveID, pol); shouldHeal {
					swRes, serr := p.Switch(ctx, vaultActiveID, provider.SwitchOptions{
						Target:              a.defaultSwitchTarget(),
						SkipDisabled:        true,
						ExpectVaultActiveID: vaultActiveID,
						ExpectLiveID:        activeID,
					})
					if serr != nil {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s drift heal (%s): %s", p.Name(), reason, ScrubError(serr)))
					} else if swRes.Switched {
						rep.Warnings = append(rep.Warnings, swRes.Warnings...)
						activeID = vaultActiveID
						driftHealed = true
						driftHealReason = reason
						rep.DriftHealedCount++
					}
				}
			}
		}

		staleSourceIDs := autofailover.ExhaustedAccountIDs(accts, quotasByID, pol)

		dec := autofailover.Evaluate(now, p.Name(), accts, quotasByID, activeID, st.Providers[p.Name()], pol)
		out := autoProviderTickResult{
			Provider:        p.Name(),
			Decision:        dec,
			DriftHealed:     driftHealed,
			DriftHealReason: driftHealReason,
		}

		if dec.ShouldSwitch && !opts.DryRun {
			swOpts := provider.SwitchOptions{
				Target:       a.defaultSwitchTarget(),
				SkipDisabled: true,
			}
			if vaultActiveID != "" {
				swOpts.ExpectVaultActiveID = vaultActiveID
			}
			if activeID != "" {
				swOpts.ExpectLiveID = activeID
			}
			swRes, serr := p.Switch(ctx, dec.TargetID, swOpts)
			if serr != nil {
				out.Error = ScrubError(serr)
				rep.OK = false
				rep.Providers = append(rep.Providers, out)
				continue
			}
			rep.Warnings = append(rep.Warnings, swRes.Warnings...)
			swCopy := swRes
			out.Result = &swCopy
			out.Switched = swRes.Switched

			reloadedCount := 0
			prevActive := autofailover.PrunePendingReloads(st.Providers[p.Name()].PendingReloads, now, "")
			prevIdleEligible := allowIdleDrainPaneIDs(prevActive)
			prevRecover := filterRecoverExitedPending(autofailover.PrunePendingReloads(st.Providers[p.Name()].PendingReloads, now, dec.TargetID))
			var deferredItems []autofailover.PendingReload
			var reloadReport *mux.Report
			if swRes.Switched && opts.Reload && (p.Name() == "agy" || p.Name() == "codex" || p.Name() == "grok") {
				prevHints := recoveryHintsFromPending(prevRecover)
				switchStaleSources := copyStringBoolMap(staleSourceIDs)
				if dec.ActiveID != "" {
					switchStaleSources[dec.ActiveID] = true
				}
				rOut, rerr := a.executeReload(ctx, reloadRequest{
					Provider:           p.Name(),
					ExpectedActiveID:   dec.TargetID,
					StaleSourceIDs:     switchStaleSources,
					MuxKind:            opts.MuxKind,
					Force:              false,
					IncludeIdlePaneIDs: prevIdleEligible,
					IncludeSelf:        false,
					RecoveryHints:      prevHints,
					Prompt:             opts.Prompt,
					NoPrompt:           opts.NoPrompt,
					DryRun:             false,
				})
				if rerr != nil {
					if isNoMuxAvailableError(rerr) {
						out.ReloadNote = "reload skipped (no terminal multiplexer active)"
					} else {
						out.ReloadError = ScrubError(rerr)
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s reload: %s", p.Name(), out.ReloadError))
					}
				} else {
					out.Reload = &rOut
					if rOut.Report != nil {
						reloadReport = rOut.Report
						reloadedCount = rOut.Report.Summary.Reloaded
						deferredItems = collectDeferredReloadItems(p.Name(), rOut.Report)
					}
				}
			}
			if swRes.Switched {
				rep.SwitchedCount++
				mergedPending := mergeCarriedRecoverExited(prevRecover, deferredItems, reloadReport)
				autofailover.RecordSwitch(&st, now, dec, reloadedCount)
				autofailover.QueuePendingReloadItems(&st, now, p.Name(), dec.TargetID, mergedPending)
				autofailover.RecordPaneReloads(&st, now, p.Name(), dec.TargetID, reloadedPaneIDs(reloadReport))
				out.PendingReloads = len(st.Providers[p.Name()].PendingReloads)
				stateDirty = true
			}
		} else if !opts.DryRun && (p.Name() == "agy" || p.Name() == "codex" || p.Name() == "grok") {
			prevPaneReloads := st.Providers[p.Name()].PaneReloads
			prunedPaneReloads := autofailover.PrunePaneReloads(prevPaneReloads, now, activeID)
			if !paneReloadsEqual(prevPaneReloads, prunedPaneReloads) {
				autofailover.SetPaneReloads(&st, p.Name(), prunedPaneReloads)
				stateDirty = true
			}

			activePayPerTokenHealthy := false
			if dec.ActiveIsAPIKey && activeID != "" {
				q, hasQ := quotasByID[activeID]
				if !hasQ || !rank.IsAuthError(q.Error) {
					activePayPerTokenHealthy = true
					for _, acct := range accts {
						if acct.ID == activeID && rank.IsPayGoAccount(acct) && hasQ && strings.TrimSpace(q.Error) != "" {
							activePayPerTokenHealthy = false
							break
						}
					}
				}
			}
			activeHealthy := dec.Action == autofailover.ActionHoldHealthy && activeID != "" &&
				((dec.ActivePct != nil && *dec.ActivePct > pol.TriggerPct) || activePayPerTokenHealthy)
			var (
				sharedMux       mux.Multiplexer
				sharedPanes     []mux.Pane
				sharedMuxLoaded bool
				sharedMuxErr    error
			)
			loadSharedMuxPanes := func() (mux.Multiplexer, []mux.Pane, error) {
				if sharedMuxLoaded {
					return sharedMux, sharedPanes, sharedMuxErr
				}
				sharedMuxLoaded = true
				m, merr := a.openMux(ctx, opts.MuxKind)
				if merr != nil {
					sharedMuxErr = merr
					return nil, nil, merr
				}
				panes, lerr := m.ListPanes(ctx, "")
				if lerr != nil {
					sharedMuxErr = lerr
					return nil, nil, lerr
				}
				if panes == nil {
					panes = []mux.Pane{}
				}
				sharedMux = m
				sharedPanes = panes
				return sharedMux, sharedPanes, nil
			}

			var drainedAttemptedIDs map[string]bool
			prevPending := st.Providers[p.Name()].PendingReloads
			if len(prevPending) > 0 {
				pruned := autofailover.PrunePendingReloads(prevPending, now, activeID)
				if !pendingReloadsEqual(prevPending, pruned) {
					autofailover.SetPendingReloads(&st, p.Name(), pruned)
					stateDirty = true
				}
				hasRecover := autofailover.HasRecoverExited(pruned)
				if len(pruned) > 0 && opts.Reload && (activeHealthy || (activeID != "" && hasRecover)) {
					toDrain := pruned
					var holdBack []autofailover.PendingReload
					recoverOnly := false
					if !activeHealthy {
						// Active quota is unavailable or low: only recover exited panes sitting at bare shell,
						// never reloading live running panes onto an unhealthy account.
						recoverOnly = true
						toDrain = make([]autofailover.PendingReload, 0, len(pruned))
						for _, item := range pruned {
							if item.RecoverExited {
								toDrain = append(toDrain, item)
							} else {
								holdBack = append(holdBack, item)
							}
						}
					}
					for _, item := range toDrain {
						if drainedAttemptedIDs == nil {
							drainedAttemptedIDs = make(map[string]bool, len(toDrain))
						}
						drainedAttemptedIDs[item.PaneID] = true
					}
					dm, dpanes, dmErr := loadSharedMuxPanes()
					var (
						rOut         *reloadOutcome
						remaining    []autofailover.PendingReload
						exhaustedIDs []string
						catchUpErr   error
					)
					if dmErr != nil {
						remaining = toDrain
						catchUpErr = dmErr
					} else {
						rOut, remaining, exhaustedIDs, catchUpErr = a.drainPendingReloads(ctx, p.Name(), activeID, staleSourceIDs, toDrain, opts, recoverOnly, dm, dpanes)
					}
					if catchUpErr != nil {
						if !isNoMuxAvailableError(catchUpErr) {
							out.ReloadError = ScrubError(catchUpErr)
							rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s deferred reload: %s", p.Name(), out.ReloadError))
						}
					} else {
						if rOut != nil {
							out.Reload = rOut
							if rOut.Report != nil && rOut.Report.Summary.Reloaded > 0 {
								out.CatchUpReloaded = rOut.Report.Summary.Reloaded
								rep.CatchUpReloaded += rOut.Report.Summary.Reloaded
								autofailover.RecordPaneReloads(&st, now, p.Name(), activeID, reloadedPaneIDs(rOut.Report))
								stateDirty = true
							}
						}
						if len(exhaustedIDs) > 0 && activeID != "" {
							autofailover.RecordPaneReloads(&st, now, p.Name(), activeID, exhaustedIDs)
							stateDirty = true
						}
						merged := make([]autofailover.PendingReload, 0, len(remaining)+len(holdBack))
						merged = append(merged, remaining...)
						merged = append(merged, holdBack...)
						if !pendingReloadsEqual(pruned, merged) {
							autofailover.SetPendingReloads(&st, p.Name(), merged)
							stateDirty = true
						}
					}
				}
			}

			// Healthy-tick stalled-pane catch-up: if the active account is healthy (for example
			// after a prior switch left idle panes on the old token, or after a manual switch),
			// roll over any newly quota-stalled pane at most once per active account ID.
			if activeHealthy && opts.Reload {
				excludeIDs := autofailover.ReloadedPaneIDsForAccount(st.Providers[p.Name()].PaneReloads, now, activeID)
				for _, item := range st.Providers[p.Name()].PendingReloads {
					if excludeIDs == nil {
						excludeIDs = make(map[string]bool)
					}
					excludeIDs[item.PaneID] = true
				}
				for pid := range drainedAttemptedIDs {
					if excludeIDs == nil {
						excludeIDs = make(map[string]bool)
					}
					excludeIDs[pid] = true
				}
				sm, spanes, smErr := loadSharedMuxPanes()
				var (
					stalledOut reloadOutcome
					stalledErr error
				)
				if smErr != nil {
					stalledErr = smErr
				} else {
					stalledOut, stalledErr = a.executeReload(ctx, reloadRequest{
						Provider:         p.Name(),
						ExpectedActiveID: activeID,
						StaleSourceIDs:   staleSourceIDs,
						MuxKind:          opts.MuxKind,
						Mux:              sm,
						Panes:            spanes,
						ExcludePaneIDs:   excludeIDs,
						Force:            false,
						IncludeIdle:      false,
						IncludeSelf:      false,
						Prompt:           opts.Prompt,
						NoPrompt:         opts.NoPrompt,
						DryRun:           false,
					})
				}
				if stalledErr != nil {
					if !isNoMuxAvailableError(stalledErr) && out.ReloadError == "" {
						out.ReloadError = ScrubError(stalledErr)
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s stalled catch-up reload: %s", p.Name(), out.ReloadError))
					}
				} else if stalledOut.Report != nil {
					if stalledOut.Report.Summary.Reloaded > 0 {
						out.CatchUpReloaded += stalledOut.Report.Summary.Reloaded
						rep.CatchUpReloaded += stalledOut.Report.Summary.Reloaded
						autofailover.RecordPaneReloads(&st, now, p.Name(), activeID, reloadedPaneIDs(stalledOut.Report))
						stateDirty = true
					}
					if recoverItems := collectRecoverExitedItems(p.Name(), stalledOut.Report); len(recoverItems) > 0 {
						mergedPending := appendPendingReloads(st.Providers[p.Name()].PendingReloads, recoverItems, activeID, now)
						autofailover.SetPendingReloads(&st, p.Name(), mergedPending)
						stateDirty = true
					}
					if nonExitFailed := failedWithoutExitPaneIDs(stalledOut.Report); len(nonExitFailed) > 0 {
						autofailover.RecordPaneReloadFailures(&st, now, p.Name(), activeID, nonExitFailed)
						stateDirty = true
					}
					if stalledOut.Report.Summary.Reloaded > 0 || stalledOut.Report.Summary.Failed > 0 {
						if out.Reload == nil {
							sCopy := stalledOut
							out.Reload = &sCopy
						} else if out.Reload.Report != nil {
							mergedRep := mergeMuxReports(out.Reload.Report, stalledOut.Report)
							out.Reload.Report = &mergedRep
						}
					}
				}
			}
			out.PendingReloads = len(st.Providers[p.Name()].PendingReloads)
		}
		rep.Providers = append(rep.Providers, out)
	}

	if !opts.DryRun {
		// Proactively sync local provider config (e.g. Claude approvedAccountMoves
		// and settings.json switch-dialog suppression env vars) after failover
		// decisions so upgrades converge on the first tick without delaying switches.
		for _, p := range ps {
			if sp, ok := p.(provider.AccountSyncProvider); ok {
				if serr := sp.SyncLocalConfig(ctx); serr != nil {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("sync %s local config: %s", p.Name(), ScrubError(serr)))
				}
			}
		}
	}

	if stateDirty && !opts.DryRun && a.Paths.AutoState != "" {
		if serr := autofailover.SaveState(a.Paths.AutoState, st); serr != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("persist auto state: %s", ScrubError(serr)))
		}
	}
	return rep, nil
}

func isNoMuxAvailableError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "no supported terminal multiplexer") ||
		strings.Contains(low, "not found in path") ||
		strings.Contains(low, "no server running") ||
		strings.Contains(low, "failed to connect to server")
}

func isDeferrableReloadResult(r mux.PaneResult) bool {
	if r.Status == mux.StatusFailed {
		return true
	}
	if r.Status != mux.StatusSkipped {
		return false
	}
	if r.State == mux.StateBusy {
		return true
	}
	return strings.Contains(strings.ToLower(r.Reason), "unsent draft")
}

func collectDeferredReloadItems(provName string, rep *mux.Report) []autofailover.PendingReload {
	if rep == nil || len(rep.Results) == 0 {
		return nil
	}
	var out []autofailover.PendingReload
	for _, r := range rep.Results {
		if isDeferrableReloadResult(r) && strings.TrimSpace(r.PaneID) != "" {
			item := autofailover.PendingReload{
				PaneID:         r.PaneID,
				AllowIdleDrain: r.State == mux.StateBusy,
				RecoverExited:  r.Status == mux.StatusFailed && r.ExitSent,
				Executable:     r.Executable,
				ConversationID: r.ConversationID,
				PreservedFlags: mux.SanitizePersistedFlags(provName, r.PreservedFlags),
			}
			out = append(out, item)
		}
	}
	return out
}

func filterRecoverExitedPending(pending []autofailover.PendingReload) []autofailover.PendingReload {
	var out []autofailover.PendingReload
	for _, item := range pending {
		if item.RecoverExited {
			out = append(out, item)
		}
	}
	return out
}

// mergeCarriedRecoverExited merges previous RecoverExited hints into the post-switch
// deferred queue, preserving Attempts counts and never silently dropping unrecovered
// exited panes when reload is disabled or transiently fails.
func mergeCarriedRecoverExited(
	prevRecover []autofailover.PendingReload,
	newDeferred []autofailover.PendingReload,
	rep *mux.Report,
) []autofailover.PendingReload {
	if len(prevRecover) == 0 {
		return newDeferred
	}
	prevByID := make(map[string]autofailover.PendingReload, len(prevRecover))
	for _, p := range prevRecover {
		prevByID[p.PaneID] = p
	}
	repByID := make(map[string]mux.PaneResult)
	if rep != nil {
		for _, r := range rep.Results {
			repByID[r.PaneID] = r
		}
	}

	out := make([]autofailover.PendingReload, 0, len(newDeferred)+len(prevRecover))
	seen := make(map[string]bool, len(newDeferred)+len(prevRecover))
	for _, item := range newDeferred {
		if prev, had := prevByID[item.PaneID]; had {
			// Preserve prior attempt counter (and increment on repeat failure) so MaxPendingReloadAttempts still bounds retries.
			item.Attempts = prev.Attempts + 1
			if item.Executable == "" {
				item.Executable = prev.Executable
			}
			if item.ConversationID == "" {
				item.ConversationID = prev.ConversationID
			}
			if len(item.PreservedFlags) == 0 {
				item.PreservedFlags = prev.PreservedFlags
			}
			if item.Attempts >= autofailover.MaxPendingReloadAttempts {
				seen[item.PaneID] = true
				continue
			}
		}
		seen[item.PaneID] = true
		out = append(out, item)
	}
	for _, prev := range prevRecover {
		if seen[prev.PaneID] {
			continue
		}
		if r, inspected := repByID[prev.PaneID]; inspected {
			if r.Status == mux.StatusReloaded || r.State == mux.StateOther {
				// Either recovered cleanly or confirmed no longer a recoverable exited pane (e.g. user moved on).
				continue
			}
		}
		out = append(out, prev)
	}
	return out
}

func recoveryHintsFromPending(pending []autofailover.PendingReload) map[string]mux.RecoveryHint {
	var hints map[string]mux.RecoveryHint
	for _, item := range pending {
		if !item.RecoverExited {
			continue
		}
		if hints == nil {
			hints = make(map[string]mux.RecoveryHint)
		}
		hints[item.PaneID] = mux.RecoveryHint{
			Executable:     item.Executable,
			ConversationID: item.ConversationID,
			PreservedFlags: item.PreservedFlags,
		}
	}
	return hints
}

func allowIdleDrainPaneIDs(pending []autofailover.PendingReload) map[string]bool {
	var ids map[string]bool
	for _, item := range pending {
		if !item.AllowIdleDrain || strings.TrimSpace(item.PaneID) == "" {
			continue
		}
		if ids == nil {
			ids = make(map[string]bool)
		}
		ids[item.PaneID] = true
	}
	return ids
}

func pendingReloadsEqual(a, b []autofailover.PendingReload) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].PaneID != b[i].PaneID ||
			a[i].TargetID != b[i].TargetID ||
			a[i].Attempts != b[i].Attempts ||
			a[i].AllowIdleDrain != b[i].AllowIdleDrain ||
			a[i].RecoverExited != b[i].RecoverExited ||
			a[i].Executable != b[i].Executable ||
			a[i].ConversationID != b[i].ConversationID ||
			len(a[i].PreservedFlags) != len(b[i].PreservedFlags) {
			return false
		}
		for j := range a[i].PreservedFlags {
			if a[i].PreservedFlags[j] != b[i].PreservedFlags[j] {
				return false
			}
		}
	}
	return true
}

func paneReloadsEqual(a, b map[string]autofailover.PaneReloadRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va.AccountID != vb.AccountID || va.FailedAttempts != vb.FailedAttempts || !va.ReloadedAt.Equal(vb.ReloadedAt) {
			return false
		}
	}
	return true
}

func reloadedPaneIDs(rep *mux.Report) []string {
	if rep == nil || len(rep.Results) == 0 {
		return nil
	}
	var ids []string
	for _, r := range rep.Results {
		if r.Status == mux.StatusReloaded && strings.TrimSpace(r.PaneID) != "" {
			ids = append(ids, r.PaneID)
		}
	}
	return ids
}

func failedWithoutExitPaneIDs(rep *mux.Report) []string {
	if rep == nil || len(rep.Results) == 0 {
		return nil
	}
	var ids []string
	for _, r := range rep.Results {
		if r.Status == mux.StatusFailed && !r.ExitSent && strings.TrimSpace(r.PaneID) != "" {
			ids = append(ids, r.PaneID)
		}
	}
	return ids
}

func collectRecoverExitedItems(provName string, rep *mux.Report) []autofailover.PendingReload {
	if rep == nil || len(rep.Results) == 0 {
		return nil
	}
	var out []autofailover.PendingReload
	for _, r := range rep.Results {
		if r.Status == mux.StatusFailed && r.ExitSent && strings.TrimSpace(r.PaneID) != "" {
			out = append(out, autofailover.PendingReload{
				PaneID:         r.PaneID,
				RecoverExited:  true,
				Executable:     r.Executable,
				ConversationID: r.ConversationID,
				PreservedFlags: mux.SanitizePersistedFlags(provName, r.PreservedFlags),
			})
		}
	}
	return out
}

func appendPendingReloads(existing, extra []autofailover.PendingReload, targetID string, now time.Time) []autofailover.PendingReload {
	if len(extra) == 0 {
		return existing
	}
	out := make([]autofailover.PendingReload, 0, len(existing)+len(extra))
	seen := make(map[string]bool, len(existing)+len(extra))
	for _, item := range existing {
		seen[item.PaneID] = true
		out = append(out, item)
	}
	for _, item := range extra {
		pid := strings.TrimSpace(item.PaneID)
		if pid == "" || seen[pid] {
			continue
		}
		seen[pid] = true
		item.PaneID = pid
		item.TargetID = strings.TrimSpace(targetID)
		if item.QueuedAt.IsZero() {
			item.QueuedAt = now.UTC()
		}
		out = append(out, item)
	}
	return out
}

func mergeMuxReports(base, extra *mux.Report) mux.Report {
	if base == nil && extra == nil {
		return mux.Report{}
	}
	if base == nil {
		return *extra
	}
	if extra == nil {
		return *base
	}
	out := *base
	seen := make(map[string]bool, len(base.Results))
	for _, r := range base.Results {
		seen[r.PaneID] = true
	}
	out.Results = append([]mux.PaneResult(nil), base.Results...)
	for _, r := range extra.Results {
		if seen[r.PaneID] {
			continue
		}
		seen[r.PaneID] = true
		out.Results = append(out.Results, r)
	}
	out.Summary = mux.Summary{TotalPanes: len(out.Results)}
	for _, r := range out.Results {
		if r.State != mux.StateOther || r.Status == mux.StatusReloaded || r.Status == mux.StatusWouldReload {
			out.Summary.MatchedPanes++
			if out.Provider == "agy" {
				out.Summary.AgyPanes++
			}
		}
		switch r.Status {
		case mux.StatusReloaded:
			out.Summary.Reloaded++
		case mux.StatusWouldReload:
			out.Summary.WouldReload++
		case mux.StatusSkipped:
			out.Summary.Skipped++
		case mux.StatusFailed:
			out.Summary.Failed++
		}
	}
	return out
}

// drainPendingReloads attempts a non-force reload only on panes that were previously
// busy, draft-holding, or failed after /exit when a failover switch ran, recovering
// late-exited panes via RecoveryHints and pruning closed or succeeded panes.
func (a *App) drainPendingReloads(
	ctx context.Context,
	provName string,
	activeID string,
	staleSourceIDs map[string]bool,
	pending []autofailover.PendingReload,
	opts autoTickOptions,
	recoverOnly bool,
	m mux.Multiplexer,
	livePanes []mux.Pane,
) (*reloadOutcome, []autofailover.PendingReload, []string, error) {
	if m == nil {
		var err error
		m, err = a.openMux(ctx, opts.MuxKind)
		if err != nil {
			return nil, pending, nil, err
		}
	}
	if livePanes == nil {
		var err error
		livePanes, err = m.ListPanes(ctx, "")
		if err != nil {
			return nil, pending, nil, err
		}
	}
	liveSet := make(map[string]bool, len(livePanes))
	for _, lp := range livePanes {
		liveSet[lp.ID] = true
	}

	livePending := make([]autofailover.PendingReload, 0, len(pending))
	liveIDs := make([]string, 0, len(pending))
	for _, item := range pending {
		if liveSet[item.PaneID] {
			livePending = append(livePending, item)
			liveIDs = append(liveIDs, item.PaneID)
		}
	}
	if len(liveIDs) == 0 {
		return nil, nil, nil, nil
	}

	// Drain deferred panes cleanly: only panes previously observed busy (AllowIdleDrain)
	// may be reloaded once they finish into StateIdle. Panes queued due to a transient
	// capture failure or unsent draft on a stalled pane are never restarted if idle.
	var idleDrainIDs map[string]bool
	if !recoverOnly {
		idleDrainIDs = allowIdleDrainPaneIDs(livePending)
	}
	rOut, rerr := a.executeReload(ctx, reloadRequest{
		Provider:           provName,
		ExpectedActiveID:   activeID,
		StaleSourceIDs:     staleSourceIDs,
		MuxKind:            opts.MuxKind,
		Mux:                m,
		Panes:              livePanes,
		PaneIDs:            liveIDs,
		Force:              false,
		IncludeIdlePaneIDs: idleDrainIDs,
		IncludeSelf:        false,
		RecoverOnly:        recoverOnly,
		RecoveryHints:      recoveryHintsFromPending(livePending),
		Prompt:             opts.Prompt,
		NoPrompt:           opts.NoPrompt,
		DryRun:             false,
	})
	if rerr != nil {
		return nil, livePending, nil, rerr
	}

	byID := make(map[string]mux.PaneResult, len(liveIDs))
	if rOut.Report != nil {
		for _, res := range rOut.Report.Results {
			byID[res.PaneID] = res
		}
	}

	remaining := make([]autofailover.PendingReload, 0, len(livePending))
	var exhaustedIDs []string
	for _, item := range livePending {
		res, ok := byID[item.PaneID]
		if !ok {
			continue
		}
		if res.Status == mux.StatusReloaded {
			continue
		}
		if recoverOnly && res.Status == mux.StatusSkipped && res.State != mux.StateOther {
			// Pane is still running agy/codex while active account is unhealthy: keep pending for a healthy tick.
			remaining = append(remaining, item)
			continue
		}
		if res.Status == mux.StatusFailed {
			item.Attempts++
			if res.ExitSent {
				item.RecoverExited = true
				if res.Executable != "" {
					item.Executable = res.Executable
				}
				if res.ConversationID != "" {
					item.ConversationID = res.ConversationID
				}
				if len(res.PreservedFlags) > 0 {
					item.PreservedFlags = mux.SanitizePersistedFlags(provName, res.PreservedFlags)
				}
			}
			if item.Attempts < autofailover.MaxPendingReloadAttempts {
				remaining = append(remaining, item)
			} else {
				exhaustedIDs = append(exhaustedIDs, item.PaneID)
			}
			continue
		}
		if res.State == mux.StateOther {
			continue
		}
		if isDeferrableReloadResult(res) {
			if res.State == mux.StateBusy {
				item.AllowIdleDrain = true
			}
			remaining = append(remaining, item)
		}
	}
	if len(remaining) == 0 {
		return &rOut, nil, exhaustedIDs, nil
	}
	return &rOut, remaining, exhaustedIDs, nil
}

func (a *App) cmdAutoTick(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("auto tick")
	defaults := a.defaultAutoTickOptions(a.Settings)
	cf, vf := registerAutoPolicyFlags(fs, g, defaults, true)
	if err := fs.Parse(reorderFlags(args, vf)); err != nil {
		return 2
	}
	g.JSON = *cf.jsonOut
	g.NoColor = *cf.noColor
	g.Color = *cf.forceColor
	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	opts, err := a.buildAutoTickOptions(fs, cf, defaults)
	if err != nil {
		return a.fail(g, 2, err)
	}
	rep, err := a.executeAutoTick(ctx, opts)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		code := writeJSON(a.Stdout, rep)
		if code != 0 {
			return code
		}
		if !rep.OK {
			return 1
		}
		return 0
	}
	if !g.Quiet && (!opts.Daemon || rep.SwitchedCount > 0 || rep.DriftHealedCount > 0 || rep.CatchUpReloaded > 0 || !rep.OK) {
		a.printAutoTickReport(g, rep)
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func (a *App) cmdAutoRun(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("auto run")
	defaults := a.defaultAutoTickOptions(a.Settings)
	intervalFlag := fs.Duration("interval", time.Duration(a.Settings.AutoIntervalSec)*time.Second, "polling interval between failover checks (min 15s)")
	maxTicks := fs.Int("max-ticks", 0, "optional maximum number of ticks before exiting (0 = run until interrupted)")
	cf, vf := registerAutoPolicyFlags(fs, g, defaults, false)
	vf["interval"] = true
	vf["max-ticks"] = true
	if err := fs.Parse(reorderFlags(args, vf)); err != nil {
		return 2
	}
	g.JSON = *cf.jsonOut
	g.NoColor = *cf.noColor
	g.Color = *cf.forceColor
	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	if *intervalFlag < autofailover.MinInterval {
		return a.fail(g, 2, fmt.Errorf("--interval must be at least %s (got %s)", autofailover.MinInterval, *intervalFlag))
	}
	opts, err := a.buildAutoTickOptions(fs, cf, defaults)
	if err != nil {
		return a.fail(g, 2, err)
	}

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !g.JSON && !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "subhop auto run started (interval=%s, trigger<=%.0f%%, min>=%.0f%%, gain>=%.0f%%, cooldown=%s, reload=%v)\n",
			*intervalFlag, opts.TriggerPct, opts.MinPct, opts.MinGainPct, opts.Cooldown, opts.Reload)
	}

	ticker := time.NewTicker(*intervalFlag)
	defer ticker.Stop()

	ticks := 0
	for {
		rep, terr := a.executeAutoTick(runCtx, opts)
		if terr != nil {
			if runCtx.Err() != nil {
				return 0
			}
			if g.JSON {
				_ = writeJSON(a.Stdout, map[string]any{"ok": false, "at": a.now(), "error": ScrubError(terr)})
			} else {
				_, _ = fmt.Fprintf(a.Stderr, "[%s] auto tick error: %s\n", a.now().Format(time.RFC3339), ScrubError(terr))
			}
		} else {
			if g.JSON {
				_ = writeJSON(a.Stdout, rep)
			} else if !g.Quiet && (ticks == 0 || rep.SwitchedCount > 0 || rep.DriftHealedCount > 0 || rep.CatchUpReloaded > 0 || !rep.OK || rep.KillSwitched) {
				a.printAutoTickReport(g, rep)
			}
		}
		ticks++
		if *maxTicks > 0 && ticks >= *maxTicks {
			return 0
		}
		select {
		case <-runCtx.Done():
			if !g.JSON && !g.Quiet {
				_, _ = fmt.Fprintln(a.Stdout, "subhop auto run stopped")
			}
			return 0
		case <-ticker.C:
		}
	}
}

func (a *App) cmdAutoStatus(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("auto status")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	settings := a.Settings
	if a.Paths.ConfigFile != "" {
		if loaded, err := config.LoadSettings(a.Paths.ConfigFile); err == nil {
			settings = loaded
		}
	}
	svcCfg := a.serviceConfig(time.Duration(settings.AutoIntervalSec) * time.Second)
	svcStatus, svcErr := autofailover.QueryService(ctx, svcCfg)
	if svcErr != nil {
		svcStatus.Detail = ScrubError(svcErr)
	}

	st := autofailover.NewState()
	if a.Paths.AutoState != "" {
		if loaded, err := autofailover.LoadState(a.Paths.AutoState); err == nil {
			st = loaded
		}
	}

	// Read-only cache-backed preview (zero network calls, instant status).
	var previews []autofailover.Decision
	if a.Vault != nil {
		if reg, err := a.Vault.LoadRegistry(); err == nil {
			opts := a.defaultAutoTickOptions(settings)
			if ps, perr := a.resolveAutoProviders(reg, opts.Providers); perr == nil && len(ps) > 0 {
				slots, liveByProv, _ := a.buildSlotsWithOptions(ctx, reg, ps, true, quotaFetchOptions{
					AutoFetch:    false,
					ForceRefresh: false,
					ShowProgress: false,
				})
				now := a.now()
				pol := autofailover.Policy{
					Enabled:              settings.AutoFailover && !a.autoKillSwitched(),
					Strategy:             opts.Strategy,
					Bucket:               opts.Bucket,
					TriggerPct:           opts.TriggerPct,
					MinPct:               opts.MinPct,
					MinGainPct:           opts.MinGainPct,
					Cooldown:             opts.Cooldown,
					RateWindow:           autofailover.DefaultRateWindow,
					MaxSwitchesPerWindow: opts.MaxPerHour,
					IncludeAPIKey:        opts.IncludeAPIKey,
					Include3P:            opts.Include3P,
				}
				for _, p := range ps {
					accts, quotasByID := providerAccountsAndQuotas(p.Name(), reg, slots)
					live := liveByProv[p.Name()]
					activeID := ""
					if live.Found && !live.Wiped && !live.KeyringFileDrift && live.MatchedID != "" {
						activeID = live.MatchedID
					}
					previews = append(previews, autofailover.Evaluate(now, p.Name(), accts, quotasByID, activeID, st.Providers[p.Name()], pol))
				}
			}
		}
	}

	recent := st.History
	if len(recent) > 5 {
		recent = recent[len(recent)-5:]
	}

	killSwitched := a.autoKillSwitched()
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":            true,
			"enabled":       settings.AutoFailover && !killSwitched,
			"config_on":     settings.AutoFailover,
			"kill_switched": killSwitched,
			"policy": map[string]any{
				"providers":            settings.AutoProviders,
				"strategy":             string(a.autoStrategyFromSettings(settings)),
				"bucket":               settings.AutoBucket,
				"trigger_pct":          settings.AutoTriggerPct,
				"min_pct":              settings.AutoMinPct,
				"min_gain_pct":         settings.AutoMinGainPct,
				"cooldown_sec":         settings.AutoCooldownSec,
				"max_switches_per_hr":  settings.AutoMaxSwitchesPerHour,
				"interval_sec":         settings.AutoIntervalSec,
				"auto_failover_reload": settings.AutoFailoverReload,
				"auto_include_api_key": settings.AutoIncludeAPIKey,
				"auto_include_3p":      settings.AutoInclude3P,
			},
			"service":        svcStatus,
			"providers":      previews,
			"recent_history": recent,
		})
	}

	pal := makePalette(a.useColor(g))
	stateLabel := pal.amber + "disabled" + pal.reset
	if killSwitched {
		stateLabel = pal.red + "disabled (SUBHOP_AUTO_DISABLE=1)" + pal.reset
	} else if settings.AutoFailover {
		stateLabel = pal.green + "enabled" + pal.reset
	}
	provLabel := settings.AutoProviders
	if provLabel == "" {
		provLabel = "all multi-account providers"
	}
	svcLabel := fmt.Sprintf("%s (%s)", svcStatus.Manager, svcStatus.Detail)
	if svcStatus.Installed && svcStatus.Active {
		svcLabel = pal.green + svcLabel + pal.reset
	} else if svcStatus.Installed {
		svcLabel = pal.amber + svcLabel + pal.reset
	}

	_, _ = fmt.Fprintf(a.Stdout, "%sAUTO-FAILOVER%s\n", pal.bold, pal.reset)
	_, _ = fmt.Fprintf(a.Stdout, "  Status:     %s\n", stateLabel)
	_, _ = fmt.Fprintf(a.Stdout, "  Service:    %s\n", svcLabel)
	_, _ = fmt.Fprintf(a.Stdout, "  Providers:  %s\n", provLabel)
	_, _ = fmt.Fprintf(a.Stdout, "  Strategy:   %s", a.autoStrategyFromSettings(settings))
	if settings.AutoBucket != "" {
		_, _ = fmt.Fprintf(a.Stdout, " (bucket=%s)", settings.AutoBucket)
	}
	_, _ = fmt.Fprintln(a.Stdout)
	_, _ = fmt.Fprintf(a.Stdout, "  Thresholds: trigger<=%d%%, min>=%d%%, gain>=%d%%\n",
		settings.AutoTriggerPct, settings.AutoMinPct, settings.AutoMinGainPct)
	_, _ = fmt.Fprintf(a.Stdout, "  Guards:     cooldown=%ds, max=%d/hr, interval=%ds, reload=%v, include-3p=%v, include-api-key=%v\n",
		settings.AutoCooldownSec, settings.AutoMaxSwitchesPerHour, settings.AutoIntervalSec, settings.AutoFailoverReload, settings.AutoInclude3P, settings.AutoIncludeAPIKey)

	if len(previews) > 0 {
		_, _ = fmt.Fprintln(a.Stdout)
		_, _ = fmt.Fprintf(a.Stdout, "%sPROVIDERS%s\n", pal.bold, pal.reset)
		for _, d := range previews {
			pctStr := "?"
			if d.ActivePct != nil {
				pctStr = fmt.Sprintf("%.0f%%", *d.ActivePct)
			} else if d.ActiveIsAPIKey {
				pctStr = "api-key"
				if d.Provider == "agy" {
					pctStr = "paygo"
				}
			}
			activeStr := d.ActiveDesc
			if activeStr == "" {
				activeStr = "(none)"
			}
			extra := ""
			if d.LimitingGroup != "" {
				extra += fmt.Sprintf(" [limiting: %s]", d.LimitingGroup)
			}
			if pending := autofailover.PrunePendingReloads(st.Providers[d.Provider].PendingReloads, a.now(), d.ActiveID); len(pending) > 0 {
				extra += fmt.Sprintf(" [pending reload: %d]", len(pending))
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %-7s active=%-22s rem=%-4s action=%s (%s)%s\n",
				d.Provider, activeStr, pctStr, d.Action, d.Reason, extra)
		}
	}

	if len(recent) > 0 {
		_, _ = fmt.Fprintln(a.Stdout)
		_, _ = fmt.Fprintf(a.Stdout, "%sRECENT SWITCHES%s\n", pal.bold, pal.reset)
		for i := len(recent) - 1; i >= 0; i-- {
			ev := recent[i]
			fromLabel := fmt.Sprintf("%.0f%%", ev.FromPct)
			if ev.FromAPIKey {
				fromLabel = "api-key"
				if ev.Provider == "agy" {
					fromLabel = "paygo"
				}
			}
			toLabel := fmt.Sprintf("%.0f%%", ev.ToPct)
			if ev.ToAPIKey {
				toLabel = "api-key"
				if ev.Provider == "agy" {
					toLabel = "paygo"
				}
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %s  %-6s %s (%s) -> %s (%s)",
				ev.At.Local().Format("2006-01-02 15:04:05"), ev.Provider, ev.FromDesc, fromLabel, ev.ToDesc, toLabel)
			if ev.Reloaded > 0 {
				_, _ = fmt.Fprintf(a.Stdout, " [reloaded %d]", ev.Reloaded)
			}
			_, _ = fmt.Fprintln(a.Stdout)
		}
	}
	return 0
}

func (a *App) cmdAutoToggle(ctx context.Context, g GlobalFlags, enable bool, args []string) int {
	name := "auto off"
	if enable {
		name = "auto on"
	}
	fs := a.newFlagSet(name)
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	stored, lerr := config.LoadSettingsStored(a.Paths.ConfigFile)
	if lerr != nil {
		_ = h.Unlock()
		return a.fail(g, 1, lerr)
	}
	stored.AutoFailover = enable
	serr := config.SaveSettings(a.Paths.ConfigFile, stored)
	_ = h.Unlock()
	if serr != nil {
		return a.fail(g, 1, serr)
	}
	if reloaded, rerr := config.LoadSettings(a.Paths.ConfigFile); rerr == nil {
		a.Settings = reloaded
	} else {
		a.Settings = stored.Normalize()
	}

	svcCfg := a.serviceConfig(time.Duration(stored.AutoIntervalSec) * time.Second)
	var (
		svcStatus autofailover.ServiceStatus
		svcWarn   string
	)
	if enable {
		svcStatus, err = autofailover.ResumeService(ctx, svcCfg)
	} else {
		svcStatus, err = autofailover.PauseService(ctx, svcCfg)
	}
	if err != nil {
		svcWarn = ScrubError(err)
	}

	if g.JSON {
		payload := map[string]any{
			"ok":            true,
			"auto_failover": enable,
			"service":       svcStatus,
		}
		if svcWarn != "" {
			payload["warning"] = svcWarn
		}
		return writeJSON(a.Stdout, payload)
	}
	if !g.Quiet {
		verb := "disabled"
		if enable {
			verb = "enabled"
		}
		_, _ = fmt.Fprintf(a.Stdout, "Auto-failover %s\n", verb)
		if svcStatus.Installed {
			_, _ = fmt.Fprintf(a.Stdout, "Background service (%s): %s\n", svcStatus.Manager, svcStatus.Detail)
		} else if enable {
			_, _ = fmt.Fprintln(a.Stdout, "Tip: run 'subhop auto install' for a background timer, or 'subhop auto run' in the foreground.")
		}
	}
	if svcWarn != "" {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", svcWarn)
	}
	return 0
}

func (a *App) cmdAutoInstall(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("auto install")
	defaults := a.defaultAutoTickOptions(a.Settings)
	intervalFlag := fs.Duration("interval", time.Duration(a.Settings.AutoIntervalSec)*time.Second, "timer polling interval (min 15s)")
	cf, vf := registerAutoPolicyFlags(fs, g, defaults, false)
	vf["interval"] = true
	if err := fs.Parse(reorderFlags(args, vf)); err != nil {
		return 2
	}
	g.JSON = *cf.jsonOut
	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	if *intervalFlag < autofailover.MinInterval || *intervalFlag > time.Hour {
		return a.fail(g, 2, fmt.Errorf("--interval must be between %s and 1h (got %s)", autofailover.MinInterval, *intervalFlag))
	}
	opts, err := a.buildAutoTickOptions(fs, cf, defaults)
	if err != nil {
		return a.fail(g, 2, err)
	}

	// Persist configured policy + enable auto_failover atomically so the timer reads config.json.
	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	stored, lerr := config.LoadSettingsStored(a.Paths.ConfigFile)
	if lerr != nil {
		_ = h.Unlock()
		return a.fail(g, 1, lerr)
	}
	stored.AutoFailover = true
	if len(cf.providers) > 0 {
		stored.AutoProviders = strings.Join(opts.Providers, ",")
	}
	if flagWasSet(fs, "strategy") {
		stored.AutoStrategy = string(opts.Strategy)
	}
	if flagWasSet(fs, "bucket") {
		stored.AutoBucket = opts.Bucket
	}
	if flagWasSet(fs, "trigger-pct") {
		stored.AutoTriggerPct = int(opts.TriggerPct)
	}
	if flagWasSet(fs, "min-pct") {
		stored.AutoMinPct = int(opts.MinPct)
	}
	if flagWasSet(fs, "min-gain-pct") {
		stored.AutoMinGainPct = int(opts.MinGainPct)
	}
	if flagWasSet(fs, "cooldown") {
		stored.AutoCooldownSec = int(opts.Cooldown.Seconds())
	}
	if flagWasSet(fs, "max-per-hour") {
		stored.AutoMaxSwitchesPerHour = opts.MaxPerHour
	}
	if flagWasSet(fs, "reload") || *cf.noReload {
		stored.AutoFailoverReload = opts.Reload
	}
	if flagWasSet(fs, "include-api-key") {
		stored.AutoIncludeAPIKey = opts.IncludeAPIKey
	}
	if flagWasSet(fs, "include-3p") {
		stored.AutoInclude3P = opts.Include3P
	}
	stored.AutoIntervalSec = int(intervalFlag.Seconds())
	serr := config.SaveSettings(a.Paths.ConfigFile, stored)
	_ = h.Unlock()
	if serr != nil {
		return a.fail(g, 1, serr)
	}
	a.Settings = stored.Normalize()

	svcCfg := a.serviceConfig(*intervalFlag)
	svcStatus, err := autofailover.InstallService(ctx, svcCfg)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":            true,
			"auto_failover": true,
			"service":       svcStatus,
		})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Installed and started %s auto-failover scheduler (interval=%ds)\n", svcStatus.Manager, svcStatus.IntervalSec)
		for _, p := range svcStatus.UnitPaths {
			_, _ = fmt.Fprintf(a.Stdout, "  unit: %s\n", p)
		}
	}
	return 0
}

func (a *App) cmdAutoUninstall(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("auto uninstall")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	svcCfg := a.serviceConfig(time.Duration(a.Settings.AutoIntervalSec) * time.Second)
	svcStatus, err := autofailover.UninstallService(ctx, svcCfg)
	if err != nil {
		return a.fail(g, 1, err)
	}

	h, lerr := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if lerr == nil {
		if stored, rerr := config.LoadSettingsStored(a.Paths.ConfigFile); rerr == nil {
			stored.AutoFailover = false
			_ = config.SaveSettings(a.Paths.ConfigFile, stored)
			a.Settings = stored.Normalize()
		}
		_ = h.Unlock()
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":            true,
			"auto_failover": false,
			"service":       svcStatus,
		})
	}
	if !g.Quiet {
		_, _ = fmt.Fprintf(a.Stdout, "Uninstalled %s auto-failover scheduler and disabled auto_failover\n", svcStatus.Manager)
	}
	return 0
}

func (a *App) printAutoTickReport(g GlobalFlags, rep autoTickReport) {
	pal := makePalette(a.useColor(g))
	prefix := ""
	if rep.Daemon && !rep.At.IsZero() {
		prefix = "[" + rep.At.Local().Format(time.RFC3339) + "] "
	}
	if rep.DryRun {
		prefix += "[dry-run] "
	}
	if rep.Note != "" && len(rep.Providers) == 0 {
		_, _ = fmt.Fprintf(a.Stdout, "%s%s\n", prefix, rep.Note)
		return
	}
	for _, p := range rep.Providers {
		d := p.Decision
		if p.DriftHealed {
			_, _ = fmt.Fprintf(a.Stdout, "%s%sHealed %s token drift:%s %s\n",
				prefix, pal.amber, p.Provider, pal.reset, p.DriftHealReason)
		}
		switch {
		case p.Error != "":
			_, _ = fmt.Fprintf(a.Stderr, "%serror: %s: %s\n", prefix, p.Provider, p.Error)
		case p.Switched:
			_, _ = fmt.Fprintf(a.Stdout, "%s%sAuto-switched %s:%s %s (%s) -> %s (%s)\n",
				prefix, pal.green, p.Provider, pal.reset, d.ActiveDesc, formatAutoPct(d.ActivePct), d.TargetDesc, formatAutoPct(d.TargetPct))
			if p.Reload != nil && p.Reload.Report != nil {
				_, _ = fmt.Fprintf(a.Stdout, "  reloaded %d %s pane(s) (%d skipped, %d failed)\n",
					p.Reload.Report.Summary.Reloaded, p.Provider, p.Reload.Report.Summary.Skipped, p.Reload.Report.Summary.Failed)
				for _, r := range p.Reload.Report.Results {
					if r.Status == mux.StatusFailed {
						_, _ = fmt.Fprintf(a.Stderr, "  failed pane %s: %s\n", r.PaneID, ScrubSecrets(r.Error))
					}
				}
				if p.PendingReloads > 0 {
					_, _ = fmt.Fprintf(a.Stdout, "  deferred %d %s pane(s) for catch-up reload/recovery\n", p.PendingReloads, p.Provider)
				}
			} else if p.ReloadNote != "" {
				_, _ = fmt.Fprintf(a.Stdout, "  %s\n", p.ReloadNote)
			}
		case p.CatchUpReloaded > 0:
			_, _ = fmt.Fprintf(a.Stdout, "%s%sAuto-reloaded %s:%s caught up %d deferred pane(s) onto %s",
				prefix, pal.green, p.Provider, pal.reset, p.CatchUpReloaded, d.ActiveDesc)
			if p.PendingReloads > 0 {
				_, _ = fmt.Fprintf(a.Stdout, " (%d still busy)", p.PendingReloads)
			}
			_, _ = fmt.Fprintln(a.Stdout)
		case d.ShouldSwitch && rep.DryRun:
			_, _ = fmt.Fprintf(a.Stdout, "%s%swould switch %s:%s %s (%s) -> %s (%s)\n",
				prefix, pal.cyan, p.Provider, pal.reset, d.ActiveDesc, formatAutoPct(d.ActivePct), d.TargetDesc, formatAutoPct(d.TargetPct))
		default:
			_, _ = fmt.Fprintf(a.Stdout, "%s%s: %s (%s)\n", prefix, p.Provider, d.Action, d.Reason)
		}
	}
	for _, w := range rep.Warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
}

func copyStringBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in)+1)
	for k, v := range in {
		if v {
			out[k] = true
		}
	}
	return out
}

func formatAutoPct(p *float64) string {
	if p == nil {
		return "api-key"
	}
	return fmt.Sprintf("%.0f%%", *p)
}

func parseConfigIntRange(raw, name string, minVal, maxVal int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("invalid %s %q (expected integer %d..%d)", name, raw, minVal, maxVal)
	}
	return n, nil
}
