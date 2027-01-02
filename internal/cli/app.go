package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/autofailover"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const defaultReleaseBaseURL = "https://github.com/atbe/subhop"

// App bundles all CLI dependencies for production wiring and deterministic unit tests.
type App struct {
	Paths          config.Paths
	Settings       config.Settings
	Vault          *store.Vault
	Registry       *provider.Registry
	Cache          *provider.UsageCache
	Build          config.BuildInfo
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	IsTTY          func() bool
	IsStderrTTY    func() bool
	Now            func() time.Time
	Getenv         func(string) string
	HTTPClient     *http.Client
	ReleaseBaseURL string
	ExecutablePath func() (string, error)
	OpenMux        func(ctx context.Context, kind string) (mux.Multiplexer, error)
	ReloadDefaults mux.ReloadOptions
	ServiceRunner  autofailover.CmdRunner
}

// GlobalFlags captures cross-command output and formatting toggles.
type GlobalFlags struct {
	JSON    bool
	NoColor bool
	Color   bool
	Quiet   bool
	Layout  string
}

func (a *App) initDefaults() {
	if a.Stdin == nil {
		a.Stdin = os.Stdin
	}
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}
	if a.IsTTY == nil {
		a.IsTTY = stdoutIsTerminal
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.Getenv == nil {
		a.Getenv = os.Getenv
	}
	if a.HTTPClient == nil {
		a.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if a.ReleaseBaseURL == "" {
		a.ReleaseBaseURL = defaultReleaseBaseURL
	}
	if a.ExecutablePath == nil {
		a.ExecutablePath = os.Executable
	}
	if a.Cache == nil && a.Paths.UsageCache != "" && a.Paths.UsageLock != "" {
		a.Cache = provider.NewUsageCache(a.Paths.UsageCache, a.Paths.UsageLock)
	}
}

func (a *App) now() time.Time {
	return a.Now().UTC()
}

func (a *App) useColor(g GlobalFlags) bool {
	if g.JSON || g.NoColor || a.Settings.NoColor {
		return false
	}
	if a.Getenv("NO_COLOR") != "" {
		return false
	}
	if g.Color {
		return true
	}
	return a.IsTTY()
}

func (a *App) fail(g GlobalFlags, code int, err error) int {
	msg := ScrubError(err)
	if g.JSON {
		writeJSON(a.Stdout, map[string]any{"ok": false, "error": msg})
		return code
	}
	_, _ = fmt.Fprintf(a.Stderr, "error: %s\n", msg)
	return code
}

func fileIsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func stdoutIsTerminal() bool {
	return fileIsTerminal(os.Stdout)
}

func (a *App) stderrIsTTY() bool {
	if a.IsStderrTTY != nil {
		return a.IsStderrTTY()
	}
	if f, ok := a.Stderr.(*os.File); ok {
		return fileIsTerminal(f)
	}
	return false
}

// Run executes the subhop CLI and returns the process exit code.
func Run(ctx context.Context, app *App, args []string) int {
	if app == nil {
		return 1
	}
	app.initDefaults()

	g, cmd, rest := extractGlobalFlags(args)
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printHelp(app.Stdout, app.Build)
		return 0
	}
	if cmd == "" {
		if app.IsTTY() && !g.JSON {
			return app.cmdInteractiveDashboard(ctx, g)
		}
		printHelp(app.Stdout, app.Build)
		return 0
	}
	if cmd == "version" || cmd == "--version" || cmd == "-v" {
		return app.cmdVersion(g, rest)
	}

	switch cmd {
	case "status":
		return app.cmdStatus(ctx, g, rest)
	case "whoami", "current", "active":
		return app.cmdWhoami(ctx, g, rest)
	case "list", "ls":
		return app.cmdList(ctx, g, rest)
	case "use", "switch":
		return app.cmdUse(ctx, g, rest)
	case "best":
		return app.cmdBest(ctx, g, rest)
	case "auto":
		return app.cmdAuto(ctx, g, rest)
	case "statusline":
		return app.cmdStatusline(ctx, g, rest)
	case "watch":
		return app.cmdWatch(ctx, g, rest)
	case "add":
		return app.cmdAdd(ctx, g, rest)
	case "login":
		return app.cmdLogin(ctx, g, rest)
	case "remove", "rm":
		return app.cmdRemove(ctx, g, rest)
	case "alias":
		return app.cmdAlias(ctx, g, rest)
	case "disable":
		return app.cmdDisable(ctx, g, rest)
	case "enable":
		return app.cmdEnable(ctx, g, rest)
	case "priority":
		return app.cmdPriority(ctx, g, rest)
	case "usage":
		return app.cmdUsage(ctx, g, rest)
	case "rotate":
		return app.cmdRotate(ctx, g, rest)
	case "run":
		return app.cmdRun(ctx, g, rest)
	case "reload":
		return app.cmdReload(ctx, g, rest)
	case "export":
		return app.cmdExport(ctx, g, rest)
	case "import":
		return app.cmdImport(ctx, g, rest)
	case "backup":
		return app.cmdBackup(ctx, g, rest)
	case "restore":
		return app.cmdRestore(ctx, g, rest)
	case "rebuild":
		return app.cmdRebuild(ctx, g, rest)
	case "init":
		return app.cmdInit(ctx, g, rest)
	case "doctor":
		return app.cmdDoctor(ctx, g, rest)
	case "config":
		return app.cmdConfig(ctx, g, rest)
	case "completion":
		return app.cmdCompletion(g, rest)
	case "shell-init":
		return app.cmdShellInit(g, rest)
	case "__complete", "__complete-accounts":
		return app.cmdDynamicComplete(rest)
	case "upgrade", "update":
		return app.cmdUpgrade(ctx, g, rest)
	case "verify":
		return app.cmdVerify(ctx, g, rest)
	default:
		_, _ = fmt.Fprintf(app.Stderr, "unknown command: %s\n\n", cmd)
		printHelp(app.Stderr, app.Build)
		return 2
	}
}

func extractGlobalFlags(args []string) (GlobalFlags, string, []string) {
	var g GlobalFlags
	i := 0
	for i < len(args) {
		arg := args[i]
		switch arg {
		case "--json":
			g.JSON = true
			i++
		case "--no-color":
			g.NoColor = true
			i++
		case "--color":
			g.Color = true
			i++
		case "--quiet", "-q":
			g.Quiet = true
			i++
		case "--layout":
			if i+1 < len(args) {
				g.Layout = args[i+1]
				i += 2
				continue
			}
			return g, arg, args[i+1:]
		default:
			if strings.HasPrefix(arg, "--layout=") {
				g.Layout = strings.TrimPrefix(arg, "--layout=")
				i++
				continue
			}
			if strings.HasPrefix(arg, "-") && arg != "-h" && arg != "--help" && arg != "-v" && arg != "--version" {
				// Leave unknown leading flags for the subcommand or error handler.
				return g, arg, args[i+1:]
			}
			return g, arg, args[i+1:]
		}
	}
	return g, "", nil
}

func printHelp(w io.Writer, build config.BuildInfo) {
	ver := build.Version
	if ver == "" {
		ver = "dev"
	}
	_, _ = fmt.Fprintf(w, `subhop (%s) - unified, crash-safe account switcher for Claude Code, Antigravity, Codex, and Grok CLIs

Usage:
  subhop [global-flags] <command> [flags]

Global Flags:
  --json         Emit structured JSON output
  --no-color     Disable ANSI colors (also honors NO_COLOR)
  --color        Force ANSI colors even when stdout is not a TTY
  --layout NAME  TUI layout (matrix|table|split|cards|classic)
  -q, --quiet    Suppress non-essential output
  -v, --version  Print version information
  -h, --help     Show this help message

Account Commands:
  status         Show active accounts, normalized quota headroom, and warnings
  whoami         Instant summary of currently active live account per provider (aliases: current, active)
  list, ls       List saved accounts across providers with quota and reset timers
  use, switch    Switch active account ([provider] <alias|email|id|->, --best, or interactive picker)
  best           Select and switch to the best healthy account (--all, --strategy, --bucket, --min-pct, --dry-run, --reload)
  auto           Automatic limit detection and failover (status, tick, run, on, off, install, uninstall)
  statusline     0ms strictly cache-only status bar snippet (--format compact|short|json, --warn-pct, --max-age)
  watch          Persistent alt-screen live quota dashboard (Enter switch, b best, / filter, s sort, v view, a alias, d disable, r refresh, R reload)
  add            Adopt the currently logged-in CLI account into the vault
  login          Run an isolated login flow for a new account
  remove, rm     Remove a saved account from the vault (requires --yes in non-TTY)
  alias          Set or update a short alias for a saved account
  disable        Exclude a saved account from best/rotate (explicit use still works)
  enable         Re-enable a disabled account for automatic best/rotate selection
  priority       Set account priority tier (0-1000) for priority-weekly-first ranking
  run            Launch an isolated parallel CLI session (supports --best; Claude, Codex, Grok, or Agy)
  reload         Reload live agy/codex/grok multiplexer panes (rex/tmux) with exact session & flag preservation

Quota & Rotation Commands:
  usage          Show normalized remaining %% and reset countdowns (--refresh for live fetch)
  rotate         Switch to the highest-headroom eligible account (--provider, --family, --dry-run)

Vault & System Commands:
  init           One-step onboarding: initialize config, adopt live accounts, run doctor
  doctor         Health audit and safe self-healing (--fix, --dry-run, --json)
  export         Write an encrypted PBKDF2 + AES-256-GCM account archive (no argv passphrase)
  import         Restore accounts from an encrypted export archive (--purge to replace)
  backup         List, create, or restore vault credential backups
  restore        Restore a vault backup snapshot
  rebuild        Reconstruct registry.json from authoritative vault snapshots
  config         Inspect, initialize, get, or set config.json (config get/set <key> [value], --init, --path, --json)
  completion     Generate dynamic shell completions (bash, zsh, fish)
  shell-init     Emit eval-ready shell setup (completions, optional aliases & 0ms prompt helper)
  upgrade        Self-update subhop from GitHub Releases with SHA-256 verification (alias: update)
  verify         Verify the running binary SHA-256 against official GitHub Release checksums
  version        Print version, VCS metadata, and binary SHA-256 (--verbose, --json)

Examples:
  subhop init
  subhop whoami
  subhop status
  subhop list --provider claude
  subhop use claude work
  subhop use agy main --reload
  subhop best agy --strategy weekly-first --dry-run
  subhop auto tick --dry-run
  subhop auto install --interval 60s --provider agy
  subhop use agy --best --reload
  subhop statusline --format compact
  subhop watch
  subhop reload --session work --dry-run
  subhop use -
  subhop rotate --provider agy --family gemini --dry-run
  subhop run --provider claude work -- -p "hello"
  subhop export -o accounts.subhop --passphrase-file ~/.secret
  subhop doctor --json
  subhop completion zsh
  eval "$(subhop shell-init zsh --with-aliases --with-prompt)"
`, ver)
}

func (a *App) resolveTUILayout(override string) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(override))
	if raw != "" {
		if m, ok := parseTUILayout(raw); ok {
			return m.String(), nil
		}
		return "", fmt.Errorf("invalid --layout %q (expected one of: %s)", override, strings.Join(tuiLayoutNames(), ", "))
	}
	if a != nil {
		if m, ok := parseTUILayout(a.Settings.TUILayout); ok {
			return m.String(), nil
		}
	}
	return defaultAppTUILayout, nil
}

// resolveTUITab resolves the initial provider tab for interactive TUI views.
// Explicit CLI provider filters take precedence; otherwise remembered tui_tab wins
// ("all" pins the All tab even if default_provider is set), falling back to default_provider.
// This affects TUI presentation only and never alters non-TUI CLI behavior.
func (a *App) resolveTUITab(explicitFilter string) (tab string, explicit bool) {
	if raw := strings.ToLower(strings.TrimSpace(explicitFilter)); raw != "" {
		return raw, true
	}
	if a == nil {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(a.Settings.TUITab)) {
	case "all":
		return "", false
	case "claude", "agy", "codex", "grok":
		return strings.ToLower(strings.TrimSpace(a.Settings.TUITab)), false
	default:
		return strings.ToLower(strings.TrimSpace(a.Settings.DefaultProvider)), false
	}
}

// resolveTUISort returns the remembered initial TUI sort mode ("default", "headroom", or "reset").
func (a *App) resolveTUISort() string {
	if a != nil {
		if m, ok := parseTUISortMode(a.Settings.TUISort); ok {
			return m.String()
		}
	}
	return tuiSortDefault.String()
}

// persistTUIView atomically persists changed TUI view preferences to config.json
// without mutating in-memory a.Settings (avoiding races with watch --auto).
func (a *App) persistTUIView(patch TUIViewPatch) error {
	if a == nil || strings.TrimSpace(a.Paths.ConfigFile) == "" || patch.empty() {
		return nil
	}
	var layoutVal string
	if patch.SetLayout {
		raw := strings.ToLower(strings.TrimSpace(patch.Layout))
		if raw != "" && raw != "default" {
			m, ok := parseTUILayout(raw)
			if !ok {
				return fmt.Errorf("invalid layout %q", patch.Layout)
			}
			layoutVal = m.String()
		}
	}
	var tabVal string
	if patch.SetTab {
		raw := strings.ToLower(strings.TrimSpace(patch.Tab))
		switch raw {
		case "", "default", "none", "unset":
			tabVal = ""
		case "all", "claude", "agy", "codex", "grok":
			tabVal = raw
		default:
			return fmt.Errorf("invalid tui_tab %q", patch.Tab)
		}
	}
	var sortVal string
	if patch.SetSort {
		raw := strings.ToLower(strings.TrimSpace(patch.Sort))
		switch raw {
		case "", "default", "none", "unset":
			sortVal = ""
		case "headroom", "reset":
			sortVal = raw
		default:
			return fmt.Errorf("invalid tui_sort %q", patch.Sort)
		}
	}

	if strings.TrimSpace(a.Paths.ToolLock) != "" {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h, err := lock.AcquireFile(lctx, a.Paths.ToolLock, 2*time.Second)
		if err != nil {
			return fmt.Errorf("acquire config lock: %w", err)
		}
		defer func() { _ = h.Unlock() }()
	}
	stored, err := config.LoadSettingsStored(a.Paths.ConfigFile)
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	if patch.SetLayout {
		stored.TUILayout = layoutVal
	}
	if patch.SetTab {
		stored.TUITab = tabVal
	}
	if patch.SetSort {
		stored.TUISort = sortVal
	}
	if err := config.SaveSettings(a.Paths.ConfigFile, stored); err != nil {
		return fmt.Errorf("save settings: %w", err)
	}
	return nil
}

func (a *App) selectedProviders(provFilter string) ([]provider.Provider, error) {
	if a.Registry == nil {
		return nil, errors.New("no providers configured")
	}
	f := strings.ToLower(strings.TrimSpace(provFilter))
	if f == "" {
		return a.Registry.All(), nil
	}
	p, ok := a.Registry.Get(f)
	if !ok {
		return nil, fmt.Errorf("unknown provider %q (available: %s)", f, strings.Join(a.Registry.Names(), ", "))
	}
	return []provider.Provider{p}, nil
}

func (a *App) providerByName(name string) (provider.Provider, error) {
	ps, err := a.selectedProviders(name)
	if err != nil {
		return nil, err
	}
	if len(ps) != 1 {
		return nil, fmt.Errorf("provider required (available: %s)", strings.Join(a.Registry.Names(), ", "))
	}
	return ps[0], nil
}

func (a *App) isProviderName(s string) bool {
	if a.Registry == nil {
		return false
	}
	_, ok := a.Registry.Get(s)
	return ok
}

// resolveAccount resolves a target string (ID, alias, email, 1-based slot number, or "-")
// within provFilter (or across all providers when provFilter is empty).
func (a *App) resolveAccount(reg *store.Registry, provFilter, target string) (store.AccountRecord, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return store.AccountRecord{}, errors.New("target account is required")
	}
	provFilter = strings.ToLower(strings.TrimSpace(provFilter))

	if target == "-" {
		if provFilter == "" {
			provFilter = a.inferSingleProvider(reg)
			if provFilter == "" {
				return store.AccountRecord{}, errors.New("specify provider when using '-' with multiple providers (e.g. 'subhop use claude -')")
			}
		}
		st, ok := reg.Providers[provFilter]
		if !ok || st.PreviousID == "" {
			return store.AccountRecord{}, fmt.Errorf("no previous account recorded for %s", provFilter)
		}
		rec, found := reg.FindAccount(provFilter, st.PreviousID)
		if !found {
			return store.AccountRecord{}, fmt.Errorf("previous account %q for %s no longer exists", st.PreviousID, provFilter)
		}
		return rec, nil
	}

	accts := reg.AccountsForProvider(provFilter)
	if len(accts) == 0 {
		if provFilter != "" {
			return store.AccountRecord{}, fmt.Errorf("no saved accounts for provider %q", provFilter)
		}
		return store.AccountRecord{}, errors.New("no saved accounts found (run 'subhop add' or 'subhop init')")
	}

	// 1) Exact ID match.
	var matches []store.AccountRecord
	for _, acct := range accts {
		if acct.ID == target {
			matches = append(matches, acct)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return store.AccountRecord{}, ambiguousAccountError(target, matches)
	}

	// 2) Case-insensitive exact alias match.
	matches = nil
	for _, acct := range accts {
		if acct.Alias != "" && strings.EqualFold(acct.Alias, target) {
			matches = append(matches, acct)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return store.AccountRecord{}, ambiguousAccountError(target, matches)
	}

	// 3) Case-insensitive exact email match.
	matches = nil
	for _, acct := range accts {
		if acct.Email != "" && strings.EqualFold(acct.Email, target) {
			matches = append(matches, acct)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return store.AccountRecord{}, ambiguousAccountError(target, matches)
	}

	// 4) 1-based slot number within filtered list.
	if n, err := strconv.Atoi(target); err == nil && n >= 1 && n <= len(accts) {
		return accts[n-1], nil
	}

	// 5) Unambiguous prefix match on alias, email, or ID.
	lower := strings.ToLower(target)
	matches = nil
	for _, acct := range accts {
		if (acct.Alias != "" && strings.HasPrefix(strings.ToLower(acct.Alias), lower)) ||
			(acct.Email != "" && strings.HasPrefix(strings.ToLower(acct.Email), lower)) ||
			strings.HasPrefix(strings.ToLower(acct.ID), lower) {
			matches = append(matches, acct)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return store.AccountRecord{}, ambiguousAccountError(target, matches)
	}

	if provFilter != "" {
		return store.AccountRecord{}, fmt.Errorf("account %q not found for provider %q", target, provFilter)
	}
	return store.AccountRecord{}, fmt.Errorf("account %q not found", target)
}

func (a *App) inferSingleProvider(reg *store.Registry) string {
	if a.Settings.DefaultProvider != "" {
		return a.Settings.DefaultProvider
	}
	seen := make(map[string]struct{})
	for _, acct := range reg.Accounts {
		seen[acct.Provider] = struct{}{}
	}
	if len(seen) == 1 {
		for k := range seen {
			return k
		}
	}
	if a.Registry != nil {
		names := a.Registry.Names()
		if len(names) == 1 {
			return names[0]
		}
	}
	return ""
}

func ambiguousAccountError(target string, matches []store.AccountRecord) error {
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		parts = append(parts, fmt.Sprintf("%s:%s", m.Provider, accountDisplayName(m.Alias, m.Email, m.ID)))
	}
	return fmt.Errorf("ambiguous account %q matches %s (specify provider, e.g. 'subhop use <provider> %s')", target, strings.Join(parts, ", "), target)
}

// buildSlots resolves live identity and quota (auto-fetching missing/stale readings
// when includeUsage is true) for every account under the selected providers.
func (a *App) buildSlots(ctx context.Context, reg *store.Registry, ps []provider.Provider, includeUsage bool) ([]provider.Slot, map[string]provider.LiveIdentity, []string) {
	return a.buildSlotsWithOptions(ctx, reg, ps, includeUsage, quotaFetchOptions{
		AutoFetch:    includeUsage,
		ForceRefresh: false,
		ShowProgress: false,
	})
}

func (a *App) buildSlotsWithOptions(
	ctx context.Context,
	reg *store.Registry,
	ps []provider.Provider,
	includeUsage bool,
	fetchOpts quotaFetchOptions,
) ([]provider.Slot, map[string]provider.LiveIdentity, []string) {
	liveByProv := make(map[string]provider.LiveIdentity, len(ps))
	var warnings []string

	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		live, err := p.InspectLive(ctx, accts)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: inspect live failed: %s", p.Name(), ScrubError(err)))
		} else {
			liveByProv[p.Name()] = live
		}
	}

	var quotas map[string]provider.QuotaSnapshot
	if includeUsage {
		var fetchWarnings []string
		quotas, fetchWarnings = a.loadQuotas(ctx, ps, reg, liveByProv, fetchOpts)
		warnings = append(warnings, fetchWarnings...)
	}

	var slots []provider.Slot
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		activeID := liveByProv[p.Name()].MatchedID
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}
		for idx, acct := range accts {
			var q *provider.QuotaSnapshot
			if includeUsage && quotas != nil {
				if snap, ok := quotas[provider.CacheKey(acct.Provider, acct.ID)]; ok {
					snapCopy := snap
					if strings.TrimSpace(acct.Plan) == "" && strings.TrimSpace(snapCopy.Plan) != "" {
						acct.Plan = strings.TrimSpace(snapCopy.Plan)
					}
					sanitizePayGoQuota(acct, &snapCopy)
					q = &snapCopy
				}
			}
			slots = append(slots, provider.Slot{
				Number: idx + 1,
				Record: acct,
				Active: activeID != "" && acct.ID == activeID,
				Quota:  q,
			})
		}
	}
	return slots, liveByProv, warnings
}

// providerAccountsAndQuotas returns provider accounts enriched with any plan
// discovered in the current quota fetch/cache snapshot when the registry record
// still has an empty Plan (e.g. first tick after adding or upgrading a GCP PayGo
// account), alongside the per-account quota map.
func providerAccountsAndQuotas(provName string, reg *store.Registry, slots []provider.Slot) ([]store.AccountRecord, map[string]provider.QuotaSnapshot) {
	accts := reg.AccountsForProvider(provName)
	quotasByID := make(map[string]provider.QuotaSnapshot, len(accts))
	for _, s := range slots {
		if s.Record.Provider == provName && s.Quota != nil {
			quotasByID[s.Record.ID] = *s.Quota
		}
	}
	for i := range accts {
		if strings.TrimSpace(accts[i].Plan) == "" {
			if q, ok := quotasByID[accts[i].ID]; ok && strings.TrimSpace(q.Plan) != "" {
				accts[i].Plan = strings.TrimSpace(q.Plan)
			}
		}
	}
	return accts, quotasByID
}
