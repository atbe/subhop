package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestProgressHygieneZeroStdoutPollution(t *testing.T) {
	t.Run("cold_cache_non_tty_stderr_emits_zero_progress_even_when_stdout_is_tty", func(t *testing.T) {
		h := newHarness(t)
		h.isTTY = true
		h.app.IsStderrTTY = func() bool { return false }

		code, out, errOut := h.run("list", "--provider", "agy")
		if code != 0 {
			t.Fatalf("list failed: code=%d err=%q", code, errOut)
		}
		if strings.Contains(out, "\r") || strings.Contains(out, "Fetching live quotas") {
			t.Fatalf("stdout polluted with progress: %q", out)
		}
		if strings.Contains(errOut, "Fetching live quotas") || strings.Contains(errOut, "\r") {
			t.Fatalf("non-TTY stderr must never receive progress: %q", errOut)
		}
	})

	t.Run("cold_cache_tty_stderr_prints_and_clears_only_on_stderr", func(t *testing.T) {
		h := newHarness(t)
		h.isTTY = false
		h.app.IsStderrTTY = func() bool { return true }

		code, out, errOut := h.run("list", "--provider", "agy")
		if code != 0 {
			t.Fatalf("list failed: code=%d err=%q", code, errOut)
		}
		if strings.Contains(out, "\r") || strings.Contains(out, "Fetching live quotas") {
			t.Fatalf("stdout polluted with progress: %q", out)
		}
		if !strings.Contains(errOut, "Fetching live quotas...") || !strings.Contains(errOut, "\r\x1b[K") {
			t.Fatalf("expected clean stderr progress + clear sequence, got %q", errOut)
		}
	})

	t.Run("warm_cache_tty_stderr_emits_zero_progress", func(t *testing.T) {
		h := newHarness(t)
		h.isTTY = true
		h.app.IsStderrTTY = func() bool { return true }

		now := time.Now().UTC()
		rem := 80.0
		for _, id := range []string{"ag_main", "ag_alt"} {
			if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", id), "", provider.QuotaSnapshot{
				Provider: "agy", AccountID: id, Source: "cli", BindingRemPct: &rem, FetchedAt: now,
				Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: rem}},
			}, provider.DefaultAgyFreshness); err != nil {
				t.Fatal(err)
			}
		}

		code, out, errOut := h.run("list", "--provider", "agy")
		if code != 0 {
			t.Fatalf("list failed: code=%d err=%q", code, errOut)
		}
		if strings.Contains(out, "\r") || strings.Contains(errOut, "Fetching live quotas") || strings.Contains(errOut, "\r") {
			t.Fatalf("warm cache should emit zero progress: out=%q err=%q", out, errOut)
		}
	})

	t.Run("force_refresh_under_active_429_backoff_emits_zero_progress", func(t *testing.T) {
		h := newHarness(t)
		h.isTTY = true
		h.app.IsStderrTTY = func() bool { return true }

		for _, id := range []string{"cl_work", "cl_personal"} {
			if err := h.app.Cache.RecordFailure(context.Background(), provider.CacheKey("claude", id), "", "HTTP 429 rate limited", true, 5*time.Minute); err != nil {
				t.Fatal(err)
			}
		}

		code, out, errOut := h.run("usage", "--provider", "claude", "--refresh")
		if code != 0 {
			t.Fatalf("usage --refresh failed: code=%d err=%q", code, errOut)
		}
		if strings.Contains(out, "\r") || strings.Contains(errOut, "Fetching live quotas") || strings.Contains(errOut, "\r") {
			t.Fatalf("429-backed-off refresh should emit zero progress: out=%q err=%q", out, errOut)
		}
	})
}

func TestStatuslineSmartLabelsMaxAgeConfigAndHelp(t *testing.T) {
	t.Run("local_part_stripping_and_short_domain_disambiguation", func(t *testing.T) {
		h := newHarness(t)
		now := h.app.Now().UTC()

		// Clear aliases so email-based labels are exercised.
		reg, err := h.app.Vault.LoadRegistry()
		if err != nil {
			t.Fatal(err)
		}
		for i := range reg.Accounts {
			reg.Accounts[i].Alias = ""
			switch reg.Accounts[i].ID {
			case "ag_main":
				reg.Accounts[i].Email = "alex@alpha.ai"
			case "cl_work":
				reg.Accounts[i].Email = "alex@beta.net"
			}
		}
		if err := h.app.Vault.SaveRegistry(reg); err != nil {
			t.Fatal(err)
		}
		h.agy.live.Email = "alex@alpha.ai"
		h.claude.live.Email = "alex@beta.net"

		rem80, rem90 := 80.0, 90.0
		_ = h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", "ag_main"), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", BindingRemPct: &rem80, FetchedAt: now,
		}, provider.DefaultAgyFreshness)
		_ = h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", "cl_work"), "", provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_work", BindingRemPct: &rem90, FetchedAt: now,
		}, provider.DefaultClaudeFreshness)

		// Multiple active accounts share local-part "alex" across distinct domains -> disambiguate without TLDs.
		code, out, errOut := h.run("statusline", "--no-color")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline failed: code=%d err=%q out=%q", code, errOut, out)
		}
		want := "agy:alex@alpha 80% | claude:alex@beta 90%"
		if strings.TrimSpace(out) != want {
			t.Fatalf("statusline disambiguated = %q, want %q", strings.TrimSpace(out), want)
		}
		for _, tld := range []string{".ai", ".net", ".com", ".xyz"} {
			if strings.Contains(out, tld) {
				t.Fatalf("statusline must not contain TLD %q: %q", tld, out)
			}
		}

		// Unique local-part strips @domain completely.
		h.agy.live.Email = "solodev@example.com"
		reg, _ = h.app.Vault.LoadRegistry()
		for i := range reg.Accounts {
			if reg.Accounts[i].ID == "ag_main" {
				reg.Accounts[i].Email = "solodev@example.com"
			}
		}
		_ = h.app.Vault.SaveRegistry(reg)

		code, out, errOut = h.run("statusline", "--no-color")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline unique failed: code=%d err=%q out=%q", code, errOut, out)
		}
		want = "agy:solodev 80% | claude:alex 90%"
		if strings.TrimSpace(out) != want {
			t.Fatalf("statusline stripped = %q, want %q", strings.TrimSpace(out), want)
		}
	})

	t.Run("max_age_stale_marker_and_settings_warn_pct_default", func(t *testing.T) {
		h := newHarness(t)
		now := h.app.Now().UTC()
		h.app.Settings.WarnPct = 25

		// ag_main fetched 12m ago (older than default 10m max-age) and 20% (<= configured warn_pct 25).
		rem20, rem85 := 20.0, 85.0
		_ = h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", "ag_main"), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", BindingRemPct: &rem20, FetchedAt: now.Add(-12 * time.Minute),
		}, provider.DefaultAgyFreshness)
		// cl_work fetched 3m ago (fresh under 10m, stale under 2m).
		_ = h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", "cl_work"), "", provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_work", BindingRemPct: &rem85, FetchedAt: now.Add(-3 * time.Minute),
		}, provider.DefaultClaudeFreshness)

		code, out, errOut := h.run("statusline", "--no-color")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline failed: code=%d err=%q out=%q", code, errOut, out)
		}
		want := "agy:main 20%!~ | claude:work 85%"
		if strings.TrimSpace(out) != want {
			t.Fatalf("statusline default max-age = %q, want %q", strings.TrimSpace(out), want)
		}

		// Explicit --max-age 2m marks cl_work stale too.
		code, out, errOut = h.run("statusline", "--max-age", "2m", "--no-color")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline --max-age 2m failed: code=%d err=%q out=%q", code, errOut, out)
		}
		want2m := "agy:main 20%!~ | claude:work 85%~"
		if strings.TrimSpace(out) != want2m {
			t.Fatalf("statusline 2m max-age = %q, want %q", strings.TrimSpace(out), want2m)
		}

		// JSON includes max_age and stale=true.
		code, out, errOut = h.run("statusline", "--max-age", "2m", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline --json failed: code=%d err=%q", code, errOut)
		}
		if !strings.Contains(out, `"max_age": "2m0s"`) || !strings.Contains(out, `"stale": true`) || !strings.Contains(out, `"warn_pct": 25`) {
			t.Fatalf("unexpected statusline json:\n%s", out)
		}
	})

	t.Run("help_prints_tmux_zsh_starship_snippets", func(t *testing.T) {
		h := newHarness(t)
		code, out, errOut := h.run("statusline", "--help")
		if code != 0 || errOut != "" {
			t.Fatalf("statusline --help failed: code=%d err=%q", code, errOut)
		}
		for _, want := range []string{"tmux", "status-right", "zsh", "RPROMPT", "starship", "[custom.subhop]", "--max-age"} {
			if !strings.Contains(out, want) {
				t.Fatalf("statusline --help missing %q:\n%s", want, out)
			}
		}
	})
}

func TestTUIFilterSortAndRenderingHelpers(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	rSoon := now.Add(30 * time.Minute)
	rMid := now.Add(2 * time.Hour)
	rLate := now.Add(6 * time.Hour)
	rem90, rem20, rem55 := 90.0, 20.0, 55.0
	slots := []provider.Slot{
		{
			Number: 1,
			Active: true,
			Record: store.AccountRecord{ID: "cl_1", Provider: "claude", Alias: "work", Email: "work@example.com", Plan: "Ultra"},
			Quota: &provider.QuotaSnapshot{
				Provider: "claude", AccountID: "cl_1", BindingRemPct: &rem20, FetchedAt: now,
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 20, ResetsAt: &rSoon}},
			},
		},
		{
			Number: 2,
			Record: store.AccountRecord{ID: "cl_2", Provider: "claude", Alias: "personal", Email: "pers@example.com", Plan: "Max"},
			Quota: &provider.QuotaSnapshot{
				Provider: "claude", AccountID: "cl_2", BindingRemPct: &rem90, FetchedAt: now,
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 90, ResetsAt: &rLate}},
			},
		},
		{
			Number: 3,
			Record: store.AccountRecord{ID: "ag_1", Provider: "agy", Alias: "main", Email: "main@example.com", Plan: "Pro", Disabled: true},
			Quota: &provider.QuotaSnapshot{
				Provider: "agy", AccountID: "ag_1", BindingRemPct: &rem55, FetchedAt: now,
				Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: 55, ResetsAt: &rMid}},
			},
		},
	}

	// Fuzzy match on plan, alias, email, provider.
	if got := visibleTUISlots(slots, "", "ultra", tuiSortDefault); len(got) != 1 || got[0].Record.ID != slots[0].Record.ID {
		t.Fatalf("fuzzy plan match failed: %+v", got)
	}
	if got := visibleTUISlots(slots, "", "antig", tuiSortDefault); len(got) != 1 || got[0].Record.Provider != "agy" {
		t.Fatalf("fuzzy provider display label match failed: %+v", got)
	}

	// Headroom sort: 90% -> 55% -> 20%.
	byHeadroom := visibleTUISlots(slots, "", "", tuiSortHeadroom)
	if len(byHeadroom) != 3 || byHeadroom[0].Record.ID != slots[1].Record.ID || byHeadroom[1].Record.ID != slots[2].Record.ID || byHeadroom[2].Record.ID != slots[0].Record.ID {
		t.Fatalf("headroom sort wrong order: %s, %s, %s", byHeadroom[0].Record.ID, byHeadroom[1].Record.ID, byHeadroom[2].Record.ID)
	}

	// Reset sort: 30m -> 2h -> 6h.
	byReset := visibleTUISlots(slots, "", "", tuiSortReset)
	if len(byReset) != 3 || byReset[0].Record.ID != slots[0].Record.ID || byReset[1].Record.ID != slots[2].Record.ID || byReset[2].Record.ID != slots[1].Record.ID {
		t.Fatalf("reset sort wrong order: %s, %s, %s", byReset[0].Record.ID, byReset[1].Record.ID, byReset[2].Record.ID)
	}

	// Header pills and disabled badge render cleanly.
	frame, _, _ := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle:  "subhop",
		FilterQuery:  "pro",
		FilterActive: true,
		SortMode:     tuiSortHeadroom,
		HasBest:      true,
		HasAlias:     true,
	}, makePalette(false), now, 80, 24)
	for _, want := range []string{"[sort:headroom]", "[/pro_]", "[disabled]"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("expected frame to contain %q:\n%s", want, frame)
		}
	}

	// Normal mode vs text mode key parsing.
	normalEvs := parseKeyEvents([]byte("/sad"))
	if len(normalEvs) != 4 || normalEvs[0].kind != keyFilter || normalEvs[1].kind != keySort || normalEvs[2].kind != keyAlias || normalEvs[3].kind != keyToggleDisabled {
		t.Fatalf("unexpected normal mode events: %+v", normalEvs)
	}
	ev, n := nextKeyEvent([]byte("q"), true)
	if n != 1 || ev.kind != keyRune || ev.ch != 'q' {
		t.Fatalf("text mode should emit rune 'q', got %+v n=%d", ev, n)
	}
	ev, n = nextKeyEvent([]byte{0x7f}, true)
	if n != 1 || ev.kind != keyBackspace {
		t.Fatalf("text mode should emit keyBackspace, got %+v n=%d", ev, n)
	}
}

func TestDoctorFixDryRunAndRepairs(t *testing.T) {
	h := newHarness(t)

	// 1) Loose permissions on vault dir & registry.json (Unix only).
	if runtime.GOOS != "windows" {
		if err := os.Chmod(h.app.Paths.DataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(h.app.Paths.RegistryFile, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 2) Stale lock dir, stale unlocked lock file, and actively held lock file.
	staleLockDir := filepath.Join(h.app.Paths.DataDir, "stale-test.lock")
	if err := os.Mkdir(staleLockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-15 * time.Minute)
	if err := os.Chtimes(staleLockDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	staleLockFile := filepath.Join(h.app.Paths.DataDir, "stale-file.lock")
	if err := os.WriteFile(staleLockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staleLockFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	activeLockFile := filepath.Join(h.app.Paths.DataDir, "active-held.lock")
	held, err := lock.AcquireFile(context.Background(), activeLockFile, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Unlock() }()
	if err := os.Chtimes(activeLockFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// 3) Pending crash journal for agy.
	if err := h.app.Vault.BeginJournal(store.JournalEntry{
		Provider: "agy",
		TargetID: "ag_alt",
		Phase:    "mutating",
	}); err != nil {
		t.Fatal(err)
	}

	// 4) Unregistered live CLI account for claude.
	h.claude.live = provider.LiveIdentity{
		Found:  true,
		Source: "file",
		Email:  "unmanaged@example.com",
	}

	// 5) Provably false quarantine on healthy live agy account.
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	agRec, _ := reg.FindAccount("agy", "ag_main")
	agRec.Quarantined = true
	agRec.QuarantineMsg = "stale invalid_grant"
	reg.UpsertAccount(agRec)
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}
	// Re-loosen registry.json perms after SaveRegistry rewrote it with 0600.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(h.app.Paths.RegistryFile, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	initialCount := len(reg.Accounts)

	// Dry-run MUST report all planned repairs and mutate NOTHING.
	code, out, errOut := h.run("doctor", "--fix", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("doctor --fix --dry-run failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var dryResp struct {
		OK      bool                 `json:"ok"`
		Fix     bool                 `json:"fix"`
		DryRun  bool                 `json:"dry_run"`
		Before  doctorSummary        `json:"before"`
		After   doctorSummary        `json:"after"`
		Repairs []doctorRepairAction `json:"repairs"`
	}
	if err := json.Unmarshal([]byte(out), &dryResp); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, out)
	}
	if !dryResp.Fix || !dryResp.DryRun || len(dryResp.Repairs) < 4 {
		t.Fatalf("expected dry-run repairs across categories, got %+v", dryResp)
	}
	// Verify nothing changed on disk during dry-run.
	if _, err := os.Stat(staleLockDir); err != nil {
		t.Fatalf("dry-run deleted staleLockDir: %v", err)
	}
	if _, err := os.Stat(staleLockFile); err != nil {
		t.Fatalf("dry-run deleted staleLockFile: %v", err)
	}
	if pending, _ := h.app.Vault.PendingJournals(); len(pending) != 1 {
		t.Fatalf("dry-run cleared pending journal: %+v", pending)
	}
	regCheck, _ := h.app.Vault.LoadRegistry()
	if r, _ := regCheck.FindAccount("agy", "ag_main"); !r.Quarantined {
		t.Fatal("dry-run cleared quarantine")
	}

	// Real `--fix` repairs everything deterministically.
	code, out, errOut = h.run("doctor", "--fix", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("doctor --fix failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var fixResp struct {
		OK      bool                 `json:"ok"`
		Fix     bool                 `json:"fix"`
		DryRun  bool                 `json:"dry_run"`
		Before  doctorSummary        `json:"before"`
		After   doctorSummary        `json:"after"`
		Repairs []doctorRepairAction `json:"repairs"`
	}
	if err := json.Unmarshal([]byte(out), &fixResp); err != nil {
		t.Fatalf("decode fix json: %v\n%s", err, out)
	}
	if !fixResp.OK || !fixResp.Fix || fixResp.DryRun {
		t.Fatalf("unexpected fix response: %+v", fixResp)
	}

	// Verify permissions tightened.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(h.app.Paths.DataDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("vault dir perm not tightened: %v err=%v", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(h.app.Paths.RegistryFile); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("registry perm not tightened: %v err=%v", info.Mode().Perm(), err)
		}
	}
	// Verify stale lock dir removed AND advisory flock anchor files preserved!
	if _, err := os.Stat(staleLockDir); !os.IsNotExist(err) {
		t.Fatalf("expected staleLockDir removed, err=%v", err)
	}
	if _, err := os.Stat(staleLockFile); err != nil {
		t.Fatalf("advisory flock anchor file MUST NOT be unlinked: %v", err)
	}
	if _, err := os.Stat(activeLockFile); err != nil {
		t.Fatalf("actively held lock file MUST NOT be removed: %v", err)
	}
	// Verify journal recovered, live account adopted, false quarantine cleared, zero accounts deleted.
	if pending, _ := h.app.Vault.PendingJournals(); len(pending) != 0 {
		t.Fatalf("expected journal recovered, remaining: %+v", pending)
	}
	regAfter, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if len(regAfter.Accounts) < initialCount+1 {
		t.Fatalf("expected live account adopted without deleting accounts: before=%d after=%d", initialCount, len(regAfter.Accounts))
	}
	if r, _ := regAfter.FindAccount("agy", "ag_main"); r.Quarantined {
		t.Fatalf("expected false quarantine cleared, got %+v", r)
	}
	if fixResp.After.Warn >= fixResp.Before.Warn {
		t.Fatalf("expected warn count to drop after fix: before=%+v after=%+v", fixResp.Before, fixResp.After)
	}
}

func TestDoctorFixRealClaudeProviderIntegration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission test")
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "vault")
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	cp := claude.New(paths, vault, settings)
	reg := provider.NewRegistry(cp)
	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: reg,
		IsTTY:    func() bool { return false },
	}

	// Create live Claude credentials with loose 0644 permissions + stale proper-lockfile dir.
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credFile := filepath.Join(claudeDir, ".credentials.json")
	cfgFile := filepath.Join(home, ".claude.json")
	credJSON := `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-live","refreshToken":"sk-ant-ort01-live","expiresAt":4102444800000,"accountUuid":"uuid-fix"}}`
	cfgJSON := `{"oauthAccount":{"accountUuid":"uuid-fix","emailAddress":"fix@example.com"}}`
	if err := os.WriteFile(credFile, []byte(credJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	staleClaudeLock := lock.ClaudeOAuthRefreshLockDir(claudeDir)
	if err := os.Mkdir(staleClaudeLock, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(staleClaudeLock, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	var out, errBuf strings.Builder
	app.Stdout = &out
	app.Stderr = &errBuf

	// Dry-run must NOT tighten permissions or adopt account.
	rc := Run(context.Background(), app, []string{"doctor", "--fix", "--dry-run"})
	if rc != 0 {
		t.Fatalf("dry-run rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if info, _ := os.Stat(credFile); info.Mode().Perm() != 0o644 {
		t.Fatalf("dry-run mutated credFile perm: %o", info.Mode().Perm())
	}

	// Real fix tightens Claude perms, removes stale Claude lock dir, and adopts live account.
	out.Reset()
	errBuf.Reset()
	rc = Run(context.Background(), app, []string{"doctor", "--fix"})
	if rc != 0 {
		t.Fatalf("fix rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if info, _ := os.Stat(credFile); info.Mode().Perm() != 0o600 {
		t.Fatalf("expected credFile perm 0600, got %04o", info.Mode().Perm())
	}
	if _, err := os.Stat(staleClaudeLock); !os.IsNotExist(err) {
		t.Fatalf("expected stale Claude lock removed, err=%v", err)
	}
	loadedReg, _ := vault.LoadRegistry()
	if len(loadedReg.AccountsForProvider("claude")) != 1 {
		t.Fatalf("expected live Claude account adopted, got %+v", loadedReg.Accounts)
	}
}

func TestConfigGetSetValidationAndIntegration(t *testing.T) {
	h := newHarness(t)
	t.Setenv("NO_COLOR", "1") // Must NOT leak into config.json on `config set`!

	// Set multiple validated keys.
	for _, tc := range []struct {
		key     string
		val     string
		wantKey string
		wantVal string
	}{
		{"auto_reload", "true", "auto_reload", "true"},
		{"default_strategy", "weekly-first", "default_strategy", "weekly-first"},
		{"storage_mode", "file", "storage_mode", "file"},
		{"warn_pct", "25", "warn_pct", "25"},
		{"usage_freshness_sec", "300", "usage_freshness_sec", "300"},
		{"default_provider", "agy", "default_provider", "agy"},
		{"rotate_threshold_pct", "12", "rotate_threshold_pct", "12"},
		{"min_backup_quota_pct", "30", "min_backup_quota_pct", "30"},
		{"backup_retention", "7", "backup_retention", "7"},
	} {
		code, out, errOut := h.run("config", "set", tc.key, tc.val, "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("config set %s %s failed: code=%d err=%q out=%q", tc.key, tc.val, code, errOut, out)
		}
		code, out, errOut = h.run("config", "get", tc.key)
		if code != 0 || errOut != "" {
			t.Fatalf("config get %s failed: code=%d err=%q out=%q", tc.key, code, errOut, out)
		}
		if strings.TrimSpace(out) != tc.wantVal {
			t.Fatalf("config get %s = %q, want %q", tc.key, strings.TrimSpace(out), tc.wantVal)
		}
	}

	// Verify transient NO_COLOR=1 was NOT persisted into config.json.
	stored, err := config.LoadSettingsStored(h.app.Paths.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if stored.NoColor {
		t.Fatal("transient NO_COLOR env var leaked into persisted config.json")
	}
	if !stored.AutoReload || stored.DefaultStrategy != "weekly-first" || stored.WarnPct != 25 || stored.UsageFreshnessSec != 300 || stored.AgyStorageMode != "file" {
		t.Fatalf("stored settings mismatch: %+v", stored)
	}

	// Validation errors exit 2.
	for _, bad := range [][]string{
		{"config", "set", "unknown_key", "1"},
		{"config", "get", "unknown_key"},
		{"config", "set", "auto_reload", "maybe"},
		{"config", "set", "default_strategy", "bogus"},
		{"config", "set", "storage_mode", "s3"},
		{"config", "set", "warn_pct", "101"},
		{"config", "set", "usage_freshness_sec", "30"},
		{"config", "set", "rotate_threshold_pct", "100"},
	} {
		code, _, _ := h.run(bad...)
		if code != 2 {
			t.Fatalf("%v: expected exit 2, got %d", bad, code)
		}
	}

	// Integration 1: `best` honors default_strategy=weekly-first when --strategy is omitted!
	now := h.app.Now().UTC()
	soon := now.Add(2 * time.Hour)
	later := now.Add(5 * 24 * time.Hour)
	h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_main", FetchedAt: now,
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini", Window: "weekly", RemainingPct: 90, ResetsAt: &later}},
	}
	h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini", Window: "weekly", RemainingPct: 50, ResetsAt: &soon}},
	}
	code, out, errOut := h.run("best", "agy", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("best agy --dry-run failed: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, `"strategy": "weekly-first"`) || !strings.Contains(out, `"id": "ag_alt"`) {
		t.Fatalf("best did not honor configured default_strategy=weekly-first:\n%s", out)
	}

	// Integration 2: `usage_freshness_sec=300` prevents refetching 120s-old agy cache entries!
	cacheNow := time.Now().UTC()
	rem70 := 70.0
	for _, id := range []string{"ag_main", "ag_alt"} {
		_ = h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", id), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: id, Source: "cli", BindingRemPct: &rem70, FetchedAt: cacheNow.Add(-120 * time.Second),
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: rem70}},
		}, provider.DefaultAgyFreshness)
	}
	var agyFetches atomic.Int32
	h.agy.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		agyFetches.Add(1)
		return h.agy.quotas[acct.ID], nil
	}
	code, _, errOut = h.run("list", "--provider", "agy")
	if code != 0 || errOut != "" {
		t.Fatalf("list agy failed: code=%d err=%q", code, errOut)
	}
	if agyFetches.Load() != 0 {
		t.Fatalf("expected 0 fetches with usage_freshness_sec=300 and 120s-old cache, got %d", agyFetches.Load())
	}
}

func TestCompletionV040CommandsAndShellSyntax(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, err := CompletionScript(shell)
		if err != nil {
			t.Fatalf("CompletionScript(%s): %v", shell, err)
		}
		for _, want := range []string{
			"disable", "enable", "priority", "priority-weekly-first",
			"auto_reload", "default_strategy", "warn_pct", "usage_freshness_sec",
		} {
			if !strings.Contains(script, want) {
				t.Fatalf("%s completion missing %q", shell, want)
			}
		}
		if shell == "fish" {
			for _, want := range []string{"-l fix", "-l dry-run", "-l max-age", "-l all", "-l best"} {
				if !strings.Contains(script, want) {
					t.Fatalf("fish completion missing %q", want)
				}
			}
		} else {
			for _, want := range []string{"--fix", "--dry-run", "--max-age", "--all", "--best"} {
				if !strings.Contains(script, want) {
					t.Fatalf("%s completion missing %q", shell, want)
				}
			}
		}
	}

	if bashBin, err := exec.LookPath("bash"); err == nil {
		script, _ := CompletionScript("bash")
		tmp := filepath.Join(t.TempDir(), "subhop.bash")
		if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bashBin, "-n", tmp).CombinedOutput(); err != nil {
			t.Fatalf("bash -n failed: %v\n%s", err, string(out))
		}
	}
	if zshBin, err := exec.LookPath("zsh"); err == nil {
		script, _ := CompletionScript("zsh")
		tmp := filepath.Join(t.TempDir(), "subhop.zsh")
		if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(zshBin, "-n", tmp).CombinedOutput(); err != nil {
			t.Fatalf("zsh -n failed: %v\n%s", err, string(out))
		}
	}
	bashScript, _ := CompletionScript("bash")
	if strings.Contains(bashScript, `compgen -W "${dyn}"`) {
		t.Fatal("bash completion must not pass dynamic account output through compgen -W")
	}
}

func TestFlagshipReviewP1SecurityRegressions(t *testing.T) {
	t.Run("config_set_rejects_enabling_encryption_when_plaintext_snapshots_exist", func(t *testing.T) {
		tmp := t.TempDir()
		paths := config.ResolvePathsFor(tmp, filepath.Join(tmp, "vault"))
		s := config.DefaultSettings()
		s.EncryptSnapshots = false
		if err := config.SaveSettings(paths.ConfigFile, s); err != nil {
			t.Fatal(err)
		}
		v, err := store.OpenVault(paths, s)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = v.Close() }()
		if err := v.WriteSnapshot("claude", "acc1", []byte(`{"test":1}`)); err != nil {
			t.Fatal(err)
		}
		app := &App{
			Paths:    paths,
			Settings: s,
			Vault:    v,
			Registry: provider.NewRegistry(),
			IsTTY:    func() bool { return false },
		}
		var out, errBuf strings.Builder
		app.Stdout = &out
		app.Stderr = &errBuf
		rc := Run(context.Background(), app, []string{"config", "set", "encrypt_snapshots", "true"})
		if rc != 2 || !strings.Contains(errBuf.String(), "plaintext vault snapshots exist") {
			t.Fatalf("expected exit 2 refusing plaintext->encrypted stranding, got rc=%d err=%q", rc, errBuf.String())
		}
	})

	t.Run("open_vault_read_only_never_mutates_dirs_or_creates_key", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX perm check")
		}
		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "vault")
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		paths := config.ResolvePathsFor(tmp, dataDir)
		v, err := store.OpenVaultReadOnly(paths, config.DefaultSettings())
		if err != nil {
			t.Fatalf("OpenVaultReadOnly: %v", err)
		}
		defer func() { _ = v.Close() }()
		info, err := os.Stat(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("OpenVaultReadOnly mutated DataDir perm to %04o", info.Mode().Perm())
		}
		if _, err := os.Stat(paths.EncryptionKey); !os.IsNotExist(err) {
			t.Fatalf("OpenVaultReadOnly created encryption.key: %v", err)
		}
	})

	t.Run("chmod_no_follow_rejects_symlinks", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX O_NOFOLLOW check")
		}
		tmp := t.TempDir()
		realFile := filepath.Join(tmp, "real")
		if err := os.WriteFile(realFile, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmp, "link")
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		if err := chmodNoFollow(link, 0o600, false); err == nil {
			t.Fatal("expected chmodNoFollow to reject symlink")
		}
		if info, _ := os.Stat(realFile); info.Mode().Perm() != 0o644 {
			t.Fatalf("symlink target perm changed to %04o", info.Mode().Perm())
		}
	})

	t.Run("doctor_fix_syncs_missing_agy_onboarding_tracks_and_tightens_perms", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX perm check")
		}
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		dataDir := filepath.Join(tmp, "vault")
		t.Setenv("HOME", home)
		t.Setenv("SUBHOP_AGY_TOKEN_FILE", "")
		t.Setenv("SUBHOP_AGY_STORAGE", "file")

		paths := config.ResolvePathsFor(home, dataDir)
		settings := config.DefaultSettings()
		settings.AgyStorageMode = "file"
		vault, err := store.OpenVault(paths, settings)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = vault.Close() }()

		ap := agy.New(paths, vault, settings)
		ap.SetStorageMode("file")

		// Seed live consumer token + consumer-only onboarding.json (with loose 0644 mode),
		// plus an imported GCP PayGo account in the vault so enterpriseOnboardingComplete is missing.
		cliDir := filepath.Join(home, ".gemini", "antigravity-cli")
		cacheDir := filepath.Join(cliDir, "cache")
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			t.Fatal(err)
		}
		consRaw := []byte(`{"token":{"access_token":"ya29.c","refresh_token":"1//c","token_type":"Bearer"},"auth_method":"consumer","unified":true,"id_token_email":"c@example.com"}`)
		if err := os.WriteFile(filepath.Join(cliDir, "antigravity-oauth-token-unified"), consRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cliDir, "antigravity-oauth-token-unified-session"), []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".gemini", "antigravity-unified-session"), []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cliDir, "installation_id"), []byte("11111111-2222-4333-8444-555555555555"), 0o600); err != nil {
			t.Fatal(err)
		}
		recCons, err := ap.CaptureLive(context.Background(), "cons")
		if err != nil {
			t.Fatalf("CaptureLive: %v", err)
		}

		// Add GCP PayGo account to vault and overwrite onboarding.json back to consumer-only with 0644 mode.
		paygoSnap := []byte(`{"schema_version":1,"slot_id":"acct_paygo01","generation":1,"credential":{"token":{"access_token":"ya29.p","refresh_token":"1//p","token_type":"Bearer"},"auth_method":"gcp","unified":true,"id_token_email":"p@example.com","project_id":"proj-1","region":"global"}}`)
		if err := vault.WriteSnapshot("agy", "acct_paygo01", paygoSnap); err != nil {
			t.Fatal(err)
		}
		vreg, err := vault.LoadRegistry()
		if err != nil {
			t.Fatal(err)
		}
		vreg.UpsertAccount(store.AccountRecord{
			ID:         "acct_paygo01",
			Provider:   "agy",
			Email:      "p@example.com",
			Alias:      "paygo",
			AuthMethod: "gcp",
			ProjectID:  "proj-1",
			Region:     "global",
			Plan:       "paygo",
			Generation: 1,
		})
		vreg.SetActive("agy", recCons.ID)
		if err := vault.SaveRegistry(vreg); err != nil {
			t.Fatal(err)
		}
		onbPath := filepath.Join(cacheDir, "onboarding.json")
		beforeOnb := "{\n  \"consumerOnboardingComplete\": true,\n  \"onboardingComplete\": true\n}\n"
		if err := os.WriteFile(onbPath, []byte(beforeOnb), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(onbPath, 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf strings.Builder
		app := &App{
			Paths:    paths,
			Settings: settings,
			Vault:    vault,
			Registry: provider.NewRegistry(ap),
			Stdout:   &out,
			Stderr:   &errBuf,
			IsTTY:    func() bool { return false },
		}

		// 1. Dry-run previews local_config + permissions without mutating onboarding.json.
		rc := Run(context.Background(), app, []string{"doctor", "--fix", "--dry-run", "--json"})
		if rc != 0 {
			t.Fatalf("dry-run rc=%d err=%s out=%s", rc, errBuf.String(), out.String())
		}
		gotDry, _ := os.ReadFile(onbPath)
		if string(gotDry) != beforeOnb {
			t.Fatalf("dry-run mutated onboarding.json: %s", string(gotDry))
		}
		if info, _ := os.Stat(onbPath); info.Mode().Perm() != 0o644 {
			t.Fatalf("dry-run mutated onboarding.json mode: %04o", info.Mode().Perm())
		}

		// 2. Real --fix syncs enterpriseOnboardingComplete and tightens mode to 0600.
		out.Reset()
		errBuf.Reset()
		rc = Run(context.Background(), app, []string{"doctor", "--fix", "--json"})
		if rc != 0 {
			t.Fatalf("fix rc=%d err=%s out=%s", rc, errBuf.String(), out.String())
		}
		gotFixed, err := os.ReadFile(onbPath)
		if err != nil {
			t.Fatal(err)
		}
		wantFixed := "{\n  \"consumerOnboardingComplete\": true,\n  \"enterpriseOnboardingComplete\": true,\n  \"onboardingComplete\": true\n}\n"
		if string(gotFixed) != wantFixed {
			t.Fatalf("fixed onboarding.json =\n%s\nwant:\n%s", string(gotFixed), wantFixed)
		}
		if info, _ := os.Stat(onbPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("expected onboarding.json mode 0600 after fix, got %04o", info.Mode().Perm())
		}
	})
}
