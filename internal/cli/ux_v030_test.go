package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestBestCommandAndUseBestFlag(t *testing.T) {
	t.Run("multi_provider_dry_run_prints_both_and_live_refuses_ambiguously", func(t *testing.T) {
		h := newHarness(t)
		now := h.app.Now().UTC()
		r5 := now.Add(1 * time.Hour)
		r7 := now.Add(24 * time.Hour)
		rem90, rem20, rem80, rem40 := 90.0, 20.0, 80.0, 40.0
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", BindingRemPct: &rem20, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 20, ResetsAt: &r5}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", BindingRemPct: &rem90, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90, ResetsAt: &r5}},
		}
		h.claude.quotas["cl_work"] = provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_work", BindingRemPct: &rem40, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 40, ResetsAt: &r5}},
		}
		h.claude.quotas["cl_personal"] = provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_personal", BindingRemPct: &rem80, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 80, ResetsAt: &r7}},
		}

		// Dry-run without provider prints ranked best per provider.
		code, out, errOut := h.run("best", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best --dry-run --json failed: code=%d err=%q out=%q", code, errOut, out)
		}
		var dryPayload struct {
			OK        bool `json:"ok"`
			DryRun    bool `json:"dry_run"`
			Providers []struct {
				Provider string `json:"provider"`
				Found    bool   `json:"found"`
				Best     struct {
					Record store.AccountRecord `json:"account"`
				} `json:"best"`
			} `json:"providers"`
		}
		if err := json.Unmarshal([]byte(out), &dryPayload); err != nil {
			t.Fatalf("decode dry-run json: %v\n%s", err, out)
		}
		if !dryPayload.OK || !dryPayload.DryRun || len(dryPayload.Providers) != 2 {
			t.Fatalf("expected 2 provider rankings, got %+v", dryPayload)
		}
		if dryPayload.Providers[0].Best.Record.ID != "ag_alt" || dryPayload.Providers[1].Best.Record.ID != "cl_personal" {
			t.Fatalf("unexpected ranked winners: %+v", dryPayload.Providers)
		}

		// Live switch without provider refuses ambiguously with crisp hint.
		code, _, errOut = h.run("best")
		if code != 2 {
			t.Fatalf("expected exit 2 for ambiguous live best, got code=%d err=%q", code, errOut)
		}
		if !strings.Contains(errOut, "subhop best agy") || !strings.Contains(errOut, "subhop best claude") {
			t.Fatalf("expected crisp provider hint, got: %q", errOut)
		}
	})

	t.Run("single_provider_switches_directly_and_already_best_avoids_churn", func(t *testing.T) {
		h := newHarness(t)
		reg, err := h.app.Vault.LoadRegistry()
		if err != nil {
			t.Fatal(err)
		}
		// Remove claude accounts so only agy has saved accounts.
		reg.RemoveAccount("claude", "cl_work")
		reg.RemoveAccount("claude", "cl_personal")
		if err := h.app.Vault.SaveRegistry(reg); err != nil {
			t.Fatal(err)
		}

		now := h.app.Now().UTC()
		rem15, rem88 := 15.0, 88.0
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", BindingRemPct: &rem15, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 15}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", BindingRemPct: &rem88, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 88}},
		}

		// Live switch without provider arg switches agy directly.
		code, out, errOut := h.run("best", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("single-provider best failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"already_best": false`) || !strings.Contains(out, `"switched": true`) || !strings.Contains(out, `"to_id": "ag_alt"`) {
			t.Fatalf("unexpected best switch json:\n%s", out)
		}

		// Second call sees ag_alt is already active -> already_best: true without calling Switch.
		h.agy.switchErr = context.DeadlineExceeded // would fail if Switch were called
		code, out, errOut = h.run("best", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("already-best should exit 0 without calling Switch: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"already_best": true`) || !strings.Contains(out, `"switched": false`) {
			t.Fatalf("expected already_best=true json, got:\n%s", out)
		}

		// After native logout (live wiped/absent while registry still names ag_alt),
		// best MUST NOT report already_best and MUST invoke Switch to restore live credentials.
		h.agy.switchErr = nil
		h.agy.live = provider.LiveIdentity{Found: false, Wiped: true}
		code, out, errOut = h.run("best", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best after logout failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"already_best": false`) || !strings.Contains(out, `"to_id": "ag_alt"`) {
			t.Fatalf("expected best to switch (not already_best) when live is logged out, got:\n%s", out)
		}
	})

	t.Run("use_best_with_strategy_bucket_and_reload", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		now := h.app.Now().UTC()
		soon := now.Add(2 * time.Hour)
		later := now.Add(5 * 24 * time.Hour)
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", FetchedAt: now,
			Buckets: []provider.Bucket{
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 90, ResetsAt: &later},
				{ID: "3p-weekly", Group: "Claude and GPT models", Window: "weekly", RemainingPct: 10, ResetsAt: &later},
			},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
			Buckets: []provider.Bucket{
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 50, ResetsAt: &soon},
				{ID: "3p-weekly", Group: "Claude and GPT models", Window: "weekly", RemainingPct: 85, ResetsAt: &soon},
			},
		}

		// Conflicting positional target with --best is rejected.
		code, _, errOut := h.run("use", "agy", "alt", "--best")
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Fatalf("expected exit 2 for target + --best, got code=%d err=%q", code, errOut)
		}

		// `subhop use agy --best --strategy weekly-first --bucket claude/gpt --reload`
		code, out, errOut := h.run("use", "agy", "--best", "--strategy", "weekly-first", "--bucket", "claude/gpt", "--reload", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("use agy --best --reload failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"to_id": "ag_alt"`) || !strings.Contains(out, `"reloaded": 1`) {
			t.Fatalf("expected switch to ag_alt + 1 reloaded pane, got:\n%s", out)
		}
	})

	t.Run("best_reuses_usage_cache_without_claude_network_burst", func(t *testing.T) {
		h := newHarness(t)
		cacheNow := time.Now().UTC()
		rem60, rem90 := 60.0, 90.0
		// Pre-populate fresh UsageCache entries for both Claude accounts.
		for id, rem := range map[string]float64{"cl_work": rem60, "cl_personal": rem90} {
			r := rem
			if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", id), "", provider.QuotaSnapshot{
				Provider: "claude", AccountID: id, Source: "api", BindingRemPct: &r, FetchedAt: cacheNow,
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: r}},
			}, provider.DefaultClaudeFreshness); err != nil {
				t.Fatal(err)
			}
		}

		var claudeCalls atomic.Int32
		h.claude.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
			claudeCalls.Add(1)
			return h.claude.quotas[acct.ID], nil
		}

		code, out, errOut := h.run("best", "claude", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best claude --dry-run failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if claudeCalls.Load() != 0 {
			t.Fatalf("expected 0 live Claude network fetches when cache is fresh, got %d", claudeCalls.Load())
		}
		if !strings.Contains(out, `"id": "cl_personal"`) {
			t.Fatalf("expected cl_personal selected from cache, got:\n%s", out)
		}
	})
}

func TestStatuslineStrictlyCacheOnlyAndFormats(t *testing.T) {
	h := newHarness(t)
	now := h.app.Now().UTC()

	// Hard guard: FetchQuota MUST NEVER be called by statusline.
	h.agy.quotaFn = func(_ store.AccountRecord) (provider.QuotaSnapshot, error) {
		t.Fatal("statusline violated 0-network invariant by calling agy.FetchQuota")
		return provider.QuotaSnapshot{}, nil
	}
	h.claude.quotaFn = func(_ store.AccountRecord) (provider.QuotaSnapshot, error) {
		t.Fatal("statusline violated 0-network invariant by calling claude.FetchQuota")
		return provider.QuotaSnapshot{}, nil
	}

	// Seed UsageCache for ag_main (87%, 46m reset) and cl_work (100%, no reset).
	reset46 := now.Add(46 * time.Minute)
	rem87, rem100 := 87.0, 100.0
	if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", "ag_main"), "", provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_main", Source: "cli", BindingRemPct: &rem87, LimitingGroup: "Gemini Models", FetchedAt: now,
		Buckets: []provider.Bucket{
			{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 87, ResetsAt: &reset46},
		},
	}, provider.DefaultAgyFreshness); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", "cl_work"), "", provider.QuotaSnapshot{
		Provider: "claude", AccountID: "cl_work", Source: "api", BindingRemPct: &rem100, LimitingGroup: "Claude", FetchedAt: now,
		Buckets: []provider.Bucket{
			{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 100},
		},
	}, provider.DefaultClaudeFreshness); err != nil {
		t.Fatal(err)
	}

	// Compact format without color.
	code, out, errOut := h.run("statusline", "--format", "compact", "--no-color")
	if code != 0 || errOut != "" {
		t.Fatalf("statusline compact failed: code=%d err=%q out=%q", code, errOut, out)
	}
	wantCompact := "agy:main 87% (46m) | claude:work 100%"
	if strings.TrimSpace(out) != wantCompact {
		t.Fatalf("compact statusline = %q, want %q", strings.TrimSpace(out), wantCompact)
	}

	// Short format.
	code, out, errOut = h.run("statusline", "--format", "short", "--no-color")
	if code != 0 || errOut != "" {
		t.Fatalf("statusline short failed: code=%d err=%q out=%q", code, errOut, out)
	}
	wantShort := "agy:87% | claude:100%"
	if strings.TrimSpace(out) != wantShort {
		t.Fatalf("short statusline = %q, want %q", strings.TrimSpace(out), wantShort)
	}

	// Warn threshold + ANSI color.
	rem12 := 12.0
	if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", "ag_main"), "", provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_main", Source: "cli", BindingRemPct: &rem12, FetchedAt: now,
		Buckets: []provider.Bucket{
			{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 12, ResetsAt: &reset46},
		},
	}, provider.DefaultAgyFreshness); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = h.run("statusline", "--provider", "agy", "--warn-pct", "15", "--color")
	if code != 0 || errOut != "" {
		t.Fatalf("statusline warn color failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, "\x1b[31m") || !strings.Contains(out, "12%!") {
		t.Fatalf("expected red ANSI warn + 12%%!, got %q", out)
	}

	// JSON format.
	code, out, errOut = h.run("statusline", "--json", "--warn-pct", "15")
	if code != 0 || errOut != "" {
		t.Fatalf("statusline --json failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, `"warn": true`) || !strings.Contains(out, `"reset_in": "46m"`) {
		t.Fatalf("unexpected statusline json:\n%s", out)
	}
}

func TestWatchNonTTYValidationAndTUIHelpers(t *testing.T) {
	h := newHarness(t)
	h.app.IsTTY = func() bool { return false }

	code, _, errOut := h.run("watch")
	if code != 2 || !strings.Contains(errOut, "requires an interactive terminal") {
		t.Fatalf("expected exit 2 non-TTY error for watch, got code=%d err=%q", code, errOut)
	}

	code, _, errOut = h.run("watch", "--interval", "0s")
	if code != 2 || !strings.Contains(errOut, "--interval must be positive") {
		t.Fatalf("expected exit 2 for --interval 0s, got code=%d err=%q", code, errOut)
	}

	// Key event distinction: 'r' -> keyRefresh, 'R' -> keyReload, 'b' -> keyBest.
	evs := parseKeyEvents([]byte("rRb"))
	if len(evs) != 3 || evs[0].kind != keyRefresh || evs[1].kind != keyReload || evs[2].kind != keyBest {
		t.Fatalf("unexpected key events for rRb: %+v", evs)
	}

	// Live pane badge formatting.
	badge := FormatPaneBadge(PaneSummary{Available: true, MuxName: "rex", TotalAgy: 3, Stalled: 1, Idle: 1, Busy: 1, Reloadable: 1}, makePalette(false))
	if badge != "3 agy panes (1 stalled, 1 idle, 1 busy)" {
		t.Fatalf("FormatPaneBadge = %q, want %q", badge, "3 agy panes (1 stalled, 1 idle, 1 busy)")
	}
	if empty := FormatPaneBadge(PaneSummary{}, makePalette(false)); empty != "" {
		t.Fatalf("expected empty badge when unavailable, got %q", empty)
	}

	// Dynamic TUI filter tabs include codex automatically.
	filters := buildTUIFilters([]string{"agy", "claude", "codex"}, nil)
	foundCodex := false
	for _, f := range filters {
		if f.key == "codex" && f.label == "Codex" {
			foundCodex = true
		}
	}
	if !foundCodex {
		t.Fatalf("expected Codex tab in dynamic filters, got %+v", filters)
	}

	// Probe pane summary against fake mux (1 stalled reloadable, 1 idle skipped, 1 busy skipped).
	fm := newCLIFakeMux()
	attachFakeMux(h, fm)
	sum := h.app.probePaneSummary(context.Background())
	if !sum.Available || sum.TotalAgy != 3 || sum.Stalled != 1 || sum.Idle != 1 || sum.Busy != 1 || sum.Reloadable != 1 {
		t.Fatalf("unexpected pane summary: %+v", sum)
	}

	// TUI [Reload] pill must be hidden when only idle panes or non-reloadable stalled panes exist,
	// and shown only when reloadable quota-stalled panes exist.
	idleOnlyFrame, _, _ := renderTUIFrameWithLayout(nil, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HasReload:   true,
		PaneSummary: PaneSummary{Available: true, MuxName: "rex", TotalAgy: 2, Idle: 2, Reloadable: 0},
	}, makePalette(false), time.Now(), 100, 24)
	if strings.Contains(idleOnlyFrame, "[Reload]") {
		t.Fatalf("expected [Reload] pill hidden when only idle panes exist, got:\n%s", idleOnlyFrame)
	}
	unreloadableStalledFrame, _, _ := renderTUIFrameWithLayout(nil, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HasReload:   true,
		PaneSummary: PaneSummary{Available: true, MuxName: "rex", TotalAgy: 1, Stalled: 1, Reloadable: 0},
	}, makePalette(false), time.Now(), 100, 24)
	if strings.Contains(unreloadableStalledFrame, "[Reload]") {
		t.Fatalf("expected [Reload] pill hidden when stalled pane is not reloadable, got:\n%s", unreloadableStalledFrame)
	}
	stalledFrame, _, _ := renderTUIFrameWithLayout(nil, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HasReload:   true,
		PaneSummary: PaneSummary{Available: true, MuxName: "rex", TotalAgy: 2, Stalled: 1, Idle: 1, Reloadable: 1},
	}, makePalette(false), time.Now(), 100, 24)
	if !strings.Contains(stalledFrame, "[Reload]") {
		t.Fatalf("expected [Reload] pill visible when stalled panes exist, got:\n%s", stalledFrame)
	}
}

func TestCompletionIncludesV030CommandsAndFlags(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, err := CompletionScript(shell)
		if err != nil {
			t.Fatalf("CompletionScript(%s): %v", shell, err)
		}
		for _, want := range []string{"best", "statusline", "watch", "most-headroom", "weekly-first", "5h-first", "claude/gpt", "codex"} {
			if !strings.Contains(script, want) {
				t.Fatalf("%s completion script missing %q", shell, want)
			}
		}
		if shell == "fish" {
			for _, want := range []string{"-l best", "-l strategy", "-l bucket"} {
				if !strings.Contains(script, want) {
					t.Fatalf("fish completion script missing %q", want)
				}
			}
		} else {
			for _, want := range []string{"--best", "--strategy", "--bucket"} {
				if !strings.Contains(script, want) {
					t.Fatalf("%s completion script missing %q", shell, want)
				}
			}
		}
	}
}
