package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestAccountControlsDisableEnablePriorityAndManualUse(t *testing.T) {
	h := newHarness(t)
	now := h.app.Now().UTC()
	soon := now.Add(2 * time.Hour)
	later := now.Add(4 * 24 * time.Hour)

	h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_main", FetchedAt: now,
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 40, ResetsAt: &later}},
	}
	h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 95, ResetsAt: &soon}},
	}

	// Disable ag_alt -> stays saved, skipped by best and rotate, still manually switchable via `use`.
	code, out, errOut := h.run("disable", "agy", "alt", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("disable failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, `"disabled": true`) || !strings.Contains(out, `"changed": true`) {
		t.Fatalf("unexpected disable json:\n%s", out)
	}

	// Idempotent second disable reports changed=false.
	code, out, errOut = h.run("disable", "--provider", "agy", "ag_alt", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"changed": false`) {
		t.Fatalf("idempotent disable failed: code=%d err=%q out=%q", code, errOut, out)
	}

	// `best agy` skips disabled ag_alt (95%) and stays on ag_main (40%).
	code, out, errOut = h.run("best", "agy", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("best agy --dry-run failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, `"skip_reason": "disabled"`) || !strings.Contains(out, `"already_best": true`) {
		t.Fatalf("expected disabled ag_alt skipped and ag_main kept:\n%s", out)
	}

	// `rotate` also skips disabled ag_alt.
	code, out, errOut = h.run("rotate", "--provider", "agy", "--force", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"should_switch": false`) {
		t.Fatalf("expected rotate to skip disabled ag_alt: code=%d err=%q out=%q", code, errOut, out)
	}

	// Explicit `subhop use agy alt` still works on disabled account.
	code, out, errOut = h.run("use", "agy", "alt", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"to_id": "ag_alt"`) {
		t.Fatalf("expected explicit use on disabled account to succeed: code=%d err=%q out=%q", code, errOut, out)
	}

	// Re-enable ag_alt.
	code, out, errOut = h.run("enable", "agy", "alt", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"disabled": false`) || !strings.Contains(out, `"changed": true`) {
		t.Fatalf("enable failed: code=%d err=%q out=%q", code, errOut, out)
	}

	// Priority validation: reject out-of-range and non-integers.
	for _, bad := range []string{"-1", "1001", "high"} {
		code, _, errOut = h.run("priority", "agy", "main", bad)
		if code != 2 || !strings.Contains(errOut, "invalid priority") {
			t.Fatalf("expected exit 2 for priority %q, got code=%d err=%q", bad, code, errOut)
		}
	}

	// Set priority 200 on ag_main, 50 on ag_alt -> priority-weekly-first selects ag_main despite lower headroom & later reset.
	code, out, errOut = h.run("priority", "agy", "main", "200", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"priority": 200`) {
		t.Fatalf("priority main failed: code=%d err=%q out=%q", code, errOut, out)
	}
	code, out, errOut = h.run("priority", "--provider", "agy", "alt", "50", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"priority": 50`) {
		t.Fatalf("priority alt failed: code=%d err=%q out=%q", code, errOut, out)
	}

	// `list` renders [p200] badge.
	code, out, errOut = h.run("list", "--provider", "agy")
	if code != 0 || errOut != "" || !strings.Contains(out, "[p200]") {
		t.Fatalf("expected [p200] in list output: code=%d err=%q out=%q", code, errOut, out)
	}

	// `best agy --strategy priority-weekly-first` picks ag_main (p200) over active ag_alt (p50).
	code, out, errOut = h.run("best", "agy", "--strategy", "priority-weekly-first", "--dry-run")
	if code != 0 || errOut != "" || !strings.Contains(out, "would switch to: main") || !strings.Contains(out, "p200") {
		t.Fatalf("expected priority-weekly-first dry-run to pick ag_main: code=%d err=%q out=%q", code, errOut, out)
	}

	// Text output for disable/enable/priority.
	code, out, errOut = h.run("disable", "agy", "alt")
	if code != 0 || errOut != "" || !strings.Contains(out, "Disabled agy account") {
		t.Fatalf("disable text failed: code=%d err=%q out=%q", code, errOut, out)
	}
	code, out, errOut = h.run("enable", "agy", "alt")
	if code != 0 || errOut != "" || !strings.Contains(out, "Enabled agy account") {
		t.Fatalf("enable text failed: code=%d err=%q out=%q", code, errOut, out)
	}
	code, out, errOut = h.run("priority", "agy", "alt", "50")
	if code != 0 || errOut != "" || !strings.Contains(out, "already 50") {
		t.Fatalf("idempotent priority text failed: code=%d err=%q out=%q", code, errOut, out)
	}
}

func TestSmartBareBestAndBestAll(t *testing.T) {
	t.Run("bare_best_auto_targets_single_multi_account_provider", func(t *testing.T) {
		h := newHarness(t)
		reg, err := h.app.Vault.LoadRegistry()
		if err != nil {
			t.Fatal(err)
		}
		// Keep 2 agy accounts, reduce claude to 1 saved account.
		reg.RemoveAccount("claude", "cl_personal")
		if err := h.app.Vault.SaveRegistry(reg); err != nil {
			t.Fatal(err)
		}

		now := h.app.Now().UTC()
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 15}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90}},
		}

		// Bare `subhop best` auto-targets agy (the only provider with >1 account).
		code, out, errOut := h.run("best", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("smart bare best failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"provider": "agy"`) || !strings.Contains(out, `"to_id": "ag_alt"`) {
			t.Fatalf("expected auto-targeted agy switch to ag_alt, got:\n%s", out)
		}
	})

	t.Run("best_all_switches_multi_account_providers_and_skips_single_account", func(t *testing.T) {
		h := newHarness(t)
		now := h.app.Now().UTC()

		// Add a third provider (codex) with only 1 saved account to verify skipped_single_account.
		var codexFetches atomic.Int32
		codexProv := &fakeProvider{
			name:  "codex",
			vault: h.app.Vault,
			live:  provider.LiveIdentity{Found: true, MatchedID: "cx_only", Email: "only@example.com"},
			quotaFn: func(_ store.AccountRecord) (provider.QuotaSnapshot, error) {
				codexFetches.Add(1)
				return provider.QuotaSnapshot{}, nil
			},
		}
		h.app.Registry = provider.NewRegistry(h.claude, h.agy, codexProv)
		reg, err := h.app.Vault.LoadRegistry()
		if err != nil {
			t.Fatal(err)
		}
		reg.UpsertAccount(store.AccountRecord{
			ID: "cx_only", Provider: "codex", Email: "only@example.com", Alias: "solo",
		})
		reg.SetActive("codex", "cx_only")
		if err := h.app.Vault.SaveRegistry(reg); err != nil {
			t.Fatal(err)
		}

		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 20}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 88}},
		}
		h.claude.quotas["cl_work"] = provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_work", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 30}},
		}
		h.claude.quotas["cl_personal"] = provider.QuotaSnapshot{
			Provider: "claude", AccountID: "cl_personal", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 92}},
		}

		// Bare live `subhop best` with >1 multi-account providers suggests `--all`.
		code, _, errOut := h.run("best")
		if code != 2 || !strings.Contains(errOut, "--all") || !strings.Contains(errOut, "subhop best agy") {
			t.Fatalf("expected --all hint on ambiguous bare best, got code=%d err=%q", code, errOut)
		}

		// `subhop best --all --dry-run --json` skips single-account codex cleanly without fetching it.
		code, out, errOut := h.run("best", "--all", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best --all --dry-run failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if codexFetches.Load() != 0 {
			t.Fatalf("expected 0 quota fetches on skipped single-account provider, got %d", codexFetches.Load())
		}
		if !strings.Contains(out, `"skipped_single_account": true`) {
			t.Fatalf("expected skipped_single_account in dry-run json:\n%s", out)
		}

		// Live `subhop best --all --json` switches BOTH agy and claude, skips codex cleanly.
		code, out, errOut = h.run("best", "--all", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best --all --json failed: code=%d err=%q out=%q", code, errOut, out)
		}
		var payload struct {
			OK            bool                  `json:"ok"`
			All           bool                  `json:"all"`
			SwitchedCount int                   `json:"switched_count"`
			Providers     []bestProviderOutcome `json:"providers"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode best --all json: %v\n%s", err, out)
		}
		if !payload.OK || !payload.All || payload.SwitchedCount != 2 || len(payload.Providers) != 3 {
			t.Fatalf("unexpected best --all payload: %+v", payload)
		}
		if h.agy.live.MatchedID != "ag_alt" || h.claude.live.MatchedID != "cl_personal" {
			t.Fatalf("expected both providers switched: agy=%s claude=%s", h.agy.live.MatchedID, h.claude.live.MatchedID)
		}
		foundCodexSkip := false
		for _, p := range payload.Providers {
			if p.Provider == "codex" && p.SkippedSingleAcct && p.SkipReason == "skipped_single_account" {
				foundCodexSkip = true
			}
		}
		if !foundCodexSkip {
			t.Fatalf("expected codex skipped_single_account entry in %+v", payload.Providers)
		}
	})
}

func TestBestInteractiveInlineReloadPromptAndAutoReload(t *testing.T) {
	t.Run("interactive_tty_prompt_accepts_and_reloads_agy_panes", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)
		h.isTTY = true
		h.app.Stdin = strings.NewReader("y\n")

		now := h.app.Now().UTC()
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 10}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90}},
		}

		code, out, errOut := h.run("best", "agy")
		if code != 0 || strings.Contains(errOut, "error:") {
			t.Fatalf("best agy interactive reload failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, "Reload 1 quota-stalled agy session(s) now?") || !strings.Contains(out, "1 reloaded") {
			t.Fatalf("expected inline reload prompt and reload report, got:\n%s", out)
		}
	})

	t.Run("interactive_tty_prompt_declined_prints_adoption_note_without_reload", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)
		h.isTTY = true
		h.app.Stdin = strings.NewReader("n\n")

		now := h.app.Now().UTC()
		h.agy.quotas["ag_main"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_main", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 10}},
		}
		h.agy.quotas["ag_alt"] = provider.QuotaSnapshot{
			Provider: "agy", AccountID: "ag_alt", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90}},
		}

		code, out, errOut := h.run("best", "agy")
		if code != 0 || strings.Contains(errOut, "error:") {
			t.Fatalf("best agy decline reload failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, "Reload 1 quota-stalled agy session(s) now?") || !strings.Contains(out, "subhop reload") {
			t.Fatalf("expected prompt + adoption note on decline, got:\n%s", out)
		}
		if len(fm.sent) != 0 {
			t.Fatalf("expected 0 mux inputs when reload declined, got %+v", fm.sent)
		}
	})

	t.Run("auto_reload_setting_reloads_codex_without_prompt", func(t *testing.T) {
		h := newHarness(t)
		h.app.Settings.AutoReload = true

		codexProv := &fakeProvider{
			name:   "codex",
			vault:  h.app.Vault,
			live:   provider.LiveIdentity{Found: true, MatchedID: "cx_a", Email: "a@example.com"},
			quotas: map[string]provider.QuotaSnapshot{},
		}
		now := h.app.Now().UTC()
		codexProv.quotas["cx_a"] = provider.QuotaSnapshot{
			Provider: "codex", AccountID: "cx_a", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "codex-5h", Group: "Codex", Window: "5h", RemainingPct: 10}},
		}
		codexProv.quotas["cx_b"] = provider.QuotaSnapshot{
			Provider: "codex", AccountID: "cx_b", FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "codex-5h", Group: "Codex", Window: "5h", RemainingPct: 85}},
		}
		h.app.Registry = provider.NewRegistry(h.claude, h.agy, codexProv)
		reg, _ := h.app.Vault.LoadRegistry()
		reg.UpsertAccount(store.AccountRecord{ID: "cx_a", Provider: "codex", Email: "a@example.com"})
		reg.UpsertAccount(store.AccountRecord{ID: "cx_b", Provider: "codex", Email: "b@example.com"})
		reg.SetActive("codex", "cx_a")
		_ = h.app.Vault.SaveRegistry(reg)

		cm := &fakeCodexReloadMux{
			pane:   mux.Pane{ID: "block:cx-1", Session: "dev", Label: "codex"},
			screen: "OpenAI Codex (v0.174.0)\nYou've hit your usage limit.\n› \n  gpt-5.4 · 90% context left · ? for shortcuts\n",
		}
		h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) { return cm, nil }
		h.app.ReloadDefaults = mux.ReloadOptions{
			PollInterval:  5 * time.Millisecond,
			ExitTimeout:   500 * time.Millisecond,
			ResumeTimeout: 500 * time.Millisecond,
			SettleDelay:   5 * time.Millisecond,
			SendDelay:     5 * time.Millisecond,
			InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
				return []string{"codex", "--model", "gpt-5.4"}, nil
			},
		}

		code, out, errOut := h.run("best", "codex", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("best codex auto_reload failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, `"to_id": "cx_b"`) || !strings.Contains(out, `"reloaded": 1`) {
			t.Fatalf("expected auto_reload report with reloaded=1 in codex best json:\n%s", out)
		}
	})
}

type fakeCodexReloadMux struct {
	pane   mux.Pane
	screen string
}

func (f *fakeCodexReloadMux) Name() string { return "rex" }
func (f *fakeCodexReloadMux) ListPanes(_ context.Context, _ string) ([]mux.Pane, error) {
	return []mux.Pane{f.pane}, nil
}
func (f *fakeCodexReloadMux) Capture(_ context.Context, _ string) (string, error) {
	return f.screen, nil
}
func (f *fakeCodexReloadMux) SendText(_ context.Context, _ string, text string) error {
	switch {
	case strings.Contains(text, "/exit") || strings.Contains(text, "/quit"):
		f.screen = "dev@host /tmp\n$ \n"
	case strings.Contains(text, "resume"):
		f.screen = "OpenAI Codex (v0.174.0)\n› \n  gpt-5.4 · 90% context left · ? for shortcuts\n"
	}
	return nil
}
func (f *fakeCodexReloadMux) SendKey(_ context.Context, _ string, key mux.Key) error {
	if key == mux.KeyCtrlC {
		f.screen = "dev@host /tmp\n$ \n"
	}
	return nil
}
func (f *fakeCodexReloadMux) CurrentPaneID() string { return "" }

func TestRunBestReusesUsageCacheAndLaunchesIsolatedSlot(t *testing.T) {
	h := newHarness(t)
	cacheNow := time.Now().UTC()
	rem20, rem92 := 20.0, 92.0
	for id, rem := range map[string]float64{"cl_work": rem20, "cl_personal": rem92} {
		r := rem
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", id), "", provider.QuotaSnapshot{
			Provider: "claude", AccountID: id, Source: "api", BindingRemPct: &r, FetchedAt: cacheNow,
			Buckets: []provider.Bucket{
				{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: r},
				{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: r},
			},
		}, provider.DefaultClaudeFreshness); err != nil {
			t.Fatal(err)
		}
	}

	var claudeCalls atomic.Int32
	h.claude.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		claudeCalls.Add(1)
		return h.claude.quotas[acct.ID], nil
	}

	// `subhop run claude --best --bucket fable -- -p "hello"` selects cl_personal from warm cache
	// with 0 network calls, passes child args intact, and does NOT mutate active live account.
	code, _, errOut := h.run("run", "claude", "--best", "--strategy", "most-headroom", "--bucket", "fable", "--min-pct", "10", "--", "-p", "hello")
	if code != 0 {
		t.Fatalf("run claude --best failed: code=%d err=%q", code, errOut)
	}
	if claudeCalls.Load() != 0 {
		t.Fatalf("expected 0 live Claude network fetches with warm UsageCache, got %d", claudeCalls.Load())
	}
	if h.claude.runAccountID != "cl_personal" {
		t.Fatalf("run launched %q, want cl_personal", h.claude.runAccountID)
	}
	if len(h.claude.runArgs) != 2 || h.claude.runArgs[0] != "-p" || h.claude.runArgs[1] != "hello" {
		t.Fatalf("unexpected child args: %v", h.claude.runArgs)
	}
	if h.claude.live.MatchedID != "cl_work" {
		t.Fatalf("run --best must not mutate global live account, got %s", h.claude.live.MatchedID)
	}
	if !strings.Contains(errOut, "selected claude") {
		t.Fatalf("expected selection notice on stderr, got %q", errOut)
	}

	// Reject conflicting account target with --best.
	code, _, errOut = h.run("run", "claude", "work", "--best", "--", "-p", "hi")
	if code != 2 || !strings.Contains(errOut, "usage:") {
		t.Fatalf("expected exit 2 for run with target + --best, got code=%d err=%q", code, errOut)
	}
}

func TestRenderQuotaLinesPaceCuesAndUnifiedRotate(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	resetFast := now.Add(2*time.Hour + 30*time.Minute) // 50% elapsed on 5h; 40% rem -> fast ~1h40m left
	resetSurplus := now.Add(84 * time.Hour)            // 50% elapsed on 7d; 85% rem -> surplus
	resetOnPace := now.Add(2*time.Hour + 30*time.Minute)

	lines := RenderQuotaLines("claude", &provider.QuotaSnapshot{
		Provider: "claude",
		Buckets: []provider.Bucket{
			{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 40, ResetsAt: &resetFast},
			{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 85, ResetsAt: &resetSurplus},
		},
	}, makePalette(false), now, "  ")
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "fast ~1h40m left") {
		t.Fatalf("expected fast pace cue in RenderQuotaLines:\n%s", joined)
	}
	if !strings.Contains(joined, "surplus") {
		t.Fatalf("expected surplus pace cue in RenderQuotaLines:\n%s", joined)
	}

	onPaceLines := RenderQuotaLines("claude", &provider.QuotaSnapshot{
		Provider: "claude",
		Buckets: []provider.Bucket{
			{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 50, ResetsAt: &resetOnPace},
		},
	}, makePalette(false), now, "  ")
	if strings.Contains(strings.Join(onPaceLines, "\n"), "·") {
		t.Fatalf("expected no pace cue for on-pace bucket:\n%s", strings.Join(onPaceLines, "\n"))
	}

	// Unified rotate respects Claude account-wide 5h gating even when --family fable is high.
	h := newHarness(t)
	h.claude.quotas["cl_work"] = provider.QuotaSnapshot{
		Provider: "claude", AccountID: "cl_work", FetchedAt: now,
		Buckets: []provider.Bucket{
			{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 5},
			{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 5},
		},
	}
	h.claude.quotas["cl_personal"] = provider.QuotaSnapshot{
		Provider: "claude", AccountID: "cl_personal", FetchedAt: now,
		Buckets: []provider.Bucket{
			{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 0}, // account-wide exhausted
			{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 90},
		},
	}
	code, out, errOut := h.run("rotate", "--provider", "claude", "--family", "fable", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"should_switch": false`) {
		t.Fatalf("expected unified rotate to skip cl_personal with exhausted account-wide 5h: code=%d err=%q out=%q", code, errOut, out)
	}
}
