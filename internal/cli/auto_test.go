package cli

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/autofailover"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func seedAutoAccounts(t *testing.T, h *testHarness) {
	t.Helper()
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	accts := []store.AccountRecord{
		{ID: "agy-1", Provider: "agy", Alias: "primary", Email: "primary@example.com"},
		{ID: "agy-2", Provider: "agy", Alias: "backup", Email: "backup@example.com"},
		{ID: "claude-1", Provider: "claude", Alias: "work", Email: "work@example.com"},
		{ID: "claude-2", Provider: "claude", Alias: "spare", Email: "spare@example.com"},
	}
	for _, a := range accts {
		reg.UpsertAccount(a)
	}
	reg.SetActive("agy", "agy-1")
	reg.SetActive("claude", "claude-1")
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-1", Email: "primary@example.com"}
	h.claude.live = provider.LiveIdentity{Found: true, MatchedID: "claude-1", Email: "work@example.com"}

	p0 := 0.0
	p60 := 60.0
	p40 := 40.0
	p90 := 90.0
	h.agy.quotas = map[string]provider.QuotaSnapshot{
		"agy-1": {
			Provider: "agy", AccountID: "agy-1",
			Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 0}},
			BindingRemPct: &p0, LimitingGroup: "Gemini 5h",
		},
		"agy-2": {
			Provider: "agy", AccountID: "agy-2",
			Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 60}},
			BindingRemPct: &p60, LimitingGroup: "Gemini 5h",
		},
	}
	h.claude.quotas = map[string]provider.QuotaSnapshot{
		"claude-1": {
			Provider: "claude", AccountID: "claude-1",
			Buckets:       []provider.Bucket{{ID: "5h", Group: "5h", Window: "5h", RemainingPct: 40}},
			BindingRemPct: &p40, LimitingGroup: "5h",
		},
		"claude-2": {
			Provider: "claude", AccountID: "claude-2",
			Buckets:       []provider.Bucket{{ID: "5h", Group: "5h", Window: "5h", RemainingPct: 90}},
			BindingRemPct: &p90, LimitingGroup: "5h",
		},
	}
}

func TestAutoTickDryRunSwitchCooldownAndHistory(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil // use fakeProvider quotas directly
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return nil, errors.New("no supported terminal multiplexer found")
	}

	// 1. Dry-run previews switch on agy (0% -> 60%) while holding claude (40% healthy), without mutating state.
	code, out, _ := h.run("--json", "auto", "tick", "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run code=%d out=%s", code, out)
	}
	var dry autoTickReport
	if err := json.Unmarshal([]byte(out), &dry); err != nil {
		t.Fatalf("decode dry-run: %v (%s)", err, out)
	}
	if !dry.OK || !dry.DryRun || dry.SwitchedCount != 0 {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}
	if h.agy.live.MatchedID != "agy-1" {
		t.Fatalf("dry-run mutated live active: %s", h.agy.live.MatchedID)
	}

	// 2. Real tick switches agy to agy-2, skips reload cleanly (no mux), leaves claude untouched.
	code, out, errOut := h.run("--json", "auto", "tick")
	if code != 0 {
		t.Fatalf("real tick code=%d out=%s err=%s", code, out, errOut)
	}
	var realRep autoTickReport
	if err := json.Unmarshal([]byte(out), &realRep); err != nil {
		t.Fatalf("decode real tick: %v", err)
	}
	if !realRep.OK || realRep.SwitchedCount != 1 {
		t.Fatalf("expected 1 switch, got %+v", realRep)
	}
	if h.agy.live.MatchedID != "agy-2" {
		t.Fatalf("expected agy switched to agy-2, got %s", h.agy.live.MatchedID)
	}
	if h.claude.live.MatchedID != "claude-1" {
		t.Fatalf("expected claude held at claude-1, got %s", h.claude.live.MatchedID)
	}

	// 3. Even if agy-2 immediately drops to 0% and agy-1 refills to 90%, cooldown holds!
	p0 := 0.0
	p90 := 90.0
	h.agy.quotas["agy-2"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-2",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 0}},
		BindingRemPct: &p0, LimitingGroup: "Gemini 5h",
	}
	h.agy.quotas["agy-1"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-1",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 90}},
		BindingRemPct: &p90, LimitingGroup: "Gemini 5h",
	}
	h.now = h.now.Add(1 * time.Minute) // still inside 5m cooldown
	code, out, _ = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("cooldown tick code=%d out=%s", code, out)
	}
	var coolRep autoTickReport
	if err := json.Unmarshal([]byte(out), &coolRep); err != nil {
		t.Fatalf("decode cooldown tick: %v", err)
	}
	if coolRep.SwitchedCount != 0 || len(coolRep.Providers) != 1 || coolRep.Providers[0].Decision.Action != autofailover.ActionHoldCooldown {
		t.Fatalf("expected cooldown hold, got %+v", coolRep)
	}

	// 4. After cooldown expires, it switches cleanly back to agy-1.
	h.now = h.now.Add(5 * time.Minute)
	code, out, _ = h.run("auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("post-cooldown tick code=%d out=%s", code, out)
	}
	if !strings.Contains(out, "Auto-switched agy:") || h.agy.live.MatchedID != "agy-1" {
		t.Fatalf("expected switch back to agy-1, got active=%s out=%s", h.agy.live.MatchedID, out)
	}

	// 5. Status shows history and policy (text + json).
	code, out, _ = h.run("auto", "status")
	if code != 0 || !strings.Contains(out, "AUTO-FAILOVER") || !strings.Contains(out, "RECENT SWITCHES") {
		t.Fatalf("auto status text failed: code=%d out=%s", code, out)
	}
	code, out, _ = h.run("--json", "auto", "status")
	if code != 0 || !strings.Contains(out, `"recent_history"`) {
		t.Fatalf("auto status json failed: code=%d out=%s", code, out)
	}
}

func TestAutoDaemonFlagKillSwitchAndLockContention(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil
	h.app.ServiceRunner = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("inactive\n"), errors.New("inactive")
	}

	// --daemon respects config auto_failover=false (no switch).
	code, out, _ := h.run("--json", "auto", "tick", "--daemon")
	if code != 0 {
		t.Fatalf("daemon disabled tick code=%d out=%s", code, out)
	}
	var rep autoTickReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode daemon tick: %v", err)
	}
	if rep.SwitchedCount != 0 || rep.ConfigEnabled {
		t.Fatalf("expected daemon no-op while disabled, got %+v", rep)
	}

	// Enable via `subhop auto on`.
	code, out, _ = h.run("auto", "on")
	if code != 0 || !strings.Contains(out, "Auto-failover enabled") {
		t.Fatalf("auto on failed: code=%d out=%s", code, out)
	}

	// Kill switch env overrides enabled config.
	h.env["SUBHOP_AUTO_DISABLE"] = "1"
	code, out, _ = h.run("--json", "auto", "tick", "--daemon")
	if code != 0 {
		t.Fatalf("kill-switch tick code=%d out=%s", code, out)
	}
	var ksRep autoTickReport
	if err := json.Unmarshal([]byte(out), &ksRep); err != nil {
		t.Fatalf("decode kill-switch: %v", err)
	}
	if !ksRep.KillSwitched || ksRep.SwitchedCount != 0 {
		t.Fatalf("expected kill-switch no-op, got %+v", ksRep)
	}
	delete(h.env, "SUBHOP_AUTO_DISABLE")

	// Lock contention skips cleanly with exit 0.
	lk, err := lock.AcquireFile(context.Background(), h.app.Paths.AutoLock, time.Second)
	if err != nil {
		t.Fatalf("AcquireFile: %v", err)
	}
	code, out, _ = h.run("--json", "auto", "tick")
	_ = lk.Unlock()
	if code != 0 {
		t.Fatalf("locked tick code=%d out=%s", code, out)
	}
	var lkRep autoTickReport
	if err := json.Unmarshal([]byte(out), &lkRep); err != nil {
		t.Fatalf("decode locked tick: %v", err)
	}
	if !lkRep.LockedSkipped || lkRep.SwitchedCount != 0 {
		t.Fatalf("expected locked skip, got %+v", lkRep)
	}

	// Disable via `subhop auto off`.
	code, out, _ = h.run("auto", "off")
	if code != 0 || !strings.Contains(out, "Auto-failover disabled") {
		t.Fatalf("auto off failed: code=%d out=%s", code, out)
	}
}

func TestAutoRunInstallUninstallAndConfigKeys(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil
	h.app.ExecutablePath = func() (string, error) {
		return filepath.Join(h.dir, "subhop"), nil
	}
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return nil, errors.New("no supported terminal multiplexer found")
	}

	// Foreground run with --max-ticks=1.
	code, out, errOut := h.run("auto", "run", "--interval", "15s", "--max-ticks", "1", "--dry-run")
	if code != 0 {
		t.Fatalf("auto run code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "subhop auto run started") || !strings.Contains(out, "would switch agy:") {
		t.Fatalf("unexpected auto run output: %s", out)
	}

	// Config keys round-trip via `subhop config set` / `get`.
	for _, kv := range [][2]string{
		{"auto_failover", "true"},
		{"auto_providers", "agy,claude"},
		{"auto_strategy", "weekly-first"},
		{"auto_bucket", "gemini"},
		{"auto_trigger_pct", "2"},
		{"auto_min_pct", "10"},
		{"auto_min_gain_pct", "8"},
		{"auto_cooldown_sec", "600"},
		{"auto_max_switches_per_hour", "4"},
		{"auto_interval_sec", "45"},
		{"auto_failover_reload", "false"},
	} {
		c, o, e := h.run("config", "set", kv[0], kv[1])
		if c != 0 {
			t.Fatalf("config set %s=%s failed: code=%d out=%s err=%s", kv[0], kv[1], c, o, e)
		}
		c, o, e = h.run("config", "get", kv[0])
		if c != 0 || strings.TrimSpace(o) != kv[1] {
			t.Fatalf("config get %s = %q (code=%d err=%s), want %q", kv[0], strings.TrimSpace(o), c, e, kv[1])
		}
	}
	if c, _, _ := h.run("config", "set", "auto_trigger_pct", "100"); c != 2 {
		t.Fatalf("expected validation error for auto_trigger_pct=100, got %d", c)
	}
	if c, _, _ := h.run("config", "set", "auto_providers", "bogus"); c != 2 {
		t.Fatalf("expected validation error for bogus auto_providers, got %d", c)
	}

	// Install / uninstall lifecycle with mocked ServiceRunner.
	active := false
	h.app.ServiceRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[1] == "is-active" {
			if active {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), errors.New("exit 3")
		}
		if (name == "systemctl" && len(args) >= 2 && args[1] == "enable") ||
			(name == "launchctl" && len(args) >= 1 && args[0] == "bootstrap") {
			active = true
		}
		if (name == "systemctl" && len(args) >= 2 && args[1] == "disable") ||
			(name == "launchctl" && len(args) >= 1 && args[0] == "bootout") {
			active = false
		}
		return []byte("ok"), nil
	}

	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		c, o, e := h.run("auto", "install", "--interval", "30s", "--provider", "agy", "--trigger-pct", "0")
		if c != 0 || !strings.Contains(o, "Installed and started") {
			t.Fatalf("auto install failed: code=%d out=%s err=%s", c, o, e)
		}
		c, o, e = h.run("auto", "uninstall")
		if c != 0 || !strings.Contains(o, "Uninstalled") {
			t.Fatalf("auto uninstall failed: code=%d out=%s err=%s", c, o, e)
		}
	}

	// Help & unknown subcommand.
	if c, o, _ := h.run("auto", "--help"); c != 0 || !strings.Contains(o, "SUBHOP_AUTO_DISABLE") {
		t.Fatalf("auto --help failed: code=%d out=%s", c, o)
	}
	if c, _, _ := h.run("auto", "bogus"); c != 2 {
		t.Fatalf("expected exit 2 for unknown subcommand, got %d", c)
	}
}

func TestAutoTickDefersBusyPaneAndCatchesUpOnceIdle(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil
	fm := newCLIFakeMux()
	attachFakeMux(h, fm)

	// Tick 1: agy-1 (0%) -> agy-2 (60%). block:idle-1 reloads immediately; block:busy-1 is skipped and queued.
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep1 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep1); err != nil {
		t.Fatalf("decode tick 1: %v (%s)", err, out)
	}
	if !rep1.OK || rep1.SwitchedCount != 1 || len(rep1.Providers) != 1 {
		t.Fatalf("unexpected tick 1 report: %+v", rep1)
	}
	if rep1.Providers[0].Reload == nil || rep1.Providers[0].Reload.Report.Summary.Reloaded != 1 {
		t.Fatalf("expected 1 pane reloaded immediately on tick 1, got %+v", rep1.Providers[0].Reload)
	}
	if rep1.Providers[0].PendingReloads != 1 {
		t.Fatalf("expected 1 busy pane queued for catch-up, got %+v", rep1.Providers[0])
	}

	// Tick 2: agy-2 is healthy (60%), block:busy-1 is STILL busy -> stays queued, never interrupted.
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep2 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("decode tick 2: %v (%s)", err, out)
	}
	if rep2.SwitchedCount != 0 || rep2.CatchUpReloaded != 0 || rep2.Providers[0].PendingReloads != 1 {
		t.Fatalf("expected busy pane to remain pending on tick 2, got %+v", rep2)
	}

	// Status surfaces pending reload count.
	code, stOut, _ := h.run("auto", "status")
	if code != 0 || !strings.Contains(stOut, "[pending reload: 1]") {
		t.Fatalf("expected pending reload badge in auto status, got code=%d out=%s", code, stOut)
	}

	// Tick 3: block:busy-1 finishes work and stalls on old account's quota -> catch-up reloads ONLY block:busy-1.
	fm.mu.Lock()
	fm.screens["block:busy-1"] = "⚠ You have exhausted your capacity on this model.\n" + testAgyIdle
	fm.mu.Unlock()
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 3 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep3 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep3); err != nil {
		t.Fatalf("decode tick 3: %v (%s)", err, out)
	}
	if rep3.SwitchedCount != 0 || rep3.CatchUpReloaded != 1 || rep3.Providers[0].PendingReloads != 0 {
		t.Fatalf("expected deferred busy pane caught up on tick 3, got %+v", rep3)
	}

	// Tick 4: queue is now empty; neither pane is reloaded again (idempotent, zero restart loop).
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 4 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep4 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep4); err != nil {
		t.Fatalf("decode tick 4: %v (%s)", err, out)
	}
	if rep4.SwitchedCount != 0 || rep4.CatchUpReloaded != 0 || rep4.Providers[0].Reload != nil {
		t.Fatalf("expected no reload on tick 4, got %+v", rep4)
	}
}
