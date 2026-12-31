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

	// Tick 1: agy-1 (0%) -> agy-2 (60%). block:stalled-1 reloads immediately; block:idle-1 is left alone; block:busy-1 is skipped and queued.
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
		t.Fatalf("expected 1 stalled pane reloaded immediately on tick 1, got %+v", rep1.Providers[0].Reload)
	}
	if rep1.Providers[0].PendingReloads != 1 {
		t.Fatalf("expected 1 busy pane queued for catch-up (idle pane must NOT be queued), got %+v", rep1.Providers[0])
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

	// Tick 3: block:busy-1 finishes work cleanly (returning to idle prompt) -> catch-up reloads ONLY block:busy-1,
	// while block:idle-1 (which was already idle at failover time) is NEVER touched!
	fm.mu.Lock()
	fm.screens["block:busy-1"] = testAgyIdle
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
	fm.mu.Lock()
	for _, ev := range fm.sent {
		if strings.HasPrefix(ev, "block:idle-1:") {
			fm.mu.Unlock()
			t.Fatalf("already-idle pane block:idle-1 must NEVER receive input during auto-failover, got %q", ev)
		}
	}
	fm.mu.Unlock()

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

type lateExitFakeMux struct {
	*cliFakeMux
	stallExit map[string]bool
	lastText  map[string]string
}

func (f *lateExitFakeMux) SendText(ctx context.Context, paneID string, text string) error {
	f.mu.Lock()
	if f.lastText == nil {
		f.lastText = make(map[string]string)
	}
	f.lastText[paneID] = text
	f.mu.Unlock()
	return f.cliFakeMux.SendText(ctx, paneID, text)
}

func (f *lateExitFakeMux) SendKey(ctx context.Context, paneID string, key mux.Key) error {
	f.mu.Lock()
	stalled := f.stallExit[paneID]
	last := f.lastText[paneID]
	if stalled && key == mux.KeyEnter && last == "/exit" {
		// Simulate agy taking longer than ExitTimeout to flush and exit.
		f.sent = append(f.sent, paneID+":KEY:"+string(key))
		f.mu.Unlock()
		return nil
	}
	if key == mux.KeyEnter && strings.HasPrefix(last, "agy ") {
		f.sent = append(f.sent, paneID+":KEY:"+string(key))
		f.screens[paneID] = testAgyIdle
		f.mu.Unlock()
		return nil
	}
	f.mu.Unlock()
	return f.cliFakeMux.SendKey(ctx, paneID, key)
}

func TestAutoTickRecoversLateExitedPaneInsteadOfOrphaning(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	const origUUID = "deadbeef-1111-2222-3333-444455556666"
	base := newCLIFakeMux()
	base.panes = []mux.Pane{{ID: "block:slow-exit", Session: "demo", Label: "shell"}}
	base.screens = map[string]string{"block:slow-exit": testAgyStalled}
	lm := &lateExitFakeMux{
		cliFakeMux: base,
		stallExit:  map[string]bool{"block:slow-exit": true},
	}

	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return lm, nil
	}
	h.app.ReloadDefaults = mux.ReloadOptions{
		ExitTimeout:   80 * time.Millisecond,
		ResumeTimeout: 300 * time.Millisecond,
		PollInterval:  10 * time.Millisecond,
		SettleDelay:   10 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
		InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions", "--conversation=" + origUUID}, nil
		},
	}

	// Tick 1: agy-1 (0%) -> agy-2 (60%). block:slow-exit receives /exit and times out before exiting.
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep1 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep1); err != nil {
		t.Fatalf("decode tick 1: %v (%s)", err, out)
	}
	if rep1.SwitchedCount != 1 || rep1.Providers[0].PendingReloads != 1 {
		t.Fatalf("expected switched + 1 RecoverExited pending reload, got %+v", rep1)
	}

	// Verify durable auto-state.json persisted RecoverExited metadata.
	st, err := autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	pend := st.Providers["agy"].PendingReloads
	if len(pend) != 1 || !pend[0].RecoverExited || pend[0].ConversationID != origUUID {
		t.Fatalf("expected durable RecoverExited hint with origUUID, got %+v", pend)
	}

	// Now simulate agy finishing its slow exit to bare shell right after Tick 1 returned.
	lm.mu.Lock()
	lm.stallExit["block:slow-exit"] = false
	lm.screens["block:slow-exit"] = testAgyExited
	lm.mu.Unlock()

	// Even if active quota API temporarily errors on Tick 2, RecoverExited panes MUST still recover!
	h.agy.quotas["agy-2"] = provider.QuotaSnapshot{Provider: "agy", AccountID: "agy-2", Error: "transient timeout"}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep2 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("decode tick 2: %v (%s)", err, out)
	}
	if rep2.CatchUpReloaded != 1 || rep2.Providers[0].PendingReloads != 0 {
		t.Fatalf("expected late-exited pane recovered on tick 2 instead of orphaned, got %+v", rep2)
	}

	// Verify relaunch preserved --dangerously-skip-permissions and resumed UUID.
	lm.mu.Lock()
	sentLog := strings.Join(lm.sent, "\n")
	lm.mu.Unlock()
	if !strings.Contains(sentLog, "agy --dangerously-skip-permissions --conversation="+testConvUUID) {
		t.Fatalf("expected preserved flags + exact UUID on catch-up recovery, sent:\n%s", sentLog)
	}

	// Verify PrunePendingReloads re-targets RecoverExited items across active account switches.
	retargeted := autofailover.PrunePendingReloads([]autofailover.PendingReload{
		{PaneID: "block:a", TargetID: "agy-2", QueuedAt: h.now, RecoverExited: true, ConversationID: origUUID},
		{PaneID: "block:b", TargetID: "agy-2", QueuedAt: h.now, RecoverExited: false},
	}, h.now.Add(1*time.Minute), "agy-3")
	if len(retargeted) != 1 || retargeted[0].PaneID != "block:a" || retargeted[0].TargetID != "agy-3" {
		t.Fatalf("expected RecoverExited item re-targeted to agy-3 and non-exited item pruned, got %+v", retargeted)
	}
}

func TestAutoTickUnhealthyRecoverOnlySkipsStillRunningPaneAndPreservesRecoverAcrossSwitch(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	reg.UpsertAccount(store.AccountRecord{ID: "agy-3", Provider: "agy", Alias: "third", Email: "third@example.com"})
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	p0 := 0.0
	p50 := 50.0
	p90 := 90.0
	// Keep agy-3 below agy-2 (60%) on Tick 1 so Tick 1 deterministically switches agy-1 -> agy-2.
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 50}},
		BindingRemPct: &p50, LimitingGroup: "Gemini 5h",
	}
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	const origUUID = "cccccccc-dddd-eeee-ffff-111111111111"
	base := newCLIFakeMux()
	base.panes = []mux.Pane{{ID: "block:still-running", Session: "s1", Window: "0", Label: "still-running"}}
	base.screens = map[string]string{"block:still-running": testAgyStalled}
	lm := &lateExitFakeMux{
		cliFakeMux: base,
		stallExit:  map[string]bool{"block:still-running": true},
	}

	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return lm, nil
	}
	h.app.ReloadDefaults = mux.ReloadOptions{
		ExitTimeout:   60 * time.Millisecond,
		ResumeTimeout: 250 * time.Millisecond,
		PollInterval:  10 * time.Millisecond,
		SettleDelay:   10 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
		InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions", "--conversation=" + origUUID}, nil
		},
	}

	// Tick 1: switch agy-1 -> agy-2; block:still-running times out after /exit -> queued as RecoverExited.
	code, _, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d err=%s", code, errOut)
	}

	// Tick 2: active agy-2 is UNHEALTHY (transient error), and block:still-running is STILL running agy.
	// RecoverOnly mode must NOT send /exit or reload it while active account is unhealthy.
	lm.mu.Lock()
	lm.sent = nil
	lm.mu.Unlock()
	h.agy.quotas["agy-2"] = provider.QuotaSnapshot{Provider: "agy", AccountID: "agy-2", Error: "transient timeout"}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	lm.mu.Lock()
	sentOnUnhealthy := append([]string(nil), lm.sent...)
	lm.mu.Unlock()
	if len(sentOnUnhealthy) != 0 {
		t.Fatalf("unhealthy RecoverOnly tick must NOT send input to still-running pane, sent=%v", sentOnUnhealthy)
	}

	// Tick 3: agy-2 drops to 0% and agy-3 has 90% -> back-to-back failover switch to agy-3.
	// Reload fails again on block:still-running -> carried RecoverExited hint is re-targeted to agy-3
	// AND Attempts increments (not reset to 0) so MaxPendingReloadAttempts still bounds retries.
	h.agy.quotas["agy-2"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-2",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 0}},
		BindingRemPct: &p0, LimitingGroup: "Gemini 5h",
	}
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 90}},
		BindingRemPct: &p90, LimitingGroup: "Gemini 5h",
	}
	h.now = h.now.Add(10 * time.Minute)
	code, _, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 3 failed: code=%d err=%s", code, errOut)
	}
	st, err := autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	pend := st.Providers["agy"].PendingReloads
	if len(pend) != 1 || !pend[0].RecoverExited || pend[0].TargetID != "agy-3" || pend[0].ConversationID != origUUID {
		t.Fatalf("expected RecoverExited hint carried and re-targeted to agy-3 across switch, got %+v", pend)
	}
	if pend[0].Attempts != 1 {
		t.Fatalf("expected Attempts incremented to 1 on repeat failure across switch, got %+v", pend[0])
	}

	// Tick 4: switch agy-3 (0%) -> agy-1 (90%) with --no-reload: prior RecoverExited hint MUST NOT be
	// dropped when reload is disabled, and its Attempts=1 must be preserved intact.
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 0}},
		BindingRemPct: &p0, LimitingGroup: "Gemini 5h",
	}
	h.agy.quotas["agy-1"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-1",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 90}},
		BindingRemPct: &p90, LimitingGroup: "Gemini 5h",
	}
	h.now = h.now.Add(10 * time.Minute)
	code, _, errOut = h.run("--json", "auto", "tick", "--provider", "agy", "--no-reload")
	if code != 0 {
		t.Fatalf("tick 4 failed: code=%d err=%s", code, errOut)
	}
	st, err = autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState tick 4: %v", err)
	}
	pend = st.Providers["agy"].PendingReloads
	if len(pend) != 1 || !pend[0].RecoverExited || pend[0].TargetID != "agy-1" || pend[0].Attempts != 1 {
		t.Fatalf("expected RecoverExited hint preserved with Attempts=1 on --no-reload switch, got %+v", pend)
	}
}

type flakyCaptureMux struct {
	*cliFakeMux
	failOnce map[string]bool
}

func (f *flakyCaptureMux) Capture(ctx context.Context, paneID string) (string, error) {
	f.mu.Lock()
	shouldFail := f.failOnce[paneID]
	if shouldFail {
		delete(f.failOnce, paneID)
	}
	f.mu.Unlock()
	if shouldFail {
		return "", errors.New("transient capture error")
	}
	return f.cliFakeMux.Capture(ctx, paneID)
}

func TestAutoTickCaptureFailureDoesNotBypassIdleGuardAndCarriesBusyAcrossFailover(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	reg.UpsertAccount(store.AccountRecord{ID: "agy-3", Provider: "agy", Alias: "third", Email: "third@example.com"})
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	p0 := 0.0
	p50 := 50.0
	p90 := 90.0
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 50}},
		BindingRemPct: &p50, LimitingGroup: "Gemini 5h",
	}
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	base := newCLIFakeMux()
	base.panes = []mux.Pane{
		{ID: "block:flaky-idle", Session: "s1", Window: "0", Label: "flaky-idle"},
		{ID: "block:busy-carry", Session: "s1", Window: "1", Label: "busy-carry"},
		{ID: "block:plain-idle", Session: "s1", Window: "2", Label: "plain-idle"},
	}
	base.screens = map[string]string{
		"block:flaky-idle": testAgyIdle,
		"block:busy-carry": testAgyBusy,
		"block:plain-idle": testAgyIdle,
	}
	fm := &flakyCaptureMux{
		cliFakeMux: base,
		failOnce:   map[string]bool{"block:flaky-idle": true},
	}
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return fm, nil
	}
	h.app.ReloadDefaults = mux.ReloadOptions{
		ExitTimeout:   200 * time.Millisecond,
		ResumeTimeout: 200 * time.Millisecond,
		PollInterval:  5 * time.Millisecond,
		SettleDelay:   5 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
	}

	// Tick 1: switch agy-1 -> agy-2.
	// - block:flaky-idle fails CapturePane (queued with AllowIdleDrain=false)
	// - block:busy-carry is busy (queued with AllowIdleDrain=true)
	// - block:plain-idle is idle (skipped, never queued)
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	st, err := autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	byID := map[string]autofailover.PendingReload{}
	for _, p := range st.Providers["agy"].PendingReloads {
		byID[p.PaneID] = p
	}
	if len(byID) != 2 || byID["block:flaky-idle"].AllowIdleDrain || !byID["block:busy-carry"].AllowIdleDrain {
		t.Fatalf("unexpected pending AllowIdleDrain flags after tick 1: %+v", st.Providers["agy"].PendingReloads)
	}

	// Tick 2: agy-2 is healthy. Capture succeeds on block:flaky-idle (it is StateIdle),
	// while block:busy-carry is still busy.
	// block:flaky-idle MUST NOT be reloaded and must be pruned from pending reloads.
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep2 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("decode tick 2 json: %v\n%s", err, out)
	}
	if rep2.CatchUpReloaded != 0 {
		t.Fatalf("flaky-idle pane must NOT be reloaded on catch-up tick, got %+v", rep2)
	}
	st, err = autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState tick 2: %v", err)
	}
	if len(st.Providers["agy"].PendingReloads) != 1 || st.Providers["agy"].PendingReloads[0].PaneID != "block:busy-carry" {
		t.Fatalf("expected only busy-carry remaining after flaky-idle pruned, got %+v", st.Providers["agy"].PendingReloads)
	}

	// Tick 3: busy-carry finishes into StateIdle right as agy-2 hits 0% and fails over to agy-3 (90%).
	// Carried AllowIdleDrain ensures busy-carry reloads onto agy-3 while plain-idle and flaky-idle stay untouched.
	base.mu.Lock()
	base.screens["block:busy-carry"] = testAgyIdle
	base.mu.Unlock()
	h.agy.quotas["agy-2"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-2",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 0}},
		BindingRemPct: &p0, LimitingGroup: "Gemini 5h",
	}
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 90}},
		BindingRemPct: &p90, LimitingGroup: "Gemini 5h",
	}
	h.now = h.now.Add(10 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 3 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep3 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep3); err != nil {
		t.Fatalf("decode tick 3 json: %v\n%s", err, out)
	}
	if rep3.SwitchedCount != 1 || rep3.Providers[0].Reload == nil || rep3.Providers[0].Reload.Report == nil ||
		rep3.Providers[0].Reload.Report.Summary.Reloaded != 1 {
		t.Fatalf("expected carried busy-carry pane reloaded on agy-2->agy-3 switch (and idle panes skipped), got %+v", rep3)
	}
	base.mu.Lock()
	sentLog := strings.Join(base.sent, "\n")
	base.mu.Unlock()
	if strings.Contains(sentLog, "block:flaky-idle:") || strings.Contains(sentLog, "block:plain-idle:") {
		t.Fatalf("idle panes must never receive input, sent:\n%s", sentLog)
	}
}

func TestAutoTickHealthyStalledCatchUpOncePerAccount(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	reg.UpsertAccount(store.AccountRecord{ID: "agy-3", Provider: "agy", Alias: "third", Email: "third@example.com"})
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	p50 := 50.0
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 50}},
		BindingRemPct: &p50, LimitingGroup: "Gemini 5h",
	}
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	fm := newCLIFakeMux()
	fm.panes = []mux.Pane{
		{ID: "block:late-stalled", Session: "s1", Window: "0", Label: "late-stalled"},
		{ID: "block:plain-idle", Session: "s1", Window: "1", Label: "plain-idle"},
	}
	fm.screens = map[string]string{
		"block:late-stalled": testAgyIdle,
		"block:plain-idle":   testAgyIdle,
	}
	attachFakeMux(h, fm)

	// Tick 1: switch agy-1 (0%) -> agy-2 (60%). Both panes are idle so neither is reloaded or queued.
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep1 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep1); err != nil {
		t.Fatalf("decode tick 1: %v\n%s", err, out)
	}
	if rep1.SwitchedCount != 1 || rep1.Providers[0].PendingReloads != 0 {
		t.Fatalf("expected 1 switch and 0 pending reloads, got %+v", rep1)
	}

	// Later, block:late-stalled (still holding old agy-1 token in memory) hits Individual quota reached
	// with a bottom swarm/task drawer and CLI feedback survey.
	stalledDrawerScreen := strings.Join([]string{
		"────────────────────────────────────────────────────────────",
		"> optimize build pipeline",
		"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h9m36s.",
		"Error ID: 12345678-1234-1234-1234-123456789abc-42",
		" How's the CLI experience so far? Help us improve:",
		" [1] Good  [2] Fine  [3] Bad  [0] Skip",
		"────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────",
		"  ● Swarm(Build Swarm) · 2 running · 4 pending",
		"  ● [21:36:09] while true; sleep 30; done running",
		"────────────────────────────────────────────",
		"? for shortcuts   Gemini 4 Neon · high · 1 task(s) · /tasks",
	}, "\n")
	fm.mu.Lock()
	fm.screens["block:late-stalled"] = stalledDrawerScreen
	fm.mu.Unlock()

	// Tick 2: agy-2 is healthy (60%) and PendingReloads is empty. Healthy-tick stalled catch-up
	// rolls over block:late-stalled ONCE onto agy-2 while leaving block:plain-idle untouched.
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep2 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("decode tick 2: %v\n%s", err, out)
	}
	if rep2.SwitchedCount != 0 || rep2.CatchUpReloaded != 1 || rep2.Providers[0].CatchUpReloaded != 1 {
		t.Fatalf("expected 1 healthy-tick stalled catch-up reload on tick 2, got %+v", rep2)
	}
	st, err := autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState tick 2: %v", err)
	}
	if rec, ok := st.Providers["agy"].PaneReloads["block:late-stalled"]; !ok || rec.AccountID != "agy-2" {
		t.Fatalf("expected block:late-stalled recorded for agy-2, got %+v", st.Providers["agy"].PaneReloads)
	}

	// Tick 3: even if block:late-stalled hits quota stall AGAIN while active is STILL agy-2,
	// anti-loop guard prevents reloading it onto the same account a second time.
	fm.mu.Lock()
	fm.screens["block:late-stalled"] = stalledDrawerScreen
	sentCountBefore := len(fm.sent)
	fm.mu.Unlock()

	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 3 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep3 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep3); err != nil {
		t.Fatalf("decode tick 3: %v\n%s", err, out)
	}
	if rep3.CatchUpReloaded != 0 {
		t.Fatalf("expected anti-loop guard to skip repeat reload onto agy-2, got %+v", rep3)
	}
	fm.mu.Lock()
	sentCountAfter := len(fm.sent)
	fm.mu.Unlock()
	if sentCountAfter != sentCountBefore {
		t.Fatalf("expected zero new terminal events on guarded repeat tick, sent increased %d -> %d", sentCountBefore, sentCountAfter)
	}

	// Tick 4: active account changes externally (e.g. manual `subhop use agy-3`) to healthy agy-3 (50%).
	// Old agy-2 record is pruned and block:late-stalled rolls over cleanly onto agy-3 ONCE.
	fm.mu.Lock()
	fm.stage["block:late-stalled"] = 0
	fm.mu.Unlock()
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-3", Email: "third@example.com"}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 4 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep4 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep4); err != nil {
		t.Fatalf("decode tick 4: %v\n%s", err, out)
	}
	if rep4.SwitchedCount != 0 || rep4.CatchUpReloaded != 1 {
		t.Fatalf("expected stalled pane to roll over onto new healthy active account agy-3, got %+v", rep4)
	}
	st, err = autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState tick 4: %v", err)
	}
	if rec, ok := st.Providers["agy"].PaneReloads["block:late-stalled"]; !ok || rec.AccountID != "agy-3" {
		t.Fatalf("expected block:late-stalled updated to agy-3, got %+v", st.Providers["agy"].PaneReloads)
	}
	fm.mu.Lock()
	sentLog := strings.Join(fm.sent, "\n")
	fm.mu.Unlock()
	if strings.Contains(sentLog, "block:plain-idle:") {
		t.Fatalf("idle pane must never receive input during healthy-tick catch-up, sent:\n%s", sentLog)
	}
}

type midReloadClobberMux struct {
	*cliFakeMux
	onExitSent func()
	onRelaunch func()
}

func (m *midReloadClobberMux) SendText(ctx context.Context, paneID, text string) error {
	if text == "/exit" && m.onExitSent != nil {
		m.onExitSent()
	}
	if strings.HasPrefix(text, "agy ") && m.onRelaunch != nil {
		m.onRelaunch()
	}
	return m.cliFakeMux.SendText(ctx, paneID, text)
}

func TestAutoTickHealsStaleTokenClobberDuringCooldownAndBeforeRelaunch(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	reg.UpsertAccount(store.AccountRecord{ID: "agy-3", Provider: "agy", Alias: "manual", Email: "manual@example.com"})
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	p50 := 50.0
	h.agy.quotas["agy-3"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "agy-3",
		Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 50}},
		BindingRemPct: &p50, LimitingGroup: "Gemini 5h",
	}
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	base := newCLIFakeMux()
	base.panes = []mux.Pane{
		{ID: "block:stalled-1", Session: "s1", Window: "0", Label: "stalled-1"},
	}
	base.screens = map[string]string{
		"block:stalled-1": testAgyIdle,
	}
	var liveAtRelaunch string
	clobberOnce := false
	cm := &midReloadClobberMux{
		cliFakeMux: base,
		onExitSent: func() {
			// Simulate a stale running agy-1 process clobbering antigravity-oauth-token
			// RIGHT AFTER /exit and BEFORE relaunch!
			if !clobberOnce {
				clobberOnce = true
				h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-1", Email: "one@example.com"}
			}
		},
		onRelaunch: func() {
			liveAtRelaunch = h.agy.live.MatchedID
		},
	}
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return cm, nil
	}
	h.app.ReloadDefaults = mux.ReloadOptions{
		ExitTimeout:   200 * time.Millisecond,
		ResumeTimeout: 200 * time.Millisecond,
		PollInterval:  5 * time.Millisecond,
		SettleDelay:   5 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
	}

	// Tick 1: switch agy-1 (0%) -> agy-2 (60%). Cooldown is now active (5m) and SwitchesInWindow == 1.
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if h.agy.live.MatchedID != "agy-2" {
		t.Fatalf("expected active agy-2 after tick 1, got %+v", h.agy.live)
	}

	// Simulate stale background agy-1 process refreshing its token during cooldown, clobbering
	// live back to agy-1 (0%) while vault registry still has agy-2 (60%) active, and block:stalled-1
	// hitting a quota stall.
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-1", Email: "one@example.com"}
	base.mu.Lock()
	base.screens["block:stalled-1"] = testAgyStalled
	base.mu.Unlock()

	// Tick 2 (1m later, still inside 5m cooldown):
	// 1. Self-heals live agy-1 -> agy-2 without consuming cooldown or switch rate cap.
	// 2. Runs healthy-tick stalled catch-up on the SAME tick.
	// 3. Even when a stale process clobbers live back to agy-1 mid-reload, BeforeRelaunch
	//    re-asserts agy-2 BEFORE sending the relaunch command!
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 2 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep2 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("decode tick 2 json: %v\n%s", err, out)
	}
	if rep2.DriftHealedCount != 1 || !rep2.Providers[0].DriftHealed {
		t.Fatalf("expected stale token drift healed on tick 2, got %+v", rep2)
	}
	if rep2.SwitchedCount != 0 || rep2.Providers[0].Decision.SwitchesInWindow != 1 {
		t.Fatalf("drift heal must not consume failover switch count or rate cap, got %+v", rep2)
	}
	if rep2.CatchUpReloaded != 1 {
		t.Fatalf("expected stalled pane catch-up reload on same tick after drift heal, got %+v", rep2)
	}
	if liveAtRelaunch != "agy-2" {
		t.Fatalf("expected BeforeRelaunch to re-assert agy-2 after mid-reload clobber, saw %q at relaunch", liveAtRelaunch)
	}

	// Tick 3: operator manually logs into healthy agy-3 (50%) without updating vault registry.
	// Auto tick must NOT overwrite the healthy manual login back to agy-2.
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-3", Email: "manual@example.com"}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 3 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep3 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep3); err != nil {
		t.Fatalf("decode tick 3 json: %v\n%s", err, out)
	}
	if rep3.DriftHealedCount != 0 || h.agy.live.MatchedID != "agy-3" {
		t.Fatalf("healthy manual login must not be overwritten, rep=%+v live=%+v", rep3, h.agy.live)
	}

	// Tick 4: File-only keyring drift (live matches vault agy-2 in keyring, file drifted) heals during cooldown.
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-2", Email: "two@example.com", KeyringFileDrift: true}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 4 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep4 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep4); err != nil {
		t.Fatalf("decode tick 4 json: %v\n%s", err, out)
	}
	if rep4.DriftHealedCount != 1 || !rep4.Providers[0].DriftHealed || h.agy.live.KeyringFileDrift {
		t.Fatalf("expected file-only keyring drift healed on tick 4, rep=%+v live=%+v", rep4, h.agy.live)
	}

	// Tick 5: Concurrent `subhop use` changing vault registry between InspectLive and Switch
	// causes CAS guard to abort cleanly (Switched=false, DriftHealed=false) without overwriting agy-3.
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-1", Email: "one@example.com"}
	casMutated := false
	h.agy.beforeSwitch = func() {
		if casMutated {
			return
		}
		casMutated = true
		r, rerr := h.app.Vault.LoadRegistry()
		if rerr == nil {
			r.SetActive("agy", "agy-3")
			_ = h.app.Vault.SaveRegistry(r)
		}
		h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-3", Email: "manual@example.com"}
	}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	h.agy.beforeSwitch = nil
	if code != 0 {
		t.Fatalf("tick 5 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep5 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep5); err != nil {
		t.Fatalf("decode tick 5 json: %v\n%s", err, out)
	}
	if rep5.DriftHealedCount != 0 || rep5.Providers[0].DriftHealed || h.agy.live.MatchedID != "agy-3" {
		t.Fatalf("expected CAS abort on concurrent subhop use, rep=%+v live=%+v", rep5, h.agy.live)
	}

	// Tick 6: Mid-reload healthy manual login (agy-3) during catch-up onto agy-2 is NEVER overwritten
	// by BeforeRelaunch (only exhausted/stale sources are healed).
	reg6, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry tick 6: %v", err)
	}
	reg6.SetActive("agy", "agy-2")
	if err := h.app.Vault.SaveRegistry(reg6); err != nil {
		t.Fatalf("SaveRegistry tick 6: %v", err)
	}
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-2", Email: "two@example.com"}
	base.mu.Lock()
	base.panes = append(base.panes, mux.Pane{ID: "block:stalled-2", Session: "s1", Window: "1", Label: "stalled-2"})
	base.screens["block:stalled-2"] = testAgyStalled
	base.stage["block:stalled-2"] = 0
	base.mu.Unlock()
	var liveAtRelaunch6 string
	manualSwitchOnce := false
	cm.onExitSent = func() {
		if !manualSwitchOnce {
			manualSwitchOnce = true
			h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-3", Email: "manual@example.com"}
		}
	}
	cm.onRelaunch = func() {
		liveAtRelaunch6 = h.agy.live.MatchedID
	}
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	if code != 0 {
		t.Fatalf("tick 6 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if liveAtRelaunch6 != "agy-3" || h.agy.live.MatchedID != "agy-3" {
		t.Fatalf("BeforeRelaunch must never overwrite healthy manual login agy-3, saw relaunch=%q live=%+v", liveAtRelaunch6, h.agy.live)
	}

	// Tick 7: If BeforeRelaunch fails to re-assert agy-2 after a stale agy-1 clobber,
	// ReloadPane returns an error and queues RecoverExited instead of falsely marking PaneReloads reloaded.
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-2", Email: "two@example.com"}
	base.mu.Lock()
	base.panes = append(base.panes, mux.Pane{ID: "block:stalled-3", Session: "s1", Window: "2", Label: "stalled-3"})
	base.screens["block:stalled-3"] = testAgyStalled
	base.stage["block:stalled-3"] = 0
	base.mu.Unlock()
	failOnce := false
	cm.onExitSent = func() {
		if !failOnce {
			failOnce = true
			h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-1", Email: "one@example.com"}
			h.agy.switchErr = errors.New("simulated keyring write failure")
		}
	}
	cm.onRelaunch = nil
	h.now = h.now.Add(1 * time.Minute)
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy")
	h.agy.switchErr = nil
	if code != 0 {
		t.Fatalf("tick 7 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep7 autoTickReport
	if err := json.Unmarshal([]byte(out), &rep7); err != nil {
		t.Fatalf("decode tick 7 json: %v\n%s", err, out)
	}
	if rep7.CatchUpReloaded != 0 {
		t.Fatalf("failed BeforeRelaunch must not count as reloaded, got %+v", rep7)
	}
	st7, err := autofailover.LoadState(h.app.Paths.AutoState)
	if err != nil {
		t.Fatalf("LoadState tick 7: %v", err)
	}
	if _, recorded := st7.Providers["agy"].PaneReloads["block:stalled-3"]; recorded {
		t.Fatalf("failed BeforeRelaunch must not mark block:stalled-3 in PaneReloads: %+v", st7.Providers["agy"].PaneReloads)
	}
	foundRecover := false
	for _, pr := range st7.Providers["agy"].PendingReloads {
		if pr.PaneID == "block:stalled-3" && pr.RecoverExited {
			foundRecover = true
		}
	}
	if !foundRecover {
		t.Fatalf("expected failed BeforeRelaunch after /exit to queue RecoverExited for block:stalled-3, pending=%+v", st7.Providers["agy"].PendingReloads)
	}
}

func TestLoadQuotasPrioritizesActiveAccount(t *testing.T) {
	h := newHarness(t)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil

	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	// Put 5 inactive accounts BEFORE the active account so without active-first prioritization
	// the active account would queue behind all 4 initial worker slots.
	reg.Accounts = nil
	accts := []store.AccountRecord{
		{ID: "agy-1", Provider: "agy", Alias: "i1", Email: "i1@example.com"},
		{ID: "agy-2", Provider: "agy", Alias: "i2", Email: "i2@example.com"},
		{ID: "agy-3", Provider: "agy", Alias: "i3", Email: "i3@example.com"},
		{ID: "agy-4", Provider: "agy", Alias: "i4", Email: "i4@example.com"},
		{ID: "agy-5", Provider: "agy", Alias: "i5", Email: "i5@example.com"},
		{ID: "agy-active", Provider: "agy", Alias: "active", Email: "active@example.com"},
	}
	for _, a := range accts {
		reg.UpsertAccount(a)
	}
	reg.SetActive("agy", "agy-active")
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-active", Email: "active@example.com"}

	// Block all inactive accounts until the active account finishes fetching; if active
	// were queued behind the first 4 inactive accounts, this would deadlock until timeout.
	activeDone := make(chan struct{})
	p80 := 80.0
	h.agy.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		if acct.ID == "agy-active" {
			defer close(activeDone)
			return provider.QuotaSnapshot{
				Provider: "agy", AccountID: acct.ID,
				Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 80}},
				BindingRemPct: &p80, LimitingGroup: "Gemini 5h",
			}, nil
		}
		select {
		case <-activeDone:
		case <-time.After(2 * time.Second):
			return provider.QuotaSnapshot{}, errors.New("active account was starved behind inactive accounts")
		}
		return provider.QuotaSnapshot{
			Provider: "agy", AccountID: acct.ID,
			Buckets:       []provider.Bucket{{ID: "gemini-5h", Group: "Gemini 5h", Window: "5h", RemainingPct: 80}},
			BindingRemPct: &p80, LimitingGroup: "Gemini 5h",
		}, nil
	}

	slots, _, warnings := h.app.buildSlotsWithOptions(context.Background(), reg, []provider.Provider{h.agy}, true, quotaFetchOptions{
		AutoFetch: true,
		AutoTick:  true,
	})
	if len(warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(slots) != len(accts) {
		t.Fatalf("expected %d slots, got %d", len(accts), len(slots))
	}
	for _, s := range slots {
		if s.Quota == nil || s.Quota.Error != "" || s.Quota.BindingRemPct == nil {
			t.Fatalf("slot %s failed or starved: %+v", s.Record.ID, s.Quota)
		}
	}
}

type countingListMux struct {
	*cliFakeMux
	listCalls int
}

func (c *countingListMux) ListPanes(ctx context.Context, sessionFilter string) ([]mux.Pane, error) {
	c.listCalls++
	return c.cliFakeMux.ListPanes(ctx, sessionFilter)
}

func TestAutoHealthyTickListsPanesOnceAcrossDeferredAndStalledCatchUp(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.Paths.UsageCache = ""
	h.app.Cache = nil
	h.agy.live = provider.LiveIdentity{Found: true, MatchedID: "agy-2", Email: "b@example.com"}
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	reg.SetActive("agy", "agy-2")
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if code, out, errOut := h.run("auto", "on"); code != 0 {
		t.Fatalf("auto on failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Pre-populate a pending deferred busy pane on active account agy-2 while another pane is quota-stalled.
	st := autofailover.NewState()
	autofailover.QueuePendingReloadItems(&st, h.now.Add(-2*time.Minute), "agy", "agy-2", []autofailover.PendingReload{
		{PaneID: "block:busy-1", TargetID: "agy-2", QueuedAt: h.now.Add(-2 * time.Minute), AllowIdleDrain: true},
	})
	if err := autofailover.SaveState(h.app.Paths.AutoState, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	fm := newCLIFakeMux()
	attachFakeMux(h, fm)
	cm := &countingListMux{cliFakeMux: fm}
	openCalls := 0
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		openCalls++
		return cm, nil
	}

	code, out, errOut := h.run("auto", "tick", "--daemon", "--provider", "agy")
	if code != 0 {
		t.Fatalf("auto tick failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if openCalls != 1 {
		t.Fatalf("expected openMux called once across deferred drain + stalled catch-up, got %d", openCalls)
	}
	if cm.listCalls != 1 {
		t.Fatalf("expected ListPanes called once across deferred drain + stalled catch-up, got %d", cm.listCalls)
	}
	if !strings.Contains(out, "Auto-reloaded agy:") || !strings.HasPrefix(out, "[") {
		t.Fatalf("expected timestamped daemon reload log line, got %q", out)
	}
}

func TestAutoInclude3PConfigEnvInstallAndTick(t *testing.T) {
	h := newHarness(t)
	seedAutoAccounts(t, h)
	h.app.ExecutablePath = func() (string, error) {
		return filepath.Join(h.dir, "subhop"), nil
	}
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return nil, errors.New("no supported terminal multiplexer found")
	}
	h.app.ServiceRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[1] == "is-active" {
			return []byte("active\n"), nil
		}
		if name == "launchctl" && len(args) >= 1 && args[0] == "print" {
			return []byte("state = running\n"), nil
		}
		return []byte("ok"), nil
	}

	p0 := 0.0
	p65 := 65.0
	h.agy.quotas = map[string]provider.QuotaSnapshot{
		"agy-1": {
			Provider: "agy", AccountID: "agy-1",
			Buckets: []provider.Bucket{
				{ID: "gemini-pro", Group: "Gemini Pro", Window: "5h", RemainingPct: 97},
				{ID: "3p", Group: "Claude and GPT", Window: "5h", RemainingPct: 0},
			},
			BindingRemPct: &p0, LimitingGroup: "Claude and GPT",
		},
		"agy-2": {
			Provider: "agy", AccountID: "agy-2",
			Buckets: []provider.Bucket{
				{ID: "gemini-pro", Group: "Gemini Pro", Window: "5h", RemainingPct: 65},
				{ID: "3p", Group: "Claude and GPT", Window: "5h", RemainingPct: 100},
			},
			BindingRemPct: &p65, LimitingGroup: "Gemini Pro",
		},
	}

	// 1. Default (auto_include_3p=false): agy-1 (97% Gemini / 0% 3p) holds healthy.
	code, out, errOut := h.run("--json", "auto", "tick", "--provider", "agy", "--dry-run")
	if code != 0 {
		t.Fatalf("default dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var repDefault autoTickReport
	if err := json.Unmarshal([]byte(out), &repDefault); err != nil {
		t.Fatalf("decode default dry-run: %v (%s)", err, out)
	}
	if len(repDefault.Providers) != 1 || repDefault.Providers[0].Decision.Action != autofailover.ActionHoldHealthy {
		t.Fatalf("expected hold_healthy when auto_include_3p=false, got %+v", repDefault.Providers)
	}

	// 2. Explicit --include-3p flag switches agy-1 -> agy-2 on 3p exhaustion.
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy", "--include-3p", "--dry-run")
	if code != 0 {
		t.Fatalf("include-3p dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var rep3P autoTickReport
	if err := json.Unmarshal([]byte(out), &rep3P); err != nil {
		t.Fatalf("decode include-3p dry-run: %v (%s)", err, out)
	}
	if len(rep3P.Providers) != 1 || !rep3P.Providers[0].Decision.ShouldSwitch || rep3P.Providers[0].Decision.TargetID != "agy-2" {
		t.Fatalf("expected dry-run switch to agy-2 with --include-3p, got %+v", rep3P.Providers)
	}

	// 3. Config round-trip and auto status surfacing.
	if c, o, e := h.run("auto", "on"); c != 0 {
		t.Fatalf("auto on failed: code=%d out=%s err=%s", c, o, e)
	}
	if c, o, e := h.run("config", "set", "auto_include_3p", "true"); c != 0 {
		t.Fatalf("config set auto_include_3p failed: code=%d out=%s err=%s", c, o, e)
	}
	if c, o, e := h.run("config", "get", "auto_include_3p"); c != 0 || strings.TrimSpace(o) != "true" {
		t.Fatalf("config get auto_include_3p = %q (code=%d err=%s), want true", strings.TrimSpace(o), c, e)
	}
	code, statusJSON, errOut := h.run("--json", "auto", "status")
	if code != 0 || !strings.Contains(statusJSON, `"auto_include_3p": true`) {
		t.Fatalf("auto status json missing auto_include_3p=true: code=%d out=%s err=%s", code, statusJSON, errOut)
	}
	code, statusText, errOut := h.run("auto", "status")
	if code != 0 || !strings.Contains(statusText, "include-3p=true") || !strings.Contains(statusText, "[limiting: Claude and GPT]") {
		t.Fatalf("auto status text missing include-3p or limiting group: code=%d out=%s err=%s", code, statusText, errOut)
	}

	// 4. Env override SUBHOP_AUTO_INCLUDE_3P=0 overrides config true.
	t.Setenv("SUBHOP_AUTO_INCLUDE_3P", "0")
	code, out, errOut = h.run("--json", "auto", "tick", "--provider", "agy", "--dry-run")
	if code != 0 {
		t.Fatalf("env override dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var repEnvOff autoTickReport
	if err := json.Unmarshal([]byte(out), &repEnvOff); err != nil {
		t.Fatalf("decode env override dry-run: %v (%s)", err, out)
	}
	if len(repEnvOff.Providers) != 1 || repEnvOff.Providers[0].Decision.Action != autofailover.ActionHoldHealthy {
		t.Fatalf("expected SUBHOP_AUTO_INCLUDE_3P=0 to hold healthy, got %+v", repEnvOff.Providers)
	}
	t.Setenv("SUBHOP_AUTO_INCLUDE_3P", "")

	// 5. `subhop auto install --provider all --include-3p` persists auto_include_3p=true.
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if c, o, e := h.run("config", "set", "auto_include_3p", "false"); c != 0 {
			t.Fatalf("reset auto_include_3p failed: code=%d out=%s err=%s", c, o, e)
		}
		if c, o, e := h.run("auto", "install", "--provider", "all", "--interval", "20s", "--include-3p"); c != 0 {
			t.Fatalf("auto install --include-3p failed: code=%d out=%s err=%s", c, o, e)
		}
		if c, o, e := h.run("config", "get", "auto_include_3p"); c != 0 || strings.TrimSpace(o) != "true" {
			t.Fatalf("expected auto install --include-3p to persist true, got %q (code=%d err=%s)", strings.TrimSpace(o), c, e)
		}
	}
}
