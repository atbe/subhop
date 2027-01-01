package autofailover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

func fptr(v float64) *float64 { return &v }

func makeSnap(prov, id string, rem float64, errMsg string) provider.QuotaSnapshot {
	return provider.QuotaSnapshot{
		Provider:      prov,
		AccountID:     id,
		Buckets:       []provider.Bucket{{ID: "5h", Group: "5h", Window: "5h", RemainingPct: rem}},
		BindingRemPct: fptr(rem),
		LimitingGroup: "5h",
		Error:         errMsg,
	}
}

func TestEvaluateFailoverInvariants(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	accts := []store.AccountRecord{
		{ID: "a1", Provider: "agy", Alias: "main", Email: "one@example.com"},
		{ID: "a2", Provider: "agy", Alias: "backup", Email: "two@example.com"},
		{ID: "a3", Provider: "agy", Alias: "disabled", Email: "three@example.com", Disabled: true},
	}

	t.Run("disabled holds", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 0, ""),
			"a2": makeSnap("agy", "a2", 80, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, Policy{Enabled: false})
		if dec.ShouldSwitch || dec.Action != ActionHoldDisabled {
			t.Fatalf("got %+v, want ActionHoldDisabled", dec)
		}
	})

	t.Run("single account holds", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{"a1": makeSnap("agy", "a1", 0, "")}
		dec := Evaluate(now, "agy", accts[:1], q, "a1", ProviderState{}, Policy{Enabled: true})
		if dec.ShouldSwitch || dec.Action != ActionHoldSingleAccount {
			t.Fatalf("got %+v, want ActionHoldSingleAccount", dec)
		}
	})

	t.Run("missing active holds", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{"a1": makeSnap("agy", "a1", 0, ""), "a2": makeSnap("agy", "a2", 80, "")}
		dec := Evaluate(now, "agy", accts, q, "", ProviderState{}, Policy{Enabled: true})
		if dec.ShouldSwitch || dec.Action != ActionHoldNoActive {
			t.Fatalf("got %+v, want ActionHoldNoActive", dec)
		}
		dec2 := Evaluate(now, "agy", accts, q, "missing", ProviderState{}, Policy{Enabled: true})
		if dec2.ShouldSwitch || dec2.Action != ActionHoldNoActive {
			t.Fatalf("got %+v, want ActionHoldNoActive", dec2)
		}
	})

	t.Run("fail closed on active quota error or missing", func(t *testing.T) {
		qErr := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 0, "429 rate limited"),
			"a2": makeSnap("agy", "a2", 80, ""),
		}
		dec := Evaluate(now, "agy", accts, qErr, "a1", ProviderState{}, Policy{Enabled: true})
		if dec.ShouldSwitch || dec.Action != ActionHoldActiveUnavailable {
			t.Fatalf("got %+v, want ActionHoldActiveUnavailable", dec)
		}
		qMiss := map[string]provider.QuotaSnapshot{
			"a2": makeSnap("agy", "a2", 80, ""),
		}
		dec2 := Evaluate(now, "agy", accts, qMiss, "a1", ProviderState{}, Policy{Enabled: true})
		if dec2.ShouldSwitch || dec2.Action != ActionHoldActiveUnavailable {
			t.Fatalf("got %+v, want ActionHoldActiveUnavailable", dec2)
		}
	})

	t.Run("healthy active holds even when backup is higher", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 15, ""),
			"a2": makeSnap("agy", "a2", 100, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, Policy{Enabled: true, TriggerPct: 0})
		if dec.ShouldSwitch || dec.Action != ActionHoldHealthy {
			t.Fatalf("got %+v, want ActionHoldHealthy", dec)
		}
	})

	t.Run("active hits limit switches to best healthy backup", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 0, ""),
			"a2": makeSnap("agy", "a2", 55, ""),
			"a3": makeSnap("agy", "a3", 100, ""), // disabled
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, Policy{
			Enabled:    true,
			Strategy:   rank.StrategyMostHeadroom,
			TriggerPct: 0,
			MinPct:     5,
			MinGainPct: 5,
		})
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "a2" {
			t.Fatalf("got %+v, want switch to a2", dec)
		}
		if dec.ActivePct == nil || *dec.ActivePct != 0 || dec.TargetPct == nil || *dec.TargetPct != 55 {
			t.Fatalf("unexpected pcts: %+v", dec)
		}
	})

	t.Run("cooldown blocks rapid re-switch", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 0, ""),
			"a2": makeSnap("agy", "a2", 80, ""),
		}
		last := now.Add(-2 * time.Minute)
		ps := ProviderState{LastSwitchAt: &last}
		dec := Evaluate(now, "agy", accts, q, "a1", ps, Policy{
			Enabled:  true,
			Cooldown: 5 * time.Minute,
		})
		if dec.ShouldSwitch || dec.Action != ActionHoldCooldown || dec.CooldownSec != 180 {
			t.Fatalf("got %+v, want cooldown 180s", dec)
		}
	})

	t.Run("sliding window rate cap blocks runaway churn", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 0, ""),
			"a2": makeSnap("agy", "a2", 80, ""),
		}
		last := now.Add(-10 * time.Minute)
		ps := ProviderState{
			LastSwitchAt: &last,
			RecentSwitchAt: []time.Time{
				now.Add(-50 * time.Minute),
				now.Add(-30 * time.Minute),
				now.Add(-10 * time.Minute),
			},
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ps, Policy{
			Enabled:              true,
			Cooldown:             5 * time.Minute,
			RateWindow:           time.Hour,
			MaxSwitchesPerWindow: 3,
		})
		if dec.ShouldSwitch || dec.Action != ActionHoldRateCapped || dec.SwitchesInWindow != 3 {
			t.Fatalf("got %+v, want rate capped (3)", dec)
		}
		// Aging out oldest event re-allows switch.
		ps.RecentSwitchAt[0] = now.Add(-65 * time.Minute)
		dec2 := Evaluate(now, "agy", accts, q, "a1", ps, Policy{
			Enabled:              true,
			Cooldown:             5 * time.Minute,
			RateWindow:           time.Hour,
			MaxSwitchesPerWindow: 3,
		})
		if !dec2.ShouldSwitch || dec2.TargetID != "a2" {
			t.Fatalf("expected switch after old event aged out, got %+v", dec2)
		}
	})

	t.Run("hysteresis blocks ping-pong between two low accounts", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeSnap("agy", "a1", 4, ""),
			"a2": makeSnap("agy", "a2", 7, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, Policy{
			Enabled:    true,
			TriggerPct: 5,
			MinPct:     5,
			MinGainPct: 5, // needs >= 9%
		})
		if dec.ShouldSwitch || dec.Action != ActionHoldNoCandidate {
			t.Fatalf("got %+v, want ActionHoldNoCandidate due to hysteresis", dec)
		}
	})

	t.Run("claude account-wide 5h gate triggers even with bucket filter", func(t *testing.T) {
		claudeAccts := []store.AccountRecord{
			{ID: "c1", Provider: "claude", Alias: "one"},
			{ID: "c2", Provider: "claude", Alias: "two"},
		}
		q := map[string]provider.QuotaSnapshot{
			"c1": {
				Provider: "claude", AccountID: "c1",
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "5h", Window: "5h", RemainingPct: 0},
					{ID: "fable", Group: "Fable", Window: "weekly", RemainingPct: 80},
				},
			},
			"c2": {
				Provider: "claude", AccountID: "c2",
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "5h", Window: "5h", RemainingPct: 90},
					{ID: "fable", Group: "Fable", Window: "weekly", RemainingPct: 75},
				},
			},
		}
		dec := Evaluate(now, "claude", claudeAccts, q, "c1", ProviderState{}, Policy{
			Enabled:    true,
			Bucket:     "fable",
			TriggerPct: 0,
			MinPct:     5,
			MinGainPct: 5,
		})
		if !dec.ShouldSwitch || dec.TargetID != "c2" {
			t.Fatalf("expected claude failover on account-wide 5h=0, got %+v", dec)
		}
	})
}

func TestStatePersistenceAndHistoryCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auto-state.json")

	// Missing returns empty initialized state.
	st, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState missing: %v", err)
	}
	if st.SchemaVersion != CurrentStateSchema || st.Providers == nil {
		t.Fatalf("unexpected empty state: %+v", st)
	}

	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	for i := 0; i < MaxHistoryEntries+10; i++ {
		ts := now.Add(time.Duration(i) * time.Minute)
		RecordSwitch(&st, ts, Decision{
			Provider:     "agy",
			Action:       ActionSwitch,
			ShouldSwitch: true,
			ActiveID:     "a1",
			ActiveDesc:   "main",
			ActivePct:    fptr(0),
			TargetID:     "a2",
			TargetDesc:   "backup",
			TargetPct:    fptr(80),
			Strategy:     rank.StrategyMostHeadroom,
			Reason:       "limit hit",
		}, 1)
	}
	if len(st.History) != MaxHistoryEntries {
		t.Fatalf("history len = %d, want %d", len(st.History), MaxHistoryEntries)
	}

	if err := SaveState(path, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	loaded, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState round-trip: %v", err)
	}
	if len(loaded.History) != MaxHistoryEntries {
		t.Fatalf("loaded history = %d, want %d", len(loaded.History), MaxHistoryEntries)
	}
	if loaded.Providers["agy"].LastToID != "a2" {
		t.Fatalf("loaded provider state mismatch: %+v", loaded.Providers["agy"])
	}

	// Corrupt JSON returns error.
	bad := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(bad, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(bad); err == nil {
		t.Fatal("expected error loading corrupt state")
	}

	// Symlink target refused on SaveState.
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "real.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := SaveState(link, st); err == nil {
			t.Fatal("expected SaveState to reject symlink")
		}
	}
}

func TestRenderUnitsAndServiceLifecycle(t *testing.T) {
	cfg := ServiceConfig{
		BinaryPath: `/usr/local/bin/subhop`,
		SubhopHome: `/tmp/my "home"/subhop`,
		HomeDir:    t.TempDir(),
		DataDir:    `/tmp/subhop & data`,
		PathEnv:    `/usr/local/bin:/usr/bin`,
		Interval:   45 * time.Second,
		UID:        1000,
	}

	svc := RenderSystemdService(cfg)
	if !strings.Contains(svc, `ExecStart="/usr/local/bin/subhop" auto tick --daemon`) {
		t.Fatalf("unexpected systemd service:\n%s", svc)
	}
	if !strings.Contains(svc, `SUBHOP_HOME=/tmp/my \"home\"/subhop`) {
		t.Fatalf("expected escaped SUBHOP_HOME in systemd service:\n%s", svc)
	}
	tmr := RenderSystemdTimer(cfg)
	if !strings.Contains(tmr, "OnUnitActiveSec=45s") {
		t.Fatalf("unexpected systemd timer:\n%s", tmr)
	}
	plist := RenderLaunchdPlist(cfg)
	if !strings.Contains(plist, "<integer>45</integer>") || !strings.Contains(plist, "&amp; data") {
		t.Fatalf("unexpected launchd plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>ProcessType</key>\n  <string>Interactive</string>") {
		t.Fatalf("expected ProcessType=Interactive in launchd plist to avoid launchd CPU/IO throttling:\n%s", plist)
	}

	var calls []string
	active := false
	cfg.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		if name == "systemctl" && len(args) >= 2 && args[1] == "is-active" {
			if active {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), errors.New("exit 3")
		}
		if name == "launchctl" && len(args) >= 1 && args[0] == "print" {
			if active {
				return []byte("state = running\n"), nil
			}
			return []byte("not found"), errors.New("exit 113")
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

	ctx := context.Background()
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		st0, err := QueryService(ctx, cfg)
		if err != nil || st0.Installed || !st0.Supported {
			t.Fatalf("initial QueryService = %+v, err=%v", st0, err)
		}
		st1, err := InstallService(ctx, cfg)
		if err != nil || !st1.Installed || !st1.Active {
			t.Fatalf("InstallService = %+v, err=%v", st1, err)
		}
		st2, err := QueryService(ctx, cfg)
		if err != nil || !st2.Installed || !st2.Active {
			t.Fatalf("QueryService active = %+v, err=%v", st2, err)
		}
		st3, err := PauseService(ctx, cfg)
		if err != nil || !st3.Installed || st3.Active {
			t.Fatalf("PauseService = %+v, err=%v", st3, err)
		}
		st4, err := ResumeService(ctx, cfg)
		if err != nil || !st4.Installed || !st4.Active {
			t.Fatalf("ResumeService = %+v, err=%v", st4, err)
		}
		st5, err := UninstallService(ctx, cfg)
		if err != nil || st5.Installed || st5.Active {
			t.Fatalf("UninstallService = %+v, err=%v", st5, err)
		}
		if len(calls) == 0 {
			t.Fatal("expected service manager invocations")
		}
	} else {
		st, err := InstallService(ctx, cfg)
		if err == nil || st.Supported {
			t.Fatalf("expected unsupported error on %s, got %+v, err=%v", runtime.GOOS, st, err)
		}
	}
}

func TestPendingReloadQueueAndPruning(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	st := NewState()
	QueuePendingReloads(&st, now, "agy", "acct-2", []string{"block:busy-1", "block:busy-1", "block:busy-2", " "})
	got := st.Providers["agy"].PendingReloads
	if len(got) != 2 || got[0].PaneID != "block:busy-1" || got[1].PaneID != "block:busy-2" {
		t.Fatalf("unexpected queued pending reloads: %+v", got)
	}

	// Active mismatch prunes all entries for old target.
	if pruned := PrunePendingReloads(got, now.Add(time.Minute), "acct-3"); len(pruned) != 0 {
		t.Fatalf("expected mismatch prune, got %+v", pruned)
	}
	// TTL expiry prunes old entries.
	if pruned := PrunePendingReloads(got, now.Add(PendingReloadTTL+time.Second), "acct-2"); len(pruned) != 0 {
		t.Fatalf("expected TTL prune, got %+v", pruned)
	}
	// Attempt cap prunes exhausted entries while keeping retryable ones.
	got[0].Attempts = MaxPendingReloadAttempts
	pruned := PrunePendingReloads(got, now.Add(time.Minute), "acct-2")
	if len(pruned) != 1 || pruned[0].PaneID != "block:busy-2" {
		t.Fatalf("expected only block:busy-2 to remain, got %+v", pruned)
	}

	// State persistence preserves PendingReloads.
	dir := t.TempDir()
	path := filepath.Join(dir, "auto-state.json")
	SetPendingReloads(&st, "agy", pruned)
	if err := SaveState(path, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if len(loaded.Providers["agy"].PendingReloads) != 1 || loaded.Providers["agy"].PendingReloads[0].PaneID != "block:busy-2" {
		t.Fatalf("round-trip pending reloads mismatch: %+v", loaded.Providers["agy"].PendingReloads)
	}
}

func TestPaneReloadRecordsPruningAndAccountReset(t *testing.T) {
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	st := NewState()
	RecordPaneReloads(&st, now, "agy", "acct-2", []string{"block:p1", "block:p2", " "})

	got := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(time.Hour), "acct-2")
	if !got["block:p1"] || !got["block:p2"] || len(got) != 2 {
		t.Fatalf("expected both panes recorded for acct-2, got %+v", got)
	}

	// Switching active account resets eligibility immediately.
	if gotOther := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(time.Minute), "acct-3"); len(gotOther) != 0 {
		t.Fatalf("expected empty set for different active account acct-3, got %+v", gotOther)
	}

	// Transient empty activeID preserves existing records instead of wiping them.
	if preserved := PrunePaneReloads(st.Providers["agy"].PaneReloads, now.Add(time.Minute), ""); len(preserved) != 2 {
		t.Fatalf("expected transient empty activeID to preserve non-expired records, got %+v", preserved)
	}

	// Repeated failed catch-up attempts cap at MaxPendingReloadAttempts and suppress further retries.
	for i := 1; i < MaxPendingReloadAttempts; i++ {
		RecordPaneReloadFailures(&st, now.Add(time.Duration(i)*time.Minute), "agy", "acct-2", []string{"block:flaky"})
		if sup := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(time.Duration(i)*time.Minute), "acct-2"); sup["block:flaky"] {
			t.Fatalf("block:flaky should remain retryable before cap (attempt %d)", i)
		}
	}
	RecordPaneReloadFailures(&st, now.Add(5*time.Minute), "agy", "acct-2", []string{"block:flaky"})
	if rec := st.Providers["agy"].PaneReloads["block:flaky"]; rec.FailedAttempts != MaxPendingReloadAttempts {
		t.Fatalf("expected FailedAttempts=%d at cap (not zeroed), got %+v", MaxPendingReloadAttempts, rec)
	}
	if sup := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(5*time.Minute), "acct-2"); !sup["block:flaky"] {
		t.Fatalf("block:flaky should be suppressed once MaxPendingReloadAttempts reached, got %+v", st.Providers["agy"].PaneReloads)
	}
	// Still suppressed within PaneReloadFailureCooldown, then expires to self-heal while successful reloads stay suppressed.
	if sup := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(5*time.Minute+PaneReloadFailureCooldown-time.Second), "acct-2"); !sup["block:flaky"] {
		t.Fatalf("block:flaky should remain suppressed inside PaneReloadFailureCooldown")
	}
	afterCooldown := ReloadedPaneIDsForAccount(st.Providers["agy"].PaneReloads, now.Add(5*time.Minute+PaneReloadFailureCooldown+time.Second), "acct-2")
	if afterCooldown["block:flaky"] {
		t.Fatalf("block:flaky should expire after PaneReloadFailureCooldown for automatic self-healing")
	}
	if !afterCooldown["block:p1"] {
		t.Fatalf("successful reload block:p1 should remain suppressed past PaneReloadFailureCooldown until PaneReloadTTL")
	}

	// TTL expiry prunes old entries.
	if expired := PrunePaneReloads(st.Providers["agy"].PaneReloads, now.Add(5*time.Minute+PaneReloadTTL+time.Second), "acct-2"); len(expired) != 0 {
		t.Fatalf("expected TTL-expired pane reload records pruned, got %+v", expired)
	}

	// Round-trip persistence via SaveState / LoadState.
	dir := t.TempDir()
	path := filepath.Join(dir, "auto-state.json")
	if err := SaveState(path, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if rec, ok := loaded.Providers["agy"].PaneReloads["block:p1"]; !ok || rec.AccountID != "acct-2" {
		t.Fatalf("round-trip PaneReloads mismatch: %+v", loaded.Providers["agy"].PaneReloads)
	}
}

func TestMergeServicePathIncludesStandardToolDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PATH merging test")
	}
	home := "/home/tester"
	merged := mergeServicePath("/usr/bin:/bin", home, "/custom/bin/subhop")
	for _, want := range []string{
		"/usr/bin",
		"/bin",
		"/custom/bin",
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".gemini", "antigravity-cli", "bin"),
		"/usr/local/bin",
	} {
		if !strings.Contains(":"+merged+":", ":"+want+":") {
			t.Fatalf("merged PATH %q missing %q", merged, want)
		}
	}
	// Caller order is preserved first without duplicates.
	if !strings.HasPrefix(merged, "/usr/bin:/bin:") {
		t.Fatalf("expected caller PATH prefix preserved, got %q", merged)
	}
}

func TestShouldHealStaleTokenDrift(t *testing.T) {
	accts := []store.AccountRecord{
		{ID: "acct-1", Provider: "agy", Alias: "old", Email: "old@example.com"},
		{ID: "acct-2", Provider: "agy", Alias: "healthy", Email: "healthy@example.com"},
		{ID: "acct-3", Provider: "agy", Alias: "disabled", Email: "disabled@example.com", Disabled: true},
		{ID: "acct-4", Provider: "agy", Alias: "manual", Email: "manual@example.com"},
	}
	quotas := map[string]provider.QuotaSnapshot{
		"acct-1": makeSnap("agy", "acct-1", 0, ""),
		"acct-2": makeSnap("agy", "acct-2", 45, ""),
		"acct-3": makeSnap("agy", "acct-3", 90, ""),
		"acct-4": makeSnap("agy", "acct-4", 30, ""),
	}
	pol := Policy{Enabled: true, TriggerPct: 1}

	// Exhausted live clobbered healthy vault active -> heal.
	if ok, reason := ShouldHealStaleTokenDrift(accts, quotas, "acct-1", "acct-2", pol); !ok || !strings.Contains(reason, "clobbered") {
		t.Fatalf("expected stale exhausted clobber to heal, got ok=%v reason=%q", ok, reason)
	}
	// Healthy manual login must never be overwritten.
	if ok, _ := ShouldHealStaleTokenDrift(accts, quotas, "acct-4", "acct-2", pol); ok {
		t.Fatalf("healthy manual login must not be overwritten")
	}
	// Unrecognized / empty live ID must never be overwritten.
	if ok, _ := ShouldHealStaleTokenDrift(accts, quotas, "", "acct-2", pol); ok {
		t.Fatalf("unrecognized live login must not be overwritten")
	}
	// Disabled vault target must never be restored.
	if ok, _ := ShouldHealStaleTokenDrift(accts, quotas, "acct-1", "acct-3", pol); ok {
		t.Fatalf("disabled vault account must not be restored")
	}
	// Disabled policy must not heal.
	polOff := pol
	polOff.Enabled = false
	if ok, _ := ShouldHealStaleTokenDrift(accts, quotas, "acct-1", "acct-2", polOff); ok {
		t.Fatalf("disabled policy must not heal")
	}

	// File-only keyring drift heals healthy active vault account, skips exhausted/disabled/disabled-policy.
	if ok, reason := ShouldHealKeyringFileDrift(accts, quotas, "acct-2", pol); !ok || !strings.Contains(reason, "drifted") {
		t.Fatalf("expected keyring/file drift heal for healthy acct-2, got ok=%v reason=%q", ok, reason)
	}
	if ok, _ := ShouldHealKeyringFileDrift(accts, quotas, "acct-1", pol); ok {
		t.Fatalf("exhausted vault account must not trigger keyring/file drift heal")
	}
	if ok, _ := ShouldHealKeyringFileDrift(accts, quotas, "acct-3", pol); ok {
		t.Fatalf("disabled vault account must not trigger keyring/file drift heal")
	}
	if ok, _ := ShouldHealKeyringFileDrift(accts, quotas, "acct-2", polOff); ok {
		t.Fatalf("disabled policy must not trigger keyring/file drift heal")
	}

	// ExhaustedAccountIDs returns only accounts at or below TriggerPct.
	exhausted := ExhaustedAccountIDs(accts, quotas, pol)
	if !exhausted["acct-1"] || exhausted["acct-2"] || exhausted["acct-3"] || exhausted["acct-4"] {
		t.Fatalf("unexpected ExhaustedAccountIDs: %+v", exhausted)
	}
}

func TestEvaluateAPIKeyLastResortAndAutoReturnToOAuth(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	accts := []store.AccountRecord{
		{ID: "oauth1", Provider: "claude", Alias: "work", Email: "work@example.com", AuthMethod: "claude.ai", Plan: "max"},
		{ID: "oauth2", Provider: "claude", Alias: "personal", Email: "personal@example.com", AuthMethod: "claude.ai", Plan: "pro"},
		{ID: "api1", Provider: "claude", Alias: "api-fallback", Email: "api-key:abcd1234", AuthMethod: "api-key", Plan: "api-key"},
	}
	basePolicy := Policy{
		Enabled:       true,
		Strategy:      rank.StrategyMostHeadroom,
		TriggerPct:    1,
		MinPct:        5,
		MinGainPct:    5,
		Cooldown:      5 * time.Minute,
		IncludeAPIKey: true,
	}

	t.Run("api key ignored when IncludeAPIKey is false", func(t *testing.T) {
		pol := basePolicy
		pol.IncludeAPIKey = false
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 0, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "oauth1", ProviderState{}, pol)
		if dec.ShouldSwitch || dec.Action != ActionHoldNoCandidate {
			t.Fatalf("expected ActionHoldNoCandidate when IncludeAPIKey=false, got %+v", dec)
		}
	})

	t.Run("oauth preferred over api key when oauth backup has headroom", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 40, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "oauth1", ProviderState{}, basePolicy)
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "oauth2" {
			t.Fatalf("expected switch to oauth2 before api1, got %+v", dec)
		}
	})

	t.Run("fails over to api key as last resort when all oauth accounts are exhausted", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 2, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "oauth1", ProviderState{}, basePolicy)
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "api1" || dec.TargetPct != nil {
			t.Fatalf("expected last-resort switch to api1, got %+v", dec)
		}
	})

	t.Run("holds on api key while all oauth accounts remain below recovery floor", func(t *testing.T) {
		// Default return floor = max(MinPct=5, TriggerPct+MinGainPct=6) = 6%.
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 5, ""), // below 6% return floor
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "api1", ProviderState{}, basePolicy)
		if dec.ShouldSwitch || dec.Action != ActionHoldHealthy {
			t.Fatalf("expected hold on api1 while oauth below return floor, got %+v", dec)
		}
	})

	t.Run("holds on api key if oauth snapshot is stale", func(t *testing.T) {
		stale := makeSnap("claude", "oauth2", 90, "429")
		stale.Stale = true
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": stale,
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "api1", ProviderState{}, basePolicy)
		if dec.ShouldSwitch || dec.Action != ActionHoldHealthy {
			t.Fatalf("expected hold on api1 when oauth recovery reading is stale, got %+v", dec)
		}
	})

	t.Run("respects cooldown before returning from api key to recovered oauth", func(t *testing.T) {
		recent := now.Add(-2 * time.Minute)
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 100, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "api1", ProviderState{LastSwitchAt: &recent}, basePolicy)
		if dec.ShouldSwitch || dec.Action != ActionHoldCooldown {
			t.Fatalf("expected ActionHoldCooldown before returning to oauth2, got %+v", dec)
		}
	})

	t.Run("automatically returns from api key to best recovered oauth once cooldown elapsed", func(t *testing.T) {
		old := now.Add(-10 * time.Minute)
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 30, ""),
			"oauth2": makeSnap("claude", "oauth2", 100, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "api1", ProviderState{LastSwitchAt: &old}, basePolicy)
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "oauth2" || dec.TargetPct == nil || *dec.TargetPct != 100 {
			t.Fatalf("expected automatic return to oauth2 (100%%), got %+v", dec)
		}
	})

	t.Run("does not leave manually selected api key when IncludeAPIKey is false", func(t *testing.T) {
		pol := basePolicy
		pol.IncludeAPIKey = false
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 100, ""),
			"oauth2": makeSnap("claude", "oauth2", 100, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "api1", ProviderState{}, pol)
		if dec.ShouldSwitch || dec.Action != ActionHoldHealthy {
			t.Fatalf("expected hold on manually active api1 when IncludeAPIKey=false, got %+v", dec)
		}
	})

	t.Run("still returns from auto-selected api key even after IncludeAPIKey is turned off", func(t *testing.T) {
		pol := basePolicy
		pol.IncludeAPIKey = false
		old := now.Add(-10 * time.Minute)
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			"oauth2": makeSnap("claude", "oauth2", 80, ""),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		pstate := ProviderState{LastSwitchAt: &old, LastToID: "api1"}
		dec := Evaluate(now, "claude", accts, q, "api1", pstate, pol)
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "oauth2" || !dec.ActiveIsAPIKey || dec.TargetIsAPIKey {
			t.Fatalf("expected auto-selected api1 to return to recovered oauth2 even when IncludeAPIKey=false, got %+v", dec)
		}
		st := NewState()
		RecordSwitch(&st, now, dec, 0)
		if len(st.History) != 1 || !st.History[0].FromAPIKey || st.History[0].ToAPIKey {
			t.Fatalf("expected Event.FromAPIKey=true ToAPIKey=false, got %+v", st.History)
		}
	})

	t.Run("fails closed before paid api key when an enabled oauth backup has unknown quota", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 0, ""),
			// oauth2 missing/errored -> unknown headroom
			"oauth2": makeSnap("claude", "oauth2", 0, "HTTP 500"),
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "oauth1", ProviderState{}, basePolicy)
		if dec.ShouldSwitch || dec.Action != ActionHoldNoCandidate {
			t.Fatalf("expected fail-closed hold when oauth2 quota is unknown, got %+v", dec)
		}
	})

	t.Run("falls back to api key cleanly when effectiveFloor exceeds 100", func(t *testing.T) {
		pol := basePolicy
		pol.TriggerPct = 1
		pol.MinGainPct = 100 // active=1% + 100% -> effectiveFloor=101%
		q := map[string]provider.QuotaSnapshot{
			"oauth1": makeSnap("claude", "oauth1", 1, ""),
			"oauth2": makeSnap("claude", "oauth2", 100, ""), // cannot satisfy 101%
			"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		}
		dec := Evaluate(now, "claude", accts, q, "oauth1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.Action != ActionSwitch || dec.TargetID != "api1" || !dec.TargetIsAPIKey {
			t.Fatalf("expected api1 fallback when effectiveFloor=101%%, got %+v", dec)
		}
		st := NewState()
		RecordSwitch(&st, now, dec, 0)
		if len(st.History) != 1 || st.History[0].FromAPIKey || !st.History[0].ToAPIKey {
			t.Fatalf("expected Event.FromAPIKey=false ToAPIKey=true, got %+v", st.History)
		}
	})
}

func TestEvaluateAgyGCPPayGoFailoverAndDriftHeal(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	accts := []store.AccountRecord{
		{ID: "agy1", Provider: "agy", Email: "one@example.com", AuthMethod: "consumer", Plan: "Ultra"},
		{ID: "agy2", Provider: "agy", Email: "two@example.com", AuthMethod: "consumer", Plan: "Ultra"},
		{ID: "paygo", Provider: "agy", Email: "work@example.com", Alias: "paygo", AuthMethod: "gcp", Plan: "paygo", ProjectID: "prod-proj"},
	}
	pol := Policy{
		Enabled:              true,
		Strategy:             rank.StrategyMostHeadroom,
		TriggerPct:           4,
		MinPct:               5,
		MinGainPct:           5,
		Cooldown:             5 * time.Minute,
		RateWindow:           time.Hour,
		MaxSwitchesPerWindow: 6,
		IncludeAPIKey:        true,
	}

	// 1. Fails over to GCP PayGo only when all consumer accounts are exhausted.
	exhausted := map[string]provider.QuotaSnapshot{
		"agy1":  makeSnap("agy", "agy1", 0, ""),
		"agy2":  makeSnap("agy", "agy2", 2, ""),
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
	}
	dec := Evaluate(now, "agy", accts, exhausted, "agy1", ProviderState{}, pol)
	if !dec.ShouldSwitch || dec.TargetID != "paygo" || !dec.TargetIsAPIKey {
		t.Fatalf("expected failover to agy paygo, got %+v", dec)
	}

	// 2. Automatically returns to recovered consumer account after cooldown.
	old := now.Add(-10 * time.Minute)
	recovered := map[string]provider.QuotaSnapshot{
		"agy1":  makeSnap("agy", "agy1", 80, ""),
		"agy2":  makeSnap("agy", "agy2", 0, ""),
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
	}
	decBack := Evaluate(now, "agy", accts, recovered, "paygo", ProviderState{LastSwitchAt: &old, LastToID: "paygo"}, pol)
	if !decBack.ShouldSwitch || decBack.TargetID != "agy1" || !decBack.ActiveIsAPIKey || decBack.TargetIsAPIKey {
		t.Fatalf("expected auto-return from paygo to agy1, got %+v", decBack)
	}

	// 3. Stale token drift heal recovers when an exhausted consumer clobbers an active PayGo vault slot.
	heal, reason := ShouldHealStaleTokenDrift(accts, exhausted, "agy1", "paygo", pol)
	if !heal || !strings.Contains(reason, "pay-as-you-go") {
		t.Fatalf("expected stale drift heal back to paygo, got heal=%v reason=%q", heal, reason)
	}
	// Never heal back to an unauthenticated PayGo slot.
	deadPayGo := map[string]provider.QuotaSnapshot{
		"agy1":  makeSnap("agy", "agy1", 0, ""),
		"agy2":  makeSnap("agy", "agy2", 0, ""),
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Error: "invalid_grant"},
	}
	if healDead, _ := ShouldHealStaleTokenDrift(accts, deadPayGo, "agy1", "paygo", pol); healDead {
		t.Fatalf("expected no stale drift heal to unauthenticated paygo slot")
	}
	// Never heal back to a PayGo slot with a non-auth refresh/discovery error.
	erroredPayGo := map[string]provider.QuotaSnapshot{
		"agy1":  makeSnap("agy", "agy1", 0, ""),
		"agy2":  makeSnap("agy", "agy2", 0, ""),
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Error: "agy OAuth client discovery failed"},
	}
	if healErr, _ := ShouldHealStaleTokenDrift(accts, erroredPayGo, "agy1", "paygo", pol); healErr {
		t.Fatalf("expected no stale drift heal to refresh-errored paygo slot")
	}
	if healKR, _ := ShouldHealKeyringFileDrift(accts, erroredPayGo, "paygo", pol); healKR {
		t.Fatalf("expected no keyring drift heal to refresh-errored paygo slot")
	}
	// Never heal back to paid PayGo when another OAuth account is healthy and eligible.
	oauthAvailable := map[string]provider.QuotaSnapshot{
		"agy1":  makeSnap("agy", "agy1", 0, ""),
		"agy2":  makeSnap("agy", "agy2", 80, ""),
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
	}
	if healPaid, reason := ShouldHealStaleTokenDrift(accts, oauthAvailable, "agy1", "paygo", pol); healPaid {
		t.Fatalf("expected no stale drift heal back to paygo when OAuth agy2 is healthy, got reason=%q", reason)
	}
	// Never overwrite a live PayGo account with a consumer slot.
	if healLivePayGo, _ := ShouldHealStaleTokenDrift(accts, recovered, "paygo", "agy1", pol); healLivePayGo {
		t.Fatalf("expected no stale drift heal overwriting live paygo")
	}
}

func makeAgyDualSnap(id string, geminiPct, thirdPartyPct float64, errMsg string) provider.QuotaSnapshot {
	buckets := []provider.Bucket{
		{ID: "gemini-pro", Group: "Gemini Pro", Window: "5h", RemainingPct: geminiPct},
		{ID: "3p", Group: "Claude and GPT", Window: "5h", RemainingPct: thirdPartyPct},
	}
	rem, grp := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     id,
		Buckets:       buckets,
		BindingRemPct: rem,
		LimitingGroup: grp,
		Error:         errMsg,
	}
}

func TestEvaluateAgyInclude3PDualBucket(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	accts := []store.AccountRecord{
		{ID: "a1", Provider: "agy", Alias: "one", Email: "one@example.com", AuthMethod: "consumer", Plan: "Ultra"},
		{ID: "a2", Provider: "agy", Alias: "two", Email: "two@example.com", AuthMethod: "consumer", Plan: "Ultra"},
		{ID: "a3", Provider: "agy", Alias: "three", Email: "three@example.com", AuthMethod: "consumer", Plan: "Ultra"},
	}
	basePol := Policy{
		Enabled:              true,
		Strategy:             rank.StrategyMostHeadroom,
		TriggerPct:           1,
		MinPct:               5,
		MinGainPct:           5,
		Cooldown:             5 * time.Minute,
		RateWindow:           time.Hour,
		MaxSwitchesPerWindow: 6,
	}

	t.Run("default Include3P=false ignores 3p exhaustion and unlocks high-gemini low-3p backup", func(t *testing.T) {
		qHold := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 97, 0, ""),
			"a2": makeAgyDualSnap("a2", 65, 100, ""),
			"a3": makeAgyDualSnap("a3", 0, 100, ""),
		}
		dec := Evaluate(now, "agy", accts, qHold, "a1", ProviderState{}, basePol)
		if dec.ShouldSwitch || dec.Action != ActionHoldHealthy {
			t.Fatalf("expected hold on healthy Gemini despite 3p=0%% when Include3P=false, got %+v", dec)
		}

		// When Gemini hits 0%, a2 (97% Gemini / 4.5% 3p) must be eligible instead of locked out by min(97,4.5)<5%.
		qSwitch := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 0, 100, ""),
			"a2": makeAgyDualSnap("a2", 97, 4.5, ""),
			"a3": makeAgyDualSnap("a3", 0, 100, ""),
		}
		dec2 := Evaluate(now, "agy", accts, qSwitch, "a1", ProviderState{}, basePol)
		if !dec2.ShouldSwitch || dec2.TargetID != "a2" || dec2.TargetPct == nil || *dec2.TargetPct != 97 {
			t.Fatalf("expected switch to a2 (97%% Gemini) when Include3P=false, got %+v", dec2)
		}
	})

	t.Run("Include3P=true Tier 1 switches on 3p exhaustion to dual-healthy backup", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 97, 0, ""),
			"a2": makeAgyDualSnap("a2", 65, 100, ""),
			"a3": makeAgyDualSnap("a3", 0, 100, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.TargetID != "a2" || dec.LimitingGroup != "Claude and GPT" {
			t.Fatalf("expected Tier 1 switch to dual-healthy a2 on 3p exhaustion, got %+v", dec)
		}
	})

	t.Run("Include3P=true Tier 2 unlocks 97/4.5 backup with zero ping-pong on next tick", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 0, 100, ""),
			"a2": makeAgyDualSnap("a2", 97, 4.5, ""),
			"a3": makeAgyDualSnap("a3", 0, 100, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.TargetID != "a2" {
			t.Fatalf("expected Tier 2 switch to a2 (97%% Gemini / 4.5%% 3p), got %+v", dec)
		}
		// Next tick after cooldown on a2 holds healthy because min(97, 4.5) = 4.5 > 1% trigger.
		decNext := Evaluate(now.Add(10*time.Minute), "agy", accts, q, "a2", ProviderState{}, pol)
		if decNext.ShouldSwitch || decNext.Action != ActionHoldHealthy {
			t.Fatalf("expected a2 to hold healthy on next tick (zero ping-pong), got %+v", decNext)
		}
	})

	t.Run("Include3P=true Tier 3 rescues both-exhausted active to single-bucket backup with zero ping-pong", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 0, 0, ""),
			"a2": makeAgyDualSnap("a2", 0, 100, ""),
			"a3": makeAgyDualSnap("a3", 80, 0, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.TargetID != "a2" {
			t.Fatalf("expected Tier 3 rescue to a2 (0%% Gemini / 100%% 3p), got %+v", dec)
		}
		// Next tick on a2 (0/100) must NOT ping-pong to a3 (80/0).
		decNext := Evaluate(now.Add(10*time.Minute), "agy", accts, q, "a2", ProviderState{}, pol)
		if decNext.ShouldSwitch || decNext.Action != ActionHoldNoCandidate || !strings.Contains(decNext.Reason, "--bucket gemini") {
			t.Fatalf("expected anti-ping-pong hold on a2 with --bucket gemini hint, got %+v", decNext)
		}
	})

	t.Run("Include3P=true holds with actionable hint when only opposite single-bucket backup exists", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 97, 0, ""),
			"a2": makeAgyDualSnap("a2", 0, 100, ""),
			"a3": makeAgyDualSnap("a3", 0, 0, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, pol)
		if dec.ShouldSwitch || dec.Action != ActionHoldNoCandidate || !strings.Contains(dec.Reason, "--bucket 3p") {
			t.Fatalf("expected hold with --bucket 3p hint, got %+v", dec)
		}
	})

	t.Run("Include3P=true prefers fresh Tier 2 over stale Tier 1 backup", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		staleT1 := makeAgyDualSnap("a2", 80, 80, "429 rate limited")
		staleT1.Stale = true
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 0, 100, ""),
			"a2": staleT1,
			"a3": makeAgyDualSnap("a3", 97, 4.5, ""),
		}
		dec := Evaluate(now, "agy", accts, q, "a1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.TargetID != "a3" {
			t.Fatalf("expected fresh Tier 2 a3 over stale Tier 1 a2, got %+v", dec)
		}
	})

	t.Run("Include3P=true PayGo fallback and safe auto-return", func(t *testing.T) {
		pol := basePol
		pol.Include3P = true
		pol.IncludeAPIKey = true
		withPayGo := append(append([]store.AccountRecord(nil), accts[:2]...),
			store.AccountRecord{ID: "paygo", Provider: "agy", Alias: "paygo", Email: "work@example.com", AuthMethod: "gcp", Plan: "paygo", ProjectID: "proj-1"},
		)
		// Active a1 (97/0) with only single-bucket a2 (0/100) falls over to PayGo when IncludeAPIKey=true.
		qPay := map[string]provider.QuotaSnapshot{
			"a1":    makeAgyDualSnap("a1", 97, 0, ""),
			"a2":    makeAgyDualSnap("a2", 0, 100, ""),
			"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
		}
		dec := Evaluate(now, "agy", withPayGo, qPay, "a1", ProviderState{}, pol)
		if !dec.ShouldSwitch || dec.TargetID != "paygo" || !dec.TargetIsAPIKey {
			t.Fatalf("expected PayGo fallback when no dual-healthy OAuth backup exists, got %+v", dec)
		}
		// Must NOT return from PayGo to single-bucket a2 (0/100) because next tick would bounce back.
		old := now.Add(-10 * time.Minute)
		decStay := Evaluate(now, "agy", withPayGo, qPay, "paygo", ProviderState{LastSwitchAt: &old, LastToID: "paygo"}, pol)
		if decStay.ShouldSwitch || decStay.Action != ActionHoldHealthy {
			t.Fatalf("expected hold on PayGo when only single-bucket OAuth exists, got %+v", decStay)
		}
		// Returns from PayGo once an OAuth account reaches Tier 2 (97% Gemini / 4.5% 3p).
		qRec := map[string]provider.QuotaSnapshot{
			"a1":    makeAgyDualSnap("a1", 97, 4.5, ""),
			"a2":    makeAgyDualSnap("a2", 0, 100, ""),
			"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
		}
		decBack := Evaluate(now, "agy", withPayGo, qRec, "paygo", ProviderState{LastSwitchAt: &old, LastToID: "paygo"}, pol)
		if !decBack.ShouldSwitch || decBack.TargetID != "a1" || decBack.TargetIsAPIKey {
			t.Fatalf("expected auto-return from PayGo to Tier 2 a1 (97%%/4.5%%), got %+v", decBack)
		}
	})

	t.Run("ShouldHealStaleTokenDrift and ExhaustedAccountIDs honor Include3P", func(t *testing.T) {
		q := map[string]provider.QuotaSnapshot{
			"a1": makeAgyDualSnap("a1", 97, 0, ""),
			"a2": makeAgyDualSnap("a2", 65, 100, ""),
			"a3": makeAgyDualSnap("a3", 0, 100, ""),
		}
		// Include3P=false: a1 (97% Gemini / 0% 3p) is healthy, only a3 is exhausted.
		exOff := ExhaustedAccountIDs(accts, q, basePol)
		if exOff["a1"] || exOff["a2"] || !exOff["a3"] {
			t.Fatalf("unexpected ExhaustedAccountIDs (Include3P=false): %+v", exOff)
		}
		if heal, _ := ShouldHealStaleTokenDrift(accts, q, "a1", "a2", basePol); heal {
			t.Fatalf("expected no drift heal for healthy-Gemini a1 when Include3P=false")
		}
		// Include3P=true: a1 (0% 3p) IS exhausted, so drift heal restores dual-healthy a2.
		polOn := basePol
		polOn.Include3P = true
		exOn := ExhaustedAccountIDs(accts, q, polOn)
		if !exOn["a1"] || exOn["a2"] || !exOn["a3"] {
			t.Fatalf("unexpected ExhaustedAccountIDs (Include3P=true): %+v", exOn)
		}
		if heal, _ := ShouldHealStaleTokenDrift(accts, q, "a1", "a2", polOn); !heal {
			t.Fatalf("expected drift heal for 3p-exhausted a1 when Include3P=true")
		}
	})
}
