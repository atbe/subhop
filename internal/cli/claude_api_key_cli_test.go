package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestCLIAddClaudeAPIKeyConfigAndCompletions(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")

	app := newClaudeCLIApp(t, home, dataDir)
	envMap := map[string]string{
		"MY_ANTHROPIC_KEY": "sk-ant-api03-envkey0123456789abcdefghij",
	}
	app.Getenv = func(k string) string { return envMap[k] }

	run := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		app.Stdin = strings.NewReader(stdin)
		app.Stdout = &out
		app.Stderr = &errOut
		rc := Run(ctx, app, args)
		return rc, out.String(), errOut.String()
	}

	// 1. Add via --api-key-env with --json (raw key must NEVER appear in stdout/stderr).
	rc, out, errOut := run("", "add", "--provider", "claude", "--api-key-env", "MY_ANTHROPIC_KEY", "--alias", "api-env", "--json")
	if rc != 0 {
		t.Fatalf("add --api-key-env failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	if strings.Contains(out, envMap["MY_ANTHROPIC_KEY"]) || strings.Contains(errOut, envMap["MY_ANTHROPIC_KEY"]) {
		t.Fatalf("raw API key leaked in CLI output")
	}
	var addResp struct {
		OK      bool                `json:"ok"`
		Account store.AccountRecord `json:"account"`
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("unmarshal add response: %v (%s)", err, out)
	}
	if !addResp.OK || addResp.Account.AuthMethod != claude.AuthMethodAPIKey || addResp.Account.Plan != claude.PlanAPIKey || addResp.Account.Alias != "api-env" {
		t.Fatalf("unexpected add response: %+v", addResp)
	}

	// 2. Add via stdin pipe (--api-key --api-key-stdin).
	stdinKey := "sk-ant-api03-stdinkey9876543210zyxwvuts"
	rc, out, errOut = run(stdinKey+"\n", "add", "--provider", "claude", "--api-key", "--alias", "api-stdin")
	if rc != 0 {
		t.Fatalf("add --api-key stdin failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	if strings.Contains(out, stdinKey) || strings.Contains(errOut, stdinKey) {
		t.Fatalf("raw stdin API key leaked in CLI output")
	}
	if !strings.Contains(out, "Added claude API-key account:") {
		t.Fatalf("unexpected add output: %q", out)
	}

	// 3. Reject OAuth access/refresh tokens passed to --api-key without leaking raw token.
	oauthTok := "sk-ant-oat01-mustneverbeaccepted1234567890"
	rc, out, errOut = run(oauthTok+"\n", "add", "--provider", "claude", "--api-key", "--alias", "bad-oauth")
	if rc == 0 {
		t.Fatalf("expected OAuth token rejected by --api-key")
	}
	if strings.Contains(out, oauthTok) || strings.Contains(errOut, oauthTok) {
		t.Fatalf("raw OAuth token leaked in error output: out=%q err=%q", out, errOut)
	}

	// 4. Config get/set auto_include_api_key (default false).
	rc, out, errOut = run("", "config", "get", "auto_include_api_key")
	if rc != 0 || strings.TrimSpace(out) != "false" {
		t.Fatalf("default auto_include_api_key: rc=%d out=%q err=%q", rc, out, errOut)
	}
	rc, out, errOut = run("", "config", "set", "auto_include_api_key", "true")
	if rc != 0 {
		t.Fatalf("config set auto_include_api_key true failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	rc, out, errOut = run("", "config", "get", "auto_include_api_key")
	if rc != 0 || strings.TrimSpace(out) != "true" {
		t.Fatalf("after set true, auto_include_api_key: rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 5. Shell completions include auto_include_api_key, --api-key, --include-api-key.
	for _, shell := range []string{"bash", "zsh", "fish"} {
		rc, out, errOut = run("", "completion", shell)
		if rc != 0 {
			t.Fatalf("completion %s failed: rc=%d err=%q", shell, rc, errOut)
		}
		wantFlag := "--include-api-key"
		if shell == "fish" {
			wantFlag = "-l include-api-key"
		}
		for _, want := range []string{"auto_include_api_key", wantFlag} {
			if !strings.Contains(out, want) {
				t.Fatalf("completion %s missing %q", shell, want)
			}
		}
	}
}

func TestCLIAutoFailoverToClaudeAPIKeyAndAutoReturnToOAuth(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")

	now := time.Now().UTC().Truncate(time.Second)
	// Mock Anthropic usage API whose returned utilization we control per token.
	var mu sync.Mutex
	utilizationByTok := map[string]float64{
		"sk-ant-oat01-work-access-1234567890": 100.0, // 0% remaining (exhausted)
		"sk-ant-oat01-pers-access-1234567890": 100.0, // 0% remaining (exhausted)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		used := utilizationByTok[tok]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"five_hour": map[string]any{
				"utilization": used,
				"resets_at":   now.Add(4 * time.Hour).Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	settings.AutoFailover = true
	settings.AutoTriggerPct = 1
	settings.AutoMinPct = 5
	settings.AutoMinGainPct = 5
	settings.AutoCooldownSec = 300
	settings.AutoIncludeAPIKey = false
	if err := config.SaveSettings(paths.ConfigFile, settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	cp := claude.New(paths, vault, settings)
	cp.SetKeychain(nil)
	cp.SetAPIKeyHelperSettle(0)
	cp.SetClaudeBin("")
	cp.SetEndpoints(srv.URL+"/token", srv.URL+"/usage", srv.URL+"/profile", srv.URL+"/messages")
	cp.SetClock(func() time.Time { return now })

	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(cp),
		Cache:    cp.UsageCache(),
		IsTTY:    func() bool { return false },
		Now:      func() time.Time { return now },
		Getenv:   func(string) string { return "" },
	}

	run := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		app.Stdin = strings.NewReader(stdin)
		app.Stdout = &out
		app.Stderr = &errOut
		rc := Run(ctx, app, args)
		return rc, out.String(), errOut.String()
	}

	// Capture two OAuth accounts (work active) and add one Claude API-key fallback.
	seedClaudeLiveFiles(t, home, "uuid-pers", "org-pers", "pers@example.com", "sk-ant-oat01-pers-access-1234567890", "sk-ant-ort01-pers-refresh-1234567890")
	if rc, out, errOut := run("", "add", "--provider", "claude", "--alias", "personal"); rc != 0 {
		t.Fatalf("add personal: rc=%d out=%s err=%s", rc, out, errOut)
	}
	seedClaudeLiveFiles(t, home, "uuid-work", "org-work", "work@example.com", "sk-ant-oat01-work-access-1234567890", "sk-ant-ort01-work-refresh-1234567890")
	if rc, out, errOut := run("", "add", "--provider", "claude", "--alias", "work"); rc != 0 {
		t.Fatalf("add work: rc=%d out=%s err=%s", rc, out, errOut)
	}
	apiKey := "sk-ant-api03-emergencyfallback0123456789"
	if rc, out, errOut := run(apiKey+"\n", "add", "--provider", "claude", "--api-key", "--alias", "api-fallback"); rc != 0 {
		t.Fatalf("add api-fallback: rc=%d out=%s err=%s", rc, out, errOut)
	}

	// 1. With auto_include_api_key=false, all OAuth exhausted -> holds without switching to API key.
	rc, out, errOut := run("", "auto", "tick", "--provider", "claude", "--json")
	if rc != 0 {
		t.Fatalf("auto tick (include=false) failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	var rep autoTickReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("unmarshal auto tick report: %v", err)
	}
	if rep.SwitchedCount != 0 || len(rep.Providers) != 1 || rep.Providers[0].Decision.Action != "hold_no_candidate" {
		t.Fatalf("expected hold_no_candidate when auto_include_api_key=false, got %+v", rep)
	}

	// 2. Preview `subhop best claude --include-api-key --dry-run` works cleanly with no nil-pct panic.
	rc, out, errOut = run("", "best", "claude", "--include-api-key", "--dry-run")
	if rc != 0 || !strings.Contains(out, "api-fallback") {
		t.Fatalf("best --include-api-key --dry-run failed: rc=%d out=%s err=%s", rc, out, errOut)
	}

	// 3. Enable auto_include_api_key=true; next auto tick fails over to api-fallback!
	if rc, out, errOut := run("", "config", "set", "auto_include_api_key", "true"); rc != 0 {
		t.Fatalf("config set auto_include_api_key true: rc=%d out=%s err=%s", rc, out, errOut)
	}
	rc, out, errOut = run("", "auto", "tick", "--provider", "claude")
	if rc != 0 {
		t.Fatalf("auto tick failover to API key failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	if !strings.Contains(out, "Auto-switched claude:") || !strings.Contains(out, "api-fallback (api-key)") {
		t.Fatalf("unexpected failover output: %q", out)
	}
	// Verify disk state switched to primaryApiKey, registered settings.json apiKeyHelper, and cleared OAuth.
	cfgBytes, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if !strings.Contains(string(cfgBytes), apiKey) {
		t.Fatalf("expected primaryApiKey written to ~/.claude.json")
	}
	if strings.Contains(string(cfgBytes), "oauthAccount") {
		t.Fatalf("expected oauthAccount cleared when failed over to API key")
	}
	if runtime.GOOS != "windows" {
		settingsBytes, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
		if err != nil || !strings.Contains(string(settingsBytes), `"apiKeyHelper"`) {
			t.Fatalf("expected settings.json apiKeyHelper installed on failover (err=%v body=%s)", err, string(settingsBytes))
		}
	}

	// 4. Advance clock past cooldown (6m) and cache freshness (4m): OAuth still exhausted -> stay on API key.
	now = now.Add(6 * time.Minute)
	rc, out, errOut = run("", "auto", "tick", "--provider", "claude", "--json")
	if rc != 0 {
		t.Fatalf("auto tick while still exhausted failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	rep = autoTickReport{}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.SwitchedCount != 0 || rep.Providers[0].Decision.Action != "hold_healthy" {
		t.Fatalf("expected hold_healthy on API key while OAuth still exhausted, got %+v", rep)
	}

	// 5. Personal OAuth account recovers (20% used = 80% remaining); advance past freshness floor (4m).
	mu.Lock()
	utilizationByTok["sk-ant-oat01-pers-access-1234567890"] = 20.0
	mu.Unlock()
	now = now.Add(4 * time.Minute)

	rc, out, errOut = run("", "auto", "tick", "--provider", "claude")
	if rc != 0 {
		t.Fatalf("auto tick return to OAuth failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	if !strings.Contains(out, "Auto-switched claude:") || !strings.Contains(out, "api-fallback (api-key) -> personal (80%)") {
		t.Fatalf("expected automatic return from API key to personal OAuth, got %q", out)
	}
	// Verify disk state returned to personal OAuth and cleared primaryApiKey!
	cfgBack, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if strings.Contains(string(cfgBack), "primaryApiKey") || strings.Contains(string(cfgBack), apiKey) {
		t.Fatalf("expected primaryApiKey cleared after returning to OAuth")
	}
	if !strings.Contains(string(cfgBack), "pers@example.com") {
		t.Fatalf("expected personal oauthAccount restored in ~/.claude.json, got %s", string(cfgBack))
	}
	credBack, _ := os.ReadFile(filepath.Join(home, ".claude", ".credentials.json"))
	if !strings.Contains(string(credBack), "sk-ant-oat01-pers-access-1234567890") {
		t.Fatalf("expected personal claudeAiOauth restored in .credentials.json")
	}
	if runtime.GOOS != "windows" {
		settingsBack, _ := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
		if strings.Contains(string(settingsBack), `"apiKeyHelper"`) {
			t.Fatalf("expected settings.json apiKeyHelper removed on return to OAuth, got %s", string(settingsBack))
		}
	}

	// 6. Verify `subhop auto status` renders "(api-key)" instead of "(0%)" in RECENT SWITCHES!
	rc, out, errOut = run("", "auto", "status")
	if rc != 0 {
		t.Fatalf("auto status failed: rc=%d out=%s err=%s", rc, out, errOut)
	}
	if !strings.Contains(out, "api-fallback (api-key) -> personal (80%)") {
		t.Fatalf("expected auto status history to render api-key instead of 0%%, got:\n%s", out)
	}
	if !strings.Contains(out, "work (0%) -> api-fallback (api-key)") {
		t.Fatalf("expected auto status history to render target api-key instead of 0%%, got:\n%s", out)
	}

	// 7. Verify executeAutoTick dynamically reloads auto_include_api_key from config when not
	// explicitly overridden (mirrors long-running `subhop auto run` picking up `config set`).
	mu.Lock()
	utilizationByTok["sk-ant-oat01-pers-access-1234567890"] = 100.0
	mu.Unlock()
	if rc, out, errOut := run("", "config", "set", "auto_include_api_key", "false"); rc != 0 {
		t.Fatalf("config set auto_include_api_key false: rc=%d out=%s err=%s", rc, out, errOut)
	}
	now = now.Add(6 * time.Minute)
	// Start with stale opts.IncludeAPIKey=false (as auto run would), then toggle config to true on disk.
	staleOpts := autoTickOptions{
		Providers:     []string{"claude"},
		TriggerPct:    1,
		MinPct:        5,
		MinGainPct:    5,
		Cooldown:      5 * time.Minute,
		MaxPerHour:    10,
		IncludeAPIKey: false,
	}
	repHold, err := app.executeAutoTick(ctx, staleOpts)
	if err != nil {
		t.Fatalf("executeAutoTick (config=false): %v", err)
	}
	if repHold.SwitchedCount != 0 {
		t.Fatalf("expected hold when config=false, got %+v", repHold)
	}
	if rc, out, errOut := run("", "config", "set", "auto_include_api_key", "true"); rc != 0 {
		t.Fatalf("config set auto_include_api_key true: rc=%d out=%s err=%s", rc, out, errOut)
	}
	now = now.Add(6 * time.Minute)
	repReload, err := app.executeAutoTick(ctx, staleOpts)
	if err != nil {
		t.Fatalf("executeAutoTick (config reloaded to true): %v", err)
	}
	if repReload.SwitchedCount != 1 || len(repReload.Providers) != 1 || !repReload.Providers[0].Decision.TargetIsAPIKey {
		t.Fatalf("expected dynamic config reload to enable API-key failover, got %+v", repReload)
	}
}

func TestRenderAgyGCPPayGoQuotaAndPlanBadge(t *testing.T) {
	pal := makePalette(false)
	now := time.Now().UTC()

	if got := FormatQuotaReason(&provider.QuotaSnapshot{Provider: "agy", Plan: "paygo", Source: "paygo"}, now); got != "all models (pay-as-you-go)" {
		t.Fatalf("healthy paygo reason = %q, want %q", got, "all models (pay-as-you-go)")
	}
	if got := FormatQuotaReason(&provider.QuotaSnapshot{Provider: "agy", Plan: "paygo", Error: "token refresh failed (HTTP 400): invalid_grant"}, now); got != "re-auth needed" {
		t.Fatalf("auth-errored paygo reason = %q, want %q", got, "re-auth needed")
	}
	if got := RenderPlanBadge("paygo", "gcp", pal); got != "[paygo]" {
		t.Fatalf("paygo plan badge = %q, want %q", got, "[paygo]")
	}

	// Poisoned legacy cache snapshot with synthetic per-model 100% buckets must NEVER render a model list.
	poisoned := &provider.QuotaSnapshot{
		Provider: "agy",
		Plan:     "paygo",
		Source:   "api",
		Buckets: []provider.Bucket{
			{ID: "gemini-3-pro", Group: "Gemini Models", RemainingPct: 100},
			{ID: "claude-sonnet", Group: "All Models", RemainingPct: 100},
		},
	}
	lines := RenderQuotaLines("agy", poisoned, pal, now, "  ")
	if len(lines) != 1 || !strings.Contains(lines[0], "all models (pay-as-you-go)") {
		t.Fatalf("expected single all-models paygo line, got %v", lines)
	}
	slot := provider.Slot{
		Record: store.AccountRecord{Provider: "agy", Plan: "paygo", AuthMethod: "gcp", Alias: "paygo"},
		Quota:  poisoned,
	}
	mLines := formatMatrixQuotaLines(slot, false, pal, now, 100)
	if len(mLines) != 1 || !strings.Contains(mLines[0], "all models (pay-as-you-go)") {
		t.Fatalf("expected single matrix line for poisoned paygo slot, got %v", mLines)
	}
	bind := computeSlotBindingInfo(slot, now)
	if bind.hasQuota || bind.reasonText != "all models (pay-as-you-go)" {
		t.Fatalf("expected poisoned paygo binding info to collapse to all models, got %+v", bind)
	}
	if _, ok := slotRemainingPct(slot); ok {
		t.Fatalf("expected slotRemainingPct=false for poisoned paygo slot")
	}
	if _, ok := slotEarliestReset(slot); ok {
		t.Fatalf("expected slotEarliestReset=false for poisoned paygo slot")
	}
	if got := compactWhoamiQuota(poisoned, now); got != "(pay-as-you-go)" {
		t.Fatalf("compactWhoamiQuota(healthy poisoned paygo) = %q, want %q", got, "(pay-as-you-go)")
	}
	poisonedErr := *poisoned
	poisonedErr.Error = "token refresh failed (HTTP 400): invalid_grant"
	if got := compactWhoamiQuota(&poisonedErr, now); got != "(re-auth needed)" {
		t.Fatalf("compactWhoamiQuota(errored poisoned paygo) = %q, want %q", got, "(re-auth needed)")
	}
	if compact := RenderCompactSlotSummary(poisoned, pal, now); strings.Contains(compact, "100%") {
		t.Fatalf("RenderCompactSlotSummary leaked synthetic 100%% for poisoned paygo: %q", compact)
	}
	sanitizePayGoQuota(slot.Record, poisoned)
	if len(poisoned.Buckets) != 0 || poisoned.Source != "paygo" {
		t.Fatalf("sanitizePayGoQuota did not strip synthetic buckets: %+v", poisoned)
	}
}
