package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/grok"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeCLIGrokAuth(email, xaiUserID, teamID, xaiRT, cursorUserID, cursorRT string) []byte {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	xaiPayload, _ := json.Marshal(map[string]any{
		"sub":   xaiUserID,
		"email": email,
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	curPayload, _ := json.Marshal(map[string]any{
		"sub": cursorUserID,
		"exp": time.Now().Add(30 * 24 * time.Hour).Unix(),
	})
	doc := map[string]any{
		"https://auth.x.ai::b1a00492-073a-47ea-816f-4c329264a828": map[string]any{
			"key":            hdr + "." + base64.RawURLEncoding.EncodeToString(xaiPayload) + ".sig",
			"refresh_token":  xaiRT,
			"expires_at":     time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"email":          email,
			"user_id":        xaiUserID,
			"principal_id":   "princ-" + xaiUserID,
			"team_id":        teamID,
			"oidc_issuer":    "https://auth.x.ai",
			"oidc_client_id": "b1a00492-073a-47ea-816f-4c329264a828",
		},
		"cursor::session": map[string]any{
			"key":           hdr + "." + base64.RawURLEncoding.EncodeToString(curPayload) + ".sig",
			"refresh_token": cursorRT,
			"user_id":       cursorUserID,
			"email":         nil,
			"expires_at":    time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"api_origin":    "https://api2.cursor.sh",
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n')
}

func TestGrokCLIAutoAdoptAndFullWorkflow(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	grokHome := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GROK_HOME", grokHome)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/GetMe"):
			_, _ = w.Write([]byte(`{"email":"grok1@example.com","membershipType":"supergrok"}`))
		case strings.HasSuffix(r.URL.Path, "/GetCurrentPeriodUsage"):
			_, _ = w.Write([]byte(`{
				"billingCycleStart": "1798761600000",
				"billingCycleEnd": "1801440000000",
				"planUsage": {"totalPercentUsed": 15.0}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	grokProv := grok.New(paths, vault, settings)
	grokProv.SetVersion("0.5.0")
	grokProv.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+"/aiserver.v1.DashboardService/GetCurrentPeriodUsage", srv.URL+"/aiserver.v1.DashboardService/GetMe")
	grokProv.SetHTTPClient(srv.Client())

	var stdout, stderr bytes.Buffer
	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(grokProv),
		Cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		Stdin:    strings.NewReader(""),
		Stdout:   &stdout,
		Stderr:   &stderr,
		IsTTY:    func() bool { return false },
		Getenv:   func(string) string { return "" },
		OpenMux: func(_ context.Context, _ string) (mux.Multiplexer, error) {
			return &fakeMuxForCLI{
				name: "tmux",
				panes: []mux.Pane{{
					ID:      "%11",
					Session: "work",
				}},
				captures: map[string]string{
					"%11": "Grok Build v2.0.31\nYou have reached your usage limit.\n> \n  ctrl+o to toggle · /dashboard\n",
				},
			}, nil
		},
		ReloadDefaults: mux.ReloadOptions{
			InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
				return []string{"grok", "--permission-mode", "bypassPermissions"}, nil
			},
		},
	}

	authPath := filepath.Join(grokHome, "auth.json")
	if err := os.WriteFile(authPath, makeCLIGrokAuth("grok1@example.com", "user-g1", "team-g1", "rt-g1", "github|101", "crt-g1"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCmd := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return Run(context.Background(), app, args)
	}

	// 1. Read-only `whoami` does NOT mutate the vault.
	if rc := runCmd("whoami", "--provider", "grok"); rc != 0 {
		t.Fatalf("whoami failed rc=%d err=%s", rc, stderr.String())
	}
	regBefore, _ := vault.LoadRegistry()
	if len(regBefore.AccountsForProvider("grok")) != 0 {
		t.Fatalf("read-only whoami must not auto-adopt, got %d accounts", len(regBefore.AccountsForProvider("grok")))
	}

	// 2. `auto tick --dry-run` does NOT mutate the vault.
	if rc := runCmd("auto", "tick", "--provider", "grok", "--dry-run", "--json"); rc != 0 {
		t.Fatalf("auto tick --dry-run failed rc=%d err=%s", rc, stderr.String())
	}
	regAfterDry, _ := vault.LoadRegistry()
	if len(regAfterDry.AccountsForProvider("grok")) != 0 {
		t.Fatalf("dry-run auto tick must not auto-adopt, got %d accounts", len(regAfterDry.AccountsForProvider("grok")))
	}

	// 3. `subhop status` AUTOMATICALLY adopts the live authenticated grok subscription!
	if rc := runCmd("status", "--provider", "grok"); rc != 0 {
		t.Fatalf("status failed rc=%d out=%s err=%s", rc, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "grok1@example.com") || !strings.Contains(stdout.String(), "85%") {
		t.Fatalf("expected auto-adopted grok1@example.com with 85%% remaining in status output, got:\n%s", stdout.String())
	}
	regAdopted, _ := vault.LoadRegistry()
	if len(regAdopted.AccountsForProvider("grok")) != 1 {
		t.Fatalf("expected 1 auto-adopted grok account in vault, got %d", len(regAdopted.AccountsForProvider("grok")))
	}

	// 4. Add a second Grok account via `subhop add`.
	if err := os.WriteFile(authPath, makeCLIGrokAuth("grok2@example.com", "user-g2", "team-g2", "rt-g2", "github|202", "crt-g2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runCmd("add", "--provider", "grok", "--alias", "backup"); rc != 0 {
		t.Fatalf("add grok failed rc=%d err=%s", rc, stderr.String())
	}

	// 5. `list --provider grok --no-usage` shows both accounts.
	if rc := runCmd("list", "--provider", "grok", "--no-usage"); rc != 0 {
		t.Fatalf("list failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "GROK") || !strings.Contains(stdout.String(), "grok1@example.com") || !strings.Contains(stdout.String(), "backup") {
		t.Fatalf("unexpected list output:\n%s", stdout.String())
	}

	// 6. `use grok grok1@example.com` switches back cleanly.
	if rc := runCmd("use", "grok", "grok1@example.com"); rc != 0 {
		t.Fatalf("use failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Switched grok:") {
		t.Fatalf("unexpected use output:\n%s", stdout.String())
	}

	// 7. `reload --provider grok --dry-run` discovers the quota-stalled Grok pane.
	if rc := runCmd("reload", "--provider", "grok", "--dry-run"); rc != 0 {
		t.Fatalf("reload grok dry-run failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 grok pane") || !strings.Contains(stdout.String(), "grok --permission-mode bypassPermissions --resume") {
		t.Fatalf("unexpected reload output:\n%s", stdout.String())
	}

	// 8. `export --provider grok` writes encrypted archive and emits refresh rotation warning.
	passFile := filepath.Join(tmp, "pass.txt")
	_ = os.WriteFile(passFile, []byte("test-passphrase-12345\n"), 0o600)
	exportPath := filepath.Join(tmp, "grok.subhop")
	if rc := runCmd("export", "--provider", "grok", "-o", exportPath, "--passphrase-file", passFile); rc != 0 {
		t.Fatalf("export grok failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stderr.String(), "xAI/Grok OAuth refresh tokens") {
		t.Fatalf("expected grok export warning on stderr, got %q", stderr.String())
	}

	// 9. TUI frame includes Grok filter tab.
	frame, rows, _ := renderTUIFrameWithLayout(nil, defaultTUIFilters, 4, 0, "", tuiFrameMeta{}, makePalette(false), time.Now(), 80, 24)
	if !strings.Contains(frame, "[Grok]") || rows <= 0 {
		t.Fatalf("expected [Grok] tab and positive rows (%d) in TUI frame, got:\n%s", rows, frame)
	}
}

func TestAutoTickAutoAdoptsLiveGrok(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	grokHome := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GROK_HOME", grokHome)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/GetMe"):
			_, _ = w.Write([]byte(`{"email":"auto@example.com","membershipType":"free"}`))
		case strings.HasSuffix(r.URL.Path, "/GetCurrentPeriodUsage"):
			_, _ = w.Write([]byte(`{"planUsage":{"totalPercentUsed":5.0}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	grokProv := grok.New(paths, vault, settings)
	grokProv.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+"/aiserver.v1.DashboardService/GetCurrentPeriodUsage", srv.URL+"/aiserver.v1.DashboardService/GetMe")
	grokProv.SetHTTPClient(srv.Client())

	if err := os.WriteFile(filepath.Join(grokHome, "auth.json"), makeCLIGrokAuth("auto@example.com", "user-auto", "team-auto", "rt-auto", "github|909", "crt-auto"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(grokProv),
		Cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		Stdin:    strings.NewReader(""),
		Stdout:   &stdout,
		Stderr:   &stderr,
		IsTTY:    func() bool { return false },
		Getenv:   func(string) string { return "" },
	}

	if rc := Run(context.Background(), app, []string{"auto", "tick", "--json"}); rc != 0 {
		t.Fatalf("auto tick failed rc=%d out=%s err=%s", rc, stdout.String(), stderr.String())
	}
	reg, err := vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.AccountsForProvider("grok")) != 1 {
		t.Fatalf("expected auto tick to auto-adopt live grok account, got %d", len(reg.AccountsForProvider("grok")))
	}
}

func TestGrokAutoAdoptGuardsAndSecretScrub(t *testing.T) {
	// 1. ScrubSecrets redacts xai- keys.
	scrubbed := ScrubSecrets("auth failed with key xai-SuperSecretToken1234567890")
	if strings.Contains(scrubbed, "xai-SuperSecretToken") || !strings.Contains(scrubbed, "[REDACTED]") {
		t.Fatalf("expected xai- token to be scrubbed, got %q", scrubbed)
	}

	// 2. autoAdoptLiveProviders skips when live auth.json is corrupt or pending journal exists.
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	grokHome := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GROK_HOME", grokHome)

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	grokProv := grok.New(paths, vault, settings)
	var stdout, stderr bytes.Buffer
	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(grokProv),
		Cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		Stdin:    strings.NewReader(""),
		Stdout:   &stdout,
		Stderr:   &stderr,
		IsTTY:    func() bool { return false },
		Getenv:   func(string) string { return "" },
	}

	// Corrupt auth.json is skipped cleanly.
	authPath := filepath.Join(grokHome, "auth.json")
	_ = os.WriteFile(authPath, []byte(`{corrupt`), 0o600)
	reg, _ := vault.LoadRegistry()
	reg = app.autoAdoptLiveProviders(context.Background(), reg, []provider.Provider{grokProv})
	if len(reg.AccountsForProvider("grok")) != 0 {
		t.Fatalf("corrupt auth.json must not be auto-adopted")
	}

	// Valid auth.json with a pending journal is skipped cleanly.
	_ = os.WriteFile(authPath, makeCLIGrokAuth("guard@example.com", "u-g", "t-g", "rt-g", "github|707", "crt-g"), 0o600)
	if err := vault.BeginJournal(store.JournalEntry{Provider: "grok", TargetID: "gk_pending", Phase: "mutating"}); err != nil {
		t.Fatal(err)
	}
	reg = app.autoAdoptLiveProviders(context.Background(), reg, []provider.Provider{grokProv})
	if len(reg.AccountsForProvider("grok")) != 0 {
		t.Fatalf("pending journal must block auto-adoption")
	}
}
