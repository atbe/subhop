package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/codex"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeCLICodexAuth(email, acctID, userID, plan, rt string) []byte {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	idRaw, _ := json.Marshal(map[string]any{
		"email": email,
		"sub":   "auth0|" + userID,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": acctID,
			"chatgpt_user_id":    userID,
			"chatgpt_plan_type":  plan,
		},
	})
	atRaw, _ := json.Marshal(map[string]any{
		"exp": time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": acctID,
			"chatgpt_user_id":    userID,
			"chatgpt_plan_type":  plan,
		},
	})
	doc := map[string]any{
		"auth_mode": "chatgpt",
		"tokens": map[string]any{
			"id_token":      hdr + "." + base64.RawURLEncoding.EncodeToString(idRaw) + ".sig",
			"access_token":  hdr + "." + base64.RawURLEncoding.EncodeToString(atRaw) + ".sig",
			"refresh_token": rt,
			"account_id":    acctID,
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n')
}

func TestCodexCLIWorkflow(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	codexHome := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)

	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	codexProv := codex.New(paths, vault, settings)
	codexProv.SetVersion("0.3.0")

	var stdout, stderr bytes.Buffer
	app := &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(codexProv),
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
					ID:      "%9",
					Session: "work",
				}},
				captures: map[string]string{
					"%9": "OpenAI Codex (v0.174.0)\nYou've hit your usage limit.\n› \n  gpt-5.4 · 90% context left · ? for shortcuts\n",
				},
			}, nil
		},
		ReloadDefaults: mux.ReloadOptions{
			InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
				return []string{"codex", "--full-auto"}, nil
			},
		},
	}

	// Seed live Codex auth.json and run `subhop init`.
	authPath := filepath.Join(codexHome, "auth.json")
	_ = os.WriteFile(authPath, makeCLICodexAuth("codex1@example.com", "acct-c1", "user-c1", "pro", "rt-c1"), 0o600)

	runCmd := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return Run(context.Background(), app, args)
	}

	if rc := runCmd("init", "--json"); rc != 0 {
		t.Fatalf("init failed rc=%d out=%s err=%s", rc, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "codex1@example.com") {
		t.Fatalf("init did not adopt codex account: %s", stdout.String())
	}

	// Add second Codex account.
	_ = os.WriteFile(authPath, makeCLICodexAuth("codex2@example.com", "acct-c2", "user-c2", "plus", "rt-c2"), 0o600)
	if rc := runCmd("add", "--provider", "codex", "--alias", "backup"); rc != 0 {
		t.Fatalf("add codex failed rc=%d err=%s", rc, stderr.String())
	}

	// whoami reports backup codex account.
	if rc := runCmd("whoami", "--provider", "codex"); rc != 0 {
		t.Fatalf("whoami failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "backup (codex2@example.com)") {
		t.Fatalf("unexpected whoami output: %s", stdout.String())
	}

	// list --provider codex --no-usage shows both accounts.
	if rc := runCmd("list", "--provider", "codex", "--no-usage"); rc != 0 {
		t.Fatalf("list failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CODEX") || !strings.Contains(stdout.String(), "codex1@example.com") {
		t.Fatalf("unexpected list output: %s", stdout.String())
	}

	// use codex codex1@example.com switches cleanly.
	if rc := runCmd("use", "codex", "codex1@example.com"); rc != 0 {
		t.Fatalf("use failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Switched codex:") {
		t.Fatalf("unexpected use output: %s", stdout.String())
	}

	// reload --provider codex --dry-run discovers the Codex pane cleanly.
	if rc := runCmd("reload", "--provider", "codex", "--dry-run"); rc != 0 {
		t.Fatalf("reload codex dry-run failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1 codex panes") || !strings.Contains(stdout.String(), "codex --full-auto resume") {
		t.Fatalf("unexpected reload output: %s", stdout.String())
	}

	// export --provider codex writes encrypted archive and emits single-use refresh warning.
	passFile := filepath.Join(tmp, "pass.txt")
	_ = os.WriteFile(passFile, []byte("test-passphrase-12345\n"), 0o600)
	exportPath := filepath.Join(tmp, "codex.subhop")
	if rc := runCmd("export", "--provider", "codex", "-o", exportPath, "--passphrase-file", passFile); rc != 0 {
		t.Fatalf("export codex failed rc=%d err=%s", rc, stderr.String())
	}
	if !strings.Contains(stderr.String(), "OpenAI OAuth refresh tokens are single-use") {
		t.Fatalf("expected codex export warning on stderr, got %q", stderr.String())
	}

	// TUI frame includes Codex filter tab.
	frame, rows, _ := renderTUIFrameWithLayout(nil, defaultTUIFilters, 3, 0, "", tuiFrameMeta{}, makePalette(false), time.Now(), 80, 24)
	if !strings.Contains(frame, "[Codex]") || rows <= 0 {
		t.Fatalf("expected [Codex] tab and positive rows (%d) in TUI frame, got:\n%s", rows, frame)
	}
}

type fakeMuxForCLI struct {
	name     string
	panes    []mux.Pane
	captures map[string]string
}

func (f *fakeMuxForCLI) Name() string { return f.name }
func (f *fakeMuxForCLI) ListPanes(_ context.Context, _ string) ([]mux.Pane, error) {
	return f.panes, nil
}
func (f *fakeMuxForCLI) Capture(_ context.Context, id string) (string, error) {
	return f.captures[id], nil
}
func (f *fakeMuxForCLI) SendText(_ context.Context, _, _ string) error        { return nil }
func (f *fakeMuxForCLI) SendKey(_ context.Context, _ string, _ mux.Key) error { return nil }
