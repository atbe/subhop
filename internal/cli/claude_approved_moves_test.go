package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func newClaudeCLIApp(t *testing.T, home, dataDir string) *App {
	t.Helper()
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	cp := claude.New(paths, vault, settings)
	cp.SetKeychain(nil)
	cp.SetAPIKeyHelperSettle(0)
	cp.SetClaudeBin("")
	return &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(cp),
		IsTTY:    func() bool { return false },
		Getenv: func(k string) string {
			if k == "SUBHOP_EXPORT_PASSPHRASE" {
				return "test-passphrase-123"
			}
			return ""
		},
	}
}

func seedClaudeLiveFiles(t *testing.T, home, uuid, org, email, accessTok, refreshTok string) {
	t.Helper()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credRaw, _ := json.MarshalIndent(map[string]any{
		"claudeAiOauth": map[string]any{
			"accessToken":      accessTok,
			"refreshToken":     refreshTok,
			"expiresAt":        time.Now().Add(2 * time.Hour).UnixMilli(),
			"subscriptionType": "max",
			"accountUuid":      uuid,
			"organizationUuid": org,
			"emailAddress":     email,
		},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(claudeDir, ".credentials.json"), credRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgRaw, _ := json.MarshalIndent(map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      uuid,
			"organizationUuid": org,
			"emailAddress":     email,
		},
		"projects": map[string]any{"/repo": true},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCLIApprovedMoves(t *testing.T, home string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatalf("read .claude.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal .claude.json: %v", err)
	}
	moves, _ := doc["approvedAccountMoves"].(map[string]any)
	return moves
}

func TestCLIImportRebuildAndUseSyncClaudeApprovedAccountMoves(t *testing.T) {
	// Ensure no CLAUDE_CONFIG_DIR or CLAUDE_SECURESTORAGE_CONFIG_DIR leaks from environment.
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")

	ctx := context.Background()
	root := t.TempDir()
	srcHome := filepath.Join(root, "src-home")
	srcData := filepath.Join(root, "src-subhop")
	srcApp := newClaudeCLIApp(t, srcHome, srcData)

	var out, errBuf strings.Builder
	srcApp.Stdout = &out
	srcApp.Stderr = &errBuf

	// 1. Add two Claude accounts on source machine via `subhop add`.
	seedClaudeLiveFiles(t, srcHome, "uuid-1", "org-1", "one@example.com", "sk-ant-oat01-ONE", "sk-ant-ort01-ONE")
	if rc := Run(ctx, srcApp, []string{"add", "--provider", "claude", "--alias", "one"}); rc != 0 {
		t.Fatalf("add one rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	seedClaudeLiveFiles(t, srcHome, "uuid-2", "org-2", "two@example.com", "sk-ant-oat01-TWO", "sk-ant-ort01-TWO")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, srcApp, []string{"add", "--provider", "claude", "--alias", "two"}); rc != 0 {
		t.Fatalf("add two rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	srcMoves := readCLIApprovedMoves(t, srcHome)
	if srcMoves["login:uuid-1:org-1>login:uuid-2:org-2"] != true || srcMoves["login:uuid-2:org-2>login:uuid-1:org-1"] != true {
		t.Fatalf("expected approvedAccountMoves after `subhop add`, got %v", srcMoves)
	}

	// 2. Export bundle and import into a fresh destination home that already has a 3rd knownAccount.
	bundlePath := filepath.Join(root, "claude-bundle.enc")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, srcApp, []string{"export", "-p", "claude", "-o", bundlePath}); rc != 0 {
		t.Fatalf("export rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}

	dstHome := filepath.Join(root, "dst-home")
	dstData := filepath.Join(root, "dst-subhop")
	if err := os.MkdirAll(filepath.Join(dstHome, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	dstCfgRaw, _ := json.MarshalIndent(map[string]any{
		"knownAccounts": map[string]any{
			"uuid-3": map[string]any{
				"emailAddress":  "three@example.com",
				"organizations": map[string]any{"org-3": "Org Three"},
			},
		},
		"projects": map[string]any{"/dst/repo": true},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(dstHome, ".claude.json"), dstCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	dstApp := newClaudeCLIApp(t, dstHome, dstData)
	dstApp.Stdout = &out
	dstApp.Stderr = &errBuf
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, dstApp, []string{"import", "-p", "claude", bundlePath}); rc != 0 {
		t.Fatalf("import rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}

	// Importing 2 accounts alongside 1 existing knownAccount must immediately populate all 3*2 = 6 pairs!
	dstMoves := readCLIApprovedMoves(t, dstHome)
	if len(dstMoves) != 6 {
		t.Fatalf("expected 6 approvedAccountMoves after `subhop import`, got %d: %v", len(dstMoves), dstMoves)
	}
	for _, wantKey := range []string{
		"login:uuid-1:org-1>login:uuid-2:org-2",
		"login:uuid-2:org-2>login:uuid-1:org-1",
		"login:uuid-1:org-1>login:uuid-3:org-3",
		"login:uuid-3:org-3>login:uuid-1:org-1",
		"login:uuid-2:org-2>login:uuid-3:org-3",
		"login:uuid-3:org-3>login:uuid-2:org-2",
	} {
		if dstMoves[wantKey] != true {
			t.Fatalf("missing expected move %q after import: %v", wantKey, dstMoves)
		}
	}

	// 3. Strip approvedAccountMoves and verify `subhop rebuild` restores them cleanly.
	if err := os.WriteFile(filepath.Join(dstHome, ".claude.json"), dstCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, dstApp, []string{"rebuild"}); rc != 0 {
		t.Fatalf("rebuild rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	rebuiltMoves := readCLIApprovedMoves(t, dstHome)
	if len(rebuiltMoves) != 6 {
		t.Fatalf("expected 6 approvedAccountMoves after `subhop rebuild`, got %d: %v", len(rebuiltMoves), rebuiltMoves)
	}

	// 4. Switch via `subhop use` and verify approvedAccountMoves and unrelated keys remain intact.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, dstApp, []string{"use", "claude", "one"}); rc != 0 {
		t.Fatalf("use one rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	afterUseMoves := readCLIApprovedMoves(t, dstHome)
	if len(afterUseMoves) != 6 || afterUseMoves["login:uuid-2:org-2>login:uuid-1:org-1"] != true {
		t.Fatalf("expected 6 approvedAccountMoves after `subhop use`, got %v", afterUseMoves)
	}

	// 5. Create a backup, strip approvedAccountMoves, and verify `subhop backup restore` syncs them again.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, dstApp, []string{"backup", "create", "--provider", "claude"}); rc != 0 {
		t.Fatalf("backup create rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(dstHome, ".claude.json"), dstCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, dstApp, []string{"backup", "restore", "--provider", "claude", "--latest", "--yes"}); rc != 0 {
		t.Fatalf("backup restore rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	restoredMoves := readCLIApprovedMoves(t, dstHome)
	if len(restoredMoves) != 6 || restoredMoves["login:uuid-1:org-1>login:uuid-2:org-2"] != true {
		t.Fatalf("expected 6 approvedAccountMoves after `subhop backup restore`, got %v", restoredMoves)
	}
}

func TestCLIConfigToggleAndEnvOverrideForClaudeAutoApproveMoves(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	app := newClaudeCLIApp(t, home, dataDir)

	var out, errBuf strings.Builder
	app.Stdout = &out
	app.Stderr = &errBuf

	// 1. Default value via `subhop config get claude_auto_approve_moves` is true.
	if rc := Run(ctx, app, []string{"config", "get", "claude_auto_approve_moves"}); rc != 0 {
		t.Fatalf("config get default rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if got := strings.TrimSpace(out.String()); got != "true" {
		t.Fatalf("default claude_auto_approve_moves = %q, want true", got)
	}

	// 2. Disable via `subhop config set claude_auto_approve_moves false`.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "set", "claude_auto_approve_moves", "false"}); rc != 0 {
		t.Fatalf("config set false rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}

	// Verify persisted value and summary display.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "get", "claude_auto_approve_moves"}); rc != 0 {
		t.Fatalf("config get false rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if got := strings.TrimSpace(out.String()); got != "false" {
		t.Fatalf("after set false, claude_auto_approve_moves = %q, want false", got)
	}
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config"}); rc != 0 {
		t.Fatalf("config summary rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Claude moves:     false") {
		t.Fatalf("expected Claude moves: false in config summary, got:\n%s", out.String())
	}

	// 3. Env override enables without mutating stored false; and disables when stored is true.
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "true")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "get", "claude_auto_approve_moves"}); rc != 0 {
		t.Fatalf("config get env=true rc=%d", rc)
	}
	if got := strings.TrimSpace(out.String()); got != "true" {
		t.Fatalf("env=true override = %q, want true", got)
	}
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	// Re-enable via CLI and verify env=0 disables.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "set", "claude_auto_approve_moves", "true"}); rc != 0 {
		t.Fatalf("config set true rc=%d err=%s", rc, errBuf.String())
	}
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "0")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "get", "claude_auto_approve_moves"}); rc != 0 {
		t.Fatalf("config get env=0 rc=%d", rc)
	}
	if got := strings.TrimSpace(out.String()); got != "false" {
		t.Fatalf("env=0 override = %q, want false", got)
	}
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	// 4. Verify invalid boolean value is rejected cleanly.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "set", "claude_auto_approve_moves", "not-a-bool"}); rc == 0 {
		t.Fatal("expected non-zero exit code for invalid boolean value")
	}

	// 5. Verify shell completions include claude_auto_approve_moves.
	for _, shell := range []string{"bash", "zsh", "fish"} {
		out.Reset()
		errBuf.Reset()
		if rc := Run(ctx, app, []string{"completion", shell}); rc != 0 {
			t.Fatalf("completion %s rc=%d err=%s", shell, rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "claude_auto_approve_moves") {
			t.Fatalf("completion %s missing claude_auto_approve_moves", shell)
		}
	}

	// 6. Verify a fresh CLI app loading config.json with claude_auto_approve_moves=false
	//    does not populate approvedAccountMoves during add or use.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"config", "set", "claude_auto_approve_moves", "false"}); rc != 0 {
		t.Fatalf("config set false rc=%d", rc)
	}
	loadedSettings, err := config.LoadSettings(app.Paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettings: %v", err)
	}
	disabledApp := &App{
		Paths:    app.Paths,
		Settings: loadedSettings,
		Vault:    app.Vault,
		Registry: provider.NewRegistry(claude.New(app.Paths, app.Vault, loadedSettings)),
		IsTTY:    func() bool { return false },
		Stdout:   &out,
		Stderr:   &errBuf,
	}
	seedClaudeLiveFiles(t, home, "uuid-d1", "org-d1", "d1@example.com", "sk-ant-oat01-D1", "sk-ant-ort01-D1")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, disabledApp, []string{"add", "--provider", "claude", "--alias", "d1"}); rc != 0 {
		t.Fatalf("add d1 rc=%d err=%s", rc, errBuf.String())
	}
	seedClaudeLiveFiles(t, home, "uuid-d2", "org-d2", "d2@example.com", "sk-ant-oat01-D2", "sk-ant-ort01-D2")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, disabledApp, []string{"add", "--provider", "claude", "--alias", "d2"}); rc != 0 {
		t.Fatalf("add d2 rc=%d err=%s", rc, errBuf.String())
	}
	if moves := readCLIApprovedMoves(t, home); moves != nil {
		t.Fatalf("expected no approvedAccountMoves on add when disabled, got %v", moves)
	}
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, disabledApp, []string{"use", "claude", "d1"}); rc != 0 {
		t.Fatalf("use d1 rc=%d err=%s", rc, errBuf.String())
	}
	if moves := readCLIApprovedMoves(t, home); moves != nil {
		t.Fatalf("expected no approvedAccountMoves on use when disabled, got %v", moves)
	}

	// 7. Re-enabling via `subhop config set claude_auto_approve_moves true` immediately syncs pairs.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, disabledApp, []string{"config", "set", "claude_auto_approve_moves", "true"}); rc != 0 {
		t.Fatalf("config set true rc=%d err=%s", rc, errBuf.String())
	}
	reEnabledMoves := readCLIApprovedMoves(t, home)
	if reEnabledMoves["login:uuid-d1:org-d1>login:uuid-d2:org-d2"] != true ||
		reEnabledMoves["login:uuid-d2:org-d2>login:uuid-d1:org-d1"] != true {
		t.Fatalf("expected immediate sync on `config set claude_auto_approve_moves true`, got %v", reEnabledMoves)
	}
	envAfterReEnable := readCLISettingsEnv(t, home)
	for _, k := range []string{"CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "DISABLE_COST_WARNINGS"} {
		if got := envAfterReEnable[k]; got != "1" {
			t.Fatalf("expected settings.json env.%s=1 on re-enable, got %q", k, got)
		}
	}
}

func readCLISettingsEnv(t *testing.T, home string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal settings.json: %v", err)
	}
	envMap, _ := doc["env"].(map[string]any)
	return envMap
}

func TestCLIAutoTickSyncsClaudeAccountDialogSetting(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	app := newClaudeCLIApp(t, home, dataDir)

	var out, errBuf strings.Builder
	app.Stdout = &out
	app.Stderr = &errBuf

	seedClaudeLiveFiles(t, home, "uuid-at1", "org-at1", "at1@example.com", "sk-ant-oat01-AT1", "sk-ant-ort01-AT1")
	if rc := Run(ctx, app, []string{"add", "--provider", "claude", "--alias", "at1"}); rc != 0 {
		t.Fatalf("add at1 rc=%d err=%s", rc, errBuf.String())
	}

	// Verify `subhop add --provider claude --api-key` proactively sets all switch-dialog suppression env vars.
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.Remove(settingsPath); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove settings.json: %v", err)
	}
	app.Stdin = strings.NewReader("sk-ant-api03-autoticksync1111111111111111\n")
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"add", "--provider", "claude", "--api-key", "--alias", "at-api"}); rc != 0 {
		t.Fatalf("add --api-key rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	envAfterAdd := readCLISettingsEnv(t, home)
	for _, k := range []string{"CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "DISABLE_COST_WARNINGS"} {
		if got := envAfterAdd[k]; got != "1" {
			t.Fatalf("expected add --api-key to sync %s=1, got %q", k, got)
		}
	}

	// Simulate an existing host upgrading subhop before settings.json has the env flags.
	if err := os.Remove(settingsPath); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove settings.json: %v", err)
	}

	// Dry-run tick must NOT create or mutate settings.json.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"auto", "tick", "--provider", "claude", "--dry-run", "--json"}); rc != 0 {
		t.Fatalf("auto tick --dry-run rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("expected auto tick --dry-run not to create settings.json, stat err=%v", err)
	}

	// Live tick proactively syncs all switch-dialog suppression env vars in settings.json.
	out.Reset()
	errBuf.Reset()
	if rc := Run(ctx, app, []string{"auto", "tick", "--provider", "claude", "--json"}); rc != 0 {
		t.Fatalf("auto tick rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	envAfterTick := readCLISettingsEnv(t, home)
	for _, k := range []string{"CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "DISABLE_COST_WARNINGS"} {
		if got := envAfterTick[k]; got != "1" {
			t.Fatalf("expected auto tick to sync %s=1, got %q", k, got)
		}
	}
}
