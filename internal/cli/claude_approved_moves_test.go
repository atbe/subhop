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
