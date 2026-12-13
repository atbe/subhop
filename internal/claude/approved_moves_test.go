package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func readApprovedMoves(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	val, ok := doc["approvedAccountMoves"]
	if !ok {
		return nil
	}
	m, ok := val.(map[string]any)
	if !ok {
		t.Fatalf("approvedAccountMoves is %T, want map[string]any", val)
	}
	return m
}

func TestMergeApprovedAccountMovesAllDirectedPairsAndKnownAccounts(t *testing.T) {
	// Combine:
	// - 2 identities from subhop saved accounts (u1:o1, u2:o2)
	// - 1 identity from existing oauthAccount (u3:o3)
	// - 2 identities from existing knownAccounts (u2:o2 duplicate, u1:o4 same user different org)
	// Total distinct valid identities N = 4 -> N*(N-1) = 12 directed pairs.
	existingDoc, err := json.Marshal(map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "u3",
			"organizationUuid": "o3",
			"emailAddress":     "c@example.com",
		},
		"knownAccounts": map[string]any{
			"u2": map[string]any{
				"emailAddress": "b@example.com",
				"organizations": map[string]any{
					"o2": "Org Two",
				},
			},
			"u1": map[string]any{
				"emailAddress": "a@example.com",
				"organizations": map[string]any{
					"o4": map[string]any{"name": "Org Four"},
					"":   "skip-empty-org",
				},
			},
			"": map[string]any{
				"organizations": map[string]any{"o-ignored": "skip-empty-acct"},
			},
			"malformed-entry": "not-an-object",
		},
		"approvedAccountMoves": map[string]any{
			"login:legacy:org-x>login:legacy:org-y": true,
			"login:custom:org-a>login:custom:org-b": false,
			"login:u1:o1>login:u2:o2":               false, // managed pair must flip to true
		},
		"projects":           map[string]any{"/repo": map[string]any{"trust": true}},
		"mcpServers":         map[string]any{"srv": map[string]any{"command": "node"}},
		"cachedFeatureFlags": map[string]any{"flag": true},
	})
	if err != nil {
		t.Fatal(err)
	}

	extra := []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: "u2", OrganizationUUID: "o2"},
		// Incomplete / API-key-only entries must be skipped.
		{AccountUUID: "", OrganizationUUID: "o-only"},
		{AccountUUID: "u-only", OrganizationUUID: ""},
		{AccountUUID: "   ", OrganizationUUID: "   "},
	}

	merged, changed, err := mergeApprovedAccountMovesPayload(existingDoc, extra)
	if err != nil {
		t.Fatalf("mergeApprovedAccountMovesPayload: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true on initial merge")
	}

	var doc map[string]any
	if err := json.Unmarshal(merged, &doc); err != nil {
		t.Fatalf("unmarshal merged: %v", err)
	}

	// Unrelated top-level keys must be preserved.
	for _, key := range []string{"oauthAccount", "knownAccounts", "projects", "mcpServers", "cachedFeatureFlags"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("top-level key %q was lost", key)
		}
	}

	moves, ok := doc["approvedAccountMoves"].(map[string]any)
	if !ok {
		t.Fatalf("missing approvedAccountMoves object: %v", doc["approvedAccountMoves"])
	}

	// Existing unrelated approvedAccountMoves entries must be preserved untouched.
	if moves["login:legacy:org-x>login:legacy:org-y"] != true {
		t.Fatalf("lost pre-existing true entry: %v", moves)
	}
	if moves["login:custom:org-a>login:custom:org-b"] != false {
		t.Fatalf("altered pre-existing unrelated false entry: %v", moves)
	}

	wantIDs := []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: "u1", OrganizationUUID: "o4"},
		{AccountUUID: "u2", OrganizationUUID: "o2"},
		{AccountUUID: "u3", OrganizationUUID: "o3"},
	}
	// 12 directed pairs + 2 preserved unrelated entries = 14 total keys.
	if len(moves) != len(wantIDs)*(len(wantIDs)-1)+2 {
		t.Fatalf("got %d approvedAccountMoves entries, want %d: %v", len(moves), len(wantIDs)*(len(wantIDs)-1)+2, moves)
	}
	for i, src := range wantIDs {
		for j, dst := range wantIDs {
			key := approvedMoveKey(src, dst)
			if i == j {
				if _, exists := moves[key]; exists {
					t.Fatalf("self-move key %q must not be generated", key)
				}
				continue
			}
			if moves[key] != true {
				t.Fatalf("expected %q = true, got %v", key, moves[key])
			}
		}
	}

	// Idempotency: running a second merge must report changed=false and return nil bytes.
	merged2, changed2, err := mergeApprovedAccountMovesPayload(merged, extra)
	if err != nil {
		t.Fatalf("second mergeApprovedAccountMovesPayload: %v", err)
	}
	if changed2 || merged2 != nil {
		t.Fatalf("expected idempotent no-op (changed=false, nil), got changed=%v len=%d", changed2, len(merged2))
	}
}

func TestMergeApprovedAccountMovesSkipsIncompleteAndSingleAccount(t *testing.T) {
	baseDoc := []byte(`{"projects":{"/repo":true}}` + "\n")

	// 0 valid identities -> no-op.
	out, changed, err := mergeApprovedAccountMovesPayload(baseDoc, []accountMoveIdentity{
		{AccountUUID: "only-acct", OrganizationUUID: ""},
		{AccountUUID: "", OrganizationUUID: "only-org"},
	})
	if err != nil || changed || out != nil {
		t.Fatalf("0 valid identities: got changed=%v out=%q err=%v", changed, out, err)
	}

	// 1 valid identity (duplicated) -> no-op, do not add empty approvedAccountMoves.
	out, changed, err = mergeApprovedAccountMovesPayload(baseDoc, []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: " u1 ", OrganizationUUID: " o1 "},
	})
	if err != nil || changed || out != nil {
		t.Fatalf("1 valid identity: got changed=%v out=%q err=%v", changed, out, err)
	}

	// Malformed approvedAccountMoves is replaced cleanly when >=2 identities exist.
	malformedDoc := []byte(`{"approvedAccountMoves":"not-an-object","projects":{"/repo":true}}`)
	out, changed, err = mergeApprovedAccountMovesPayload(malformedDoc, []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: "u2", OrganizationUUID: "o2"},
	})
	if err != nil || !changed {
		t.Fatalf("malformed approvedAccountMoves recovery: changed=%v err=%v", changed, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	moves := parsed["approvedAccountMoves"].(map[string]any)
	if len(moves) != 2 || moves["login:u1:o1>login:u2:o2"] != true || moves["login:u2:o2>login:u1:o1"] != true {
		t.Fatalf("unexpected recovered moves: %v", moves)
	}
	if _, ok := parsed["projects"]; !ok {
		t.Fatal("projects key lost during recovery")
	}

	// Corrupt top-level JSON returns error without modifying.
	if _, _, err := mergeApprovedAccountMovesPayload([]byte(`{corrupt`), []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: "u2", OrganizationUUID: "o2"},
	}); err == nil {
		t.Fatal("expected error for corrupt global config JSON")
	}
}

func TestCaptureLoginSwitchAndSyncPopulateApprovedAccountMoves(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// 1. Capture first account A: only 1 valid identity -> approvedAccountMoves not added.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A", "sk-ant-ort01-A", "uuid-a", "org-a", "a@example.com", "max", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"organizationUuid": "org-a",
			"emailAddress":     "a@example.com",
		},
		"projects": map[string]any{"/work/app": true},
	})
	recA, err := te.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}
	if moves := readApprovedMoves(t, cp.GlobalConfig); moves != nil {
		t.Fatalf("expected no approvedAccountMoves for single account, got %v", moves)
	}

	// 2. Capture API-key / incomplete account missing organizationUuid -> still only 1 valid identity.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-API", "", "uuid-incomplete", "", "incomplete@example.com", "api", exp, 0, []string{"user:inference"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":  "uuid-incomplete",
			"emailAddress": "incomplete@example.com",
		},
		"projects": map[string]any{"/work/app": true},
	})
	if _, err := te.prov.CaptureLive(ctx, "acct-incomplete"); err != nil {
		t.Fatalf("CaptureLive incomplete: %v", err)
	}
	if moves := readApprovedMoves(t, cp.GlobalConfig); moves != nil {
		t.Fatalf("expected incomplete account to be skipped, got %v", moves)
	}

	// 3. Capture second complete account B (with an existing knownAccounts entry for C) ->
	//    populates all 3*2 = 6 directed pairs across A, B, and knownAccounts C!
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B", "sk-ant-ort01-B", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
		},
		"knownAccounts": map[string]any{
			"uuid-c": map[string]any{
				"emailAddress":  "c@example.com",
				"organizations": map[string]any{"org-c": "Org C"},
			},
		},
		"projects": map[string]any{"/work/app": true},
	})
	recB, err := te.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	movesAfterCapture := readApprovedMoves(t, cp.GlobalConfig)
	if len(movesAfterCapture) != 6 {
		t.Fatalf("expected 6 directed pairs (A, B, known C) after CaptureLive B, got %d: %v", len(movesAfterCapture), movesAfterCapture)
	}
	for _, wantKey := range []string{
		"login:uuid-a:org-a>login:uuid-b:org-b",
		"login:uuid-b:org-b>login:uuid-a:org-a",
		"login:uuid-a:org-a>login:uuid-c:org-c",
		"login:uuid-c:org-c>login:uuid-a:org-a",
		"login:uuid-b:org-b>login:uuid-c:org-c",
		"login:uuid-c:org-c>login:uuid-b:org-b",
	} {
		if movesAfterCapture[wantKey] != true {
			t.Fatalf("missing expected pair %q after CaptureLive B: %v", wantKey, movesAfterCapture)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(cp.GlobalConfig)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %04o", cp.GlobalConfig, info.Mode().Perm())
		}
	}

	// 4. Idempotency check: SyncApprovedAccountMoves performs zero writes when already up to date.
	writes := 0
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		writes++
		return store.WriteFileAtomic(path, data, perm)
	}
	if err := te.prov.SyncApprovedAccountMoves(ctx); err != nil {
		t.Fatalf("SyncApprovedAccountMoves: %v", err)
	}
	if writes != 0 {
		t.Fatalf("expected 0 writes on idempotent SyncApprovedAccountMoves, got %d", writes)
	}

	// Also verify no-op Switch (already on B) performs zero writes when approvedAccountMoves is current.
	noopRes, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || noopRes.Switched {
		t.Fatalf("no-op switch B: res=%+v err=%v", noopRes, err)
	}
	if writes != 0 {
		t.Fatalf("expected 0 writes on no-op switch when approvedAccountMoves is already current, got %d", writes)
	}
	te.prov.writeFileAtomic = store.WriteFileAtomic

	// 5. Dry-run switch B -> A after stripping approvedAccountMoves must NOT mutate ~/.claude.json.
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
		},
		"projects": map[string]any{"/work/app": true},
	})
	dryRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{DryRun: true})
	if err != nil || !dryRes.Switched {
		t.Fatalf("dry-run switch B->A: res=%+v err=%v", dryRes, err)
	}
	if moves := readApprovedMoves(t, cp.GlobalConfig); moves != nil {
		t.Fatalf("dry-run switch must not mutate ~/.claude.json, got %v", moves)
	}

	// 6. Real switch B -> A populates approvedAccountMoves in the SAME single ~/.claude.json write
	//    while preserving unrelated keys and existing approvedAccountMoves entries.
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
		},
		"approvedAccountMoves": map[string]any{
			"login:ext-1:org-ext>login:ext-2:org-ext": true,
		},
		"projects":   map[string]any{"/work/app": true},
		"mcpServers": map[string]any{"srv": map[string]any{"command": "npx"}},
	})
	var cfgWrites int
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			cfgWrites++
		}
		return store.WriteFileAtomic(path, data, perm)
	}
	swRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	te.prov.writeFileAtomic = store.WriteFileAtomic
	if err != nil || !swRes.Switched {
		t.Fatalf("switch B->A: res=%+v err=%v", swRes, err)
	}
	if cfgWrites != 1 {
		t.Fatalf("expected exactly 1 atomic write to ~/.claude.json during switch, got %d", cfgWrites)
	}
	cfgAfterSwitch := te.readJSONMap(t, cp.GlobalConfig)
	if cfgAfterSwitch["projects"] == nil || cfgAfterSwitch["mcpServers"] == nil {
		t.Fatalf("unrelated keys lost during switch: %v", cfgAfterSwitch)
	}
	movesAfterSwitch := readApprovedMoves(t, cp.GlobalConfig)
	for _, wantKey := range []string{
		"login:uuid-a:org-a>login:uuid-b:org-b",
		"login:uuid-b:org-b>login:uuid-a:org-a",
		"login:ext-1:org-ext>login:ext-2:org-ext",
	} {
		if movesAfterSwitch[wantKey] != true {
			t.Fatalf("missing expected move %q after switch: %v", wantKey, movesAfterSwitch)
		}
	}

	// 7. No-op switch repairs missing approvedAccountMoves once, then stays a zero-write no-op.
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"organizationUuid": "org-a",
			"emailAddress":     "a@example.com",
		},
		"projects": map[string]any{"/work/app": true},
	})
	noopRepairRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || noopRepairRes.Switched {
		t.Fatalf("no-op repair switch A: res=%+v err=%v", noopRepairRes, err)
	}
	movesRepaired := readApprovedMoves(t, cp.GlobalConfig)
	if movesRepaired["login:uuid-a:org-a>login:uuid-b:org-b"] != true || movesRepaired["login:uuid-b:org-b>login:uuid-a:org-a"] != true {
		t.Fatalf("no-op switch did not repair missing approvedAccountMoves: %v", movesRepaired)
	}

	// 8. Isolated Login adds a 3rd complete account D without --activate -> immediately updates ~/.claude.json
	//    with all 3*2 = 6 directed pairs (A, B, D)!
	if runtime.GOOS != "windows" {
		binDir := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeClaude := filepath.Join(binDir, "claude")
		script := `#!/bin/sh
set -e
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  cat > "$CLAUDE_CONFIG_DIR/.credentials.json" <<'JSON'
{"claudeAiOauth":{"accessToken":"sk-ant-oat01-D","refreshToken":"sk-ant-ort01-D","accountUuid":"uuid-d","organizationUuid":"org-d","emailAddress":"d@example.com","subscriptionType":"max","scopes":["user:profile","user:inference"]}}
JSON
  cat > "$CLAUDE_CONFIG_DIR/.claude.json" <<'JSON'
{"oauthAccount":{"accountUuid":"uuid-d","emailAddress":"d@example.com","organizationUuid":"org-d","organizationName":"Org D"}}
JSON
  exit 0
fi
exit 0
`
		if err := os.WriteFile(fakeClaude, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		te.prov.claudeBin = fakeClaude

		recD, err := te.prov.Login(ctx, provider.LoginOptions{Alias: "acct-d", Activate: false})
		if err != nil {
			t.Fatalf("Login D: %v", err)
		}
		movesAfterLogin := readApprovedMoves(t, cp.GlobalConfig)
		if len(movesAfterLogin) != 6 {
			t.Fatalf("expected 6 directed pairs (A, B, D) after Login D, got %d: %v", len(movesAfterLogin), movesAfterLogin)
		}
		for _, wantKey := range []string{
			"login:uuid-a:org-a>login:uuid-d:org-d",
			"login:uuid-d:org-d>login:uuid-a:org-a",
			"login:uuid-b:org-b>login:uuid-d:org-d",
			"login:uuid-d:org-d>login:uuid-b:org-b",
		} {
			if movesAfterLogin[wantKey] != true {
				t.Fatalf("missing expected pair %q after Login D: %v", wantKey, movesAfterLogin)
			}
		}

		// 9. RunIsolated seeds approvedAccountMoves inside the isolated session's .claude.json as well.
		if code, err := te.prov.RunIsolated(ctx, recD, []string{"--version"}, true); err != nil || code != 0 {
			t.Fatalf("RunIsolated D: code=%d err=%v", code, err)
		}
		sessMoves := readApprovedMoves(t, filepath.Join(te.prov.sessionDirFor(recD.ID), ".claude.json"))
		if len(sessMoves) != 6 || sessMoves["login:uuid-a:org-a>login:uuid-d:org-d"] != true {
			t.Fatalf("expected isolated session .claude.json to contain 6 approved moves, got %v", sessMoves)
		}
	}
}

func TestSwitchFromUnmanagedLiveAccountApprovesMove(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// Capture only Account A into subhop.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A", "sk-ant-ort01-A", "uuid-a", "org-a", "a@example.com", "max", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"organizationUuid": "org-a",
			"emailAddress":     "a@example.com",
		},
	})
	recA, err := te.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an unmanaged live account U currently logged into Claude Code.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-U", "sk-ant-ort01-U", "uuid-unmanaged", "org-unmanaged", "u@example.com", "pro", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-unmanaged",
			"organizationUuid": "org-unmanaged",
			"emailAddress":     "u@example.com",
		},
	})

	// Switch from unmanaged U -> saved A: must approve both U->A and A->U!
	res, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !res.Switched {
		t.Fatalf("switch unmanaged->A: res=%+v err=%v", res, err)
	}
	moves := readApprovedMoves(t, cp.GlobalConfig)
	if moves["login:uuid-unmanaged:org-unmanaged>login:uuid-a:org-a"] != true ||
		moves["login:uuid-a:org-a>login:uuid-unmanaged:org-unmanaged"] != true {
		t.Fatalf("expected bidirectional approval between unmanaged U and saved A, got %v", moves)
	}
}

func TestSyncApprovedAccountMovesRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	ctx := context.Background()
	te := newTestEnv(t)
	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// Seed two accounts in vault without touching GlobalConfig yet.
	for _, item := range []struct {
		alias, sub, org, email, at, rt string
	}{
		{"a", "uuid-a", "org-a", "a@example.com", "sk-ant-oat01-A", "sk-ant-ort01-A"},
		{"b", "uuid-b", "org-b", "b@example.com", "sk-ant-oat01-B", "sk-ant-ort01-B"},
	} {
		te.writeLiveCreds(t, map[string]any{
			"claudeAiOauth": makeOAuthMap(item.at, item.rt, item.sub, item.org, item.email, "max", exp, 0, []string{"user:profile"}),
		})
		if _, err := te.prov.CaptureLive(ctx, item.alias); err != nil {
			t.Fatal(err)
		}
	}

	// Replace ~/.claude.json with a symlink -> SyncApprovedAccountMoves MUST refuse.
	_ = os.Remove(cp.GlobalConfig)
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, cp.GlobalConfig); err != nil {
		t.Fatal(err)
	}
	if err := te.prov.SyncApprovedAccountMoves(ctx); err == nil {
		t.Fatal("expected SyncApprovedAccountMoves to reject symlinked global config")
	}
}

func TestClaudeAutoApproveMovesDisabledBySettingAndEnv(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	te.prov.settings.ClaudeAutoApproveMoves = false
	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// Also verify env override disables via New(..., DefaultSettings()).
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "0")
	envProv := New(te.paths, te.vault, config.DefaultSettings())
	if envProv.autoApproveMovesEnabled() {
		t.Fatal("expected SUBHOP_CLAUDE_AUTO_APPROVE_MOVES=0 to disable auto-approve on New")
	}
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	// Track any writes to ~/.claude.json during CaptureLive / SyncLocalConfig.
	cfgWrites := 0
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			cfgWrites++
		}
		return store.WriteFileAtomic(path, data, perm)
	}

	// 1. CaptureLive A & B with existing unrelated approvedAccountMoves entry:
	//    neither capture may touch ~/.claude.json or add pairs.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A", "sk-ant-ort01-A", "uuid-a", "org-a", "a@example.com", "max", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"organizationUuid": "org-a",
			"emailAddress":     "a@example.com",
		},
		"approvedAccountMoves": map[string]any{
			"login:preexisting:org-p1>login:preexisting:org-p2": true,
		},
		"projects":   map[string]any{"/repo": true},
		"mcpServers": map[string]any{"srv": map[string]any{"command": "node"}},
	})
	recA, err := te.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B", "sk-ant-ort01-B", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
		},
		"approvedAccountMoves": map[string]any{
			"login:preexisting:org-p1>login:preexisting:org-p2": true,
		},
		"projects":   map[string]any{"/repo": true},
		"mcpServers": map[string]any{"srv": map[string]any{"command": "node"}},
	})
	recB, err := te.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}
	if cfgWrites != 0 {
		t.Fatalf("expected 0 writes to ~/.claude.json on CaptureLive when disabled, got %d", cfgWrites)
	}

	// 2. SyncLocalConfig / SyncApprovedAccountMoves must be a zero-write no-op.
	if err := te.prov.SyncLocalConfig(ctx); err != nil {
		t.Fatalf("SyncLocalConfig when disabled: %v", err)
	}
	if cfgWrites != 0 {
		t.Fatalf("expected 0 writes to ~/.claude.json on SyncLocalConfig when disabled, got %d", cfgWrites)
	}

	// 3. Switch B -> A writes ONLY oauthAccount and preserves pre-existing approvedAccountMoves
	//    untouched without adding uuid-a/uuid-b pairs.
	te.prov.writeFileAtomic = store.WriteFileAtomic
	res, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !res.Switched {
		t.Fatalf("Switch B->A when disabled: res=%+v err=%v", res, err)
	}
	movesAfterSwitch := readApprovedMoves(t, cp.GlobalConfig)
	if len(movesAfterSwitch) != 1 || movesAfterSwitch["login:preexisting:org-p1>login:preexisting:org-p2"] != true {
		t.Fatalf("expected only pre-existing approvedAccountMoves preserved when disabled, got %v", movesAfterSwitch)
	}

	// 4. Login and RunIsolated do not inject approvedAccountMoves when disabled.
	if runtime.GOOS != "windows" {
		binDir := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeClaude := filepath.Join(binDir, "claude")
		script := `#!/bin/sh
set -e
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  cat > "$CLAUDE_CONFIG_DIR/.credentials.json" <<'JSON'
{"claudeAiOauth":{"accessToken":"sk-ant-oat01-C","refreshToken":"sk-ant-ort01-C","accountUuid":"uuid-c","organizationUuid":"org-c","emailAddress":"c@example.com","subscriptionType":"max","scopes":["user:profile","user:inference"]}}
JSON
  cat > "$CLAUDE_CONFIG_DIR/.claude.json" <<'JSON'
{"oauthAccount":{"accountUuid":"uuid-c","emailAddress":"c@example.com","organizationUuid":"org-c","organizationName":"Org C"}}
JSON
  exit 0
fi
exit 0
`
		if err := os.WriteFile(fakeClaude, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		te.prov.claudeBin = fakeClaude

		recC, err := te.prov.Login(ctx, provider.LoginOptions{Alias: "acct-c", Activate: false})
		if err != nil {
			t.Fatalf("Login C when disabled: %v", err)
		}
		movesAfterLogin := readApprovedMoves(t, cp.GlobalConfig)
		if len(movesAfterLogin) != 1 || movesAfterLogin["login:preexisting:org-p1>login:preexisting:org-p2"] != true {
			t.Fatalf("Login must not add approvedAccountMoves when disabled, got %v", movesAfterLogin)
		}

		if code, err := te.prov.RunIsolated(ctx, recC, []string{"--version"}, true); err != nil || code != 0 {
			t.Fatalf("RunIsolated C when disabled: code=%d err=%v", code, err)
		}
		sessCfg := te.readJSONMap(t, filepath.Join(te.prov.sessionDirFor(recC.ID), ".claude.json"))
		if _, hasMoves := sessCfg["approvedAccountMoves"]; hasMoves {
			t.Fatalf("RunIsolated must not inject approvedAccountMoves when disabled, got %v", sessCfg["approvedAccountMoves"])
		}
		if _, hasMCP := sessCfg["mcpServers"]; !hasMCP {
			t.Fatal("RunIsolated must still mirror mcpServers when approvedAccountMoves is disabled")
		}
	}
	_ = recB
}

func TestApprovedAccountMovesHardening(t *testing.T) {
	// 1. JSON null document must return an error cleanly (never panic on nil map write).
	ids := []accountMoveIdentity{
		{AccountUUID: "u1", OrganizationUUID: "o1"},
		{AccountUUID: "u2", OrganizationUUID: "o2"},
	}
	if _, err := mergeGlobalConfigPayload([]byte("null"), json.RawMessage(`{"accountUuid":"u1"}`)); err == nil {
		t.Fatal("expected error merging oauthAccount into JSON null global config")
	}
	if _, err := mergeGlobalConfigPayloadWithApprovedMoves([]byte("null"), json.RawMessage(`{"accountUuid":"u1"}`), ids); err == nil {
		t.Fatal("expected error merging approvedAccountMoves into JSON null global config")
	}
	if _, _, err := mergeApprovedAccountMovesPayload([]byte("null"), ids); err == nil {
		t.Fatal("expected error syncing approvedAccountMoves into JSON null global config")
	}

	// 2. Malformed JSON leaves ~/.claude.json untouched and returns an error.
	ctx := context.Background()
	te := newTestEnv(t)
	cp := te.prov.claudePaths()
	corrupt := []byte(`{"oauthAccount": {broken`)
	if err := os.WriteFile(cp.GlobalConfig, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	err := te.prov.syncApprovedAccountMovesLocked(cp, nil, nil, nil)
	if err == nil {
		t.Fatal("expected error on malformed ~/.claude.json")
	}
	gotCorrupt, rerr := os.ReadFile(cp.GlobalConfig)
	if rerr != nil || string(gotCorrupt) != string(corrupt) {
		t.Fatalf("malformed ~/.claude.json was modified: got %q err=%v", string(gotCorrupt), rerr)
	}

	// 3. lockLost callback short-circuits sync with lock.ErrLockLost and zero writes.
	te.writeLiveConfig(t, map[string]any{
		"knownAccounts": map[string]any{
			"u1": map[string]any{"organizations": map[string]any{"o1": "Org1"}},
			"u2": map[string]any{"organizations": map[string]any{"o2": "Org2"}},
		},
	})
	writes := 0
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		writes++
		return store.WriteFileAtomic(path, data, perm)
	}
	if serr := te.prov.syncApprovedAccountMovesLocked(cp, nil, nil, func() bool { return true }); !errors.Is(serr, lock.ErrLockLost) {
		t.Fatalf("expected ErrLockLost when lockLost=true, got %v", serr)
	}
	if writes != 0 {
		t.Fatalf("expected 0 writes on lost lock, got %d", writes)
	}

	// 4. Sync advances mtime strictly when writing ~/.claude.json.
	te.prov.writeFileAtomic = store.WriteFileAtomic
	prevMtime := store.FileMtimeMilli(cp.GlobalConfig)
	if serr := te.prov.syncApprovedAccountMovesLocked(cp, nil, nil, func() bool { return false }); serr != nil {
		t.Fatalf("syncApprovedAccountMovesLocked: %v", serr)
	}
	if afterMtime := store.FileMtimeMilli(cp.GlobalConfig); afterMtime <= prevMtime {
		t.Fatalf("expected strictly advancing mtime on sync (%d <= %d)", afterMtime, prevMtime)
	}

	// 5. Dynamic config.json opt-out is honored by an already-constructed Provider (auto run daemon).
	te.writeLiveConfig(t, map[string]any{
		"knownAccounts": map[string]any{
			"u3": map[string]any{"organizations": map[string]any{"o3": "Org3"}},
			"u4": map[string]any{"organizations": map[string]any{"o4": "Org4"}},
		},
	})
	disabled := config.DefaultSettings()
	disabled.ClaudeAutoApproveMoves = false
	if err := config.SaveSettings(te.paths.ConfigFile, disabled); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if te.prov.autoApproveMovesEnabled() {
		t.Fatal("expected existing Provider to honor persisted claude_auto_approve_moves=false")
	}
	if serr := te.prov.SyncApprovedAccountMoves(ctx); serr != nil {
		t.Fatalf("SyncApprovedAccountMoves with persisted false: %v", serr)
	}
	if moves := readApprovedMoves(t, cp.GlobalConfig); moves != nil {
		t.Fatalf("expected no approvedAccountMoves written after live opt-out, got %v", moves)
	}

	// 6. Payload size cap prevents bloating ~/.claude.json past maxCredFileBytes (4 MiB).
	many := make([]accountMoveIdentity, 0, 165)
	for i := 0; i < 165; i++ {
		many = append(many, accountMoveIdentity{
			AccountUUID:      fmt.Sprintf("aaaaaaaa-aaaa-aaaa-aaaa-%012d", i),
			OrganizationUUID: fmt.Sprintf("bbbbbbbb-bbbb-bbbb-bbbb-%012d", i),
		})
	}
	if _, _, merr := mergeApprovedAccountMovesPayload([]byte(`{}`), many); merr == nil {
		t.Fatal("expected mergeApprovedAccountMovesPayload to reject >4 MiB output")
	}
	fallbackOut, ferr := mergeGlobalConfigPayloadWithApprovedMoves(
		[]byte(`{"projects":{"/repo":true}}`),
		json.RawMessage(`{"accountUuid":"u1","organizationUuid":"o1"}`),
		many,
	)
	if ferr != nil {
		t.Fatalf("mergeGlobalConfigPayloadWithApprovedMoves fallback failed: %v", ferr)
	}
	if int64(len(fallbackOut)) > maxCredFileBytes {
		t.Fatalf("fallback output exceeded maxCredFileBytes: %d > %d", len(fallbackOut), maxCredFileBytes)
	}
	var parsedFallback map[string]any
	if err := json.Unmarshal(fallbackOut, &parsedFallback); err != nil {
		t.Fatalf("unmarshal fallback: %v", err)
	}
	if _, hasMoves := parsedFallback["approvedAccountMoves"]; hasMoves {
		t.Fatal("expected fallback switch payload to omit oversized approvedAccountMoves")
	}
	if _, hasAcct := parsedFallback["oauthAccount"]; !hasAcct {
		t.Fatal("expected fallback switch payload to still update oauthAccount")
	}
}
