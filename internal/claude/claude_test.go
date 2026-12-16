package claude

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

type mockKeychain struct {
	mu        sync.Mutex
	available bool
	items     map[string][]byte
	readErr   error
	writeErr  error
	writeFail int // fail on Nth write if > 0
	writes    int
}

func newMockKeychain(avail bool) *mockKeychain {
	return &mockKeychain{
		available: avail,
		items:     make(map[string][]byte),
	}
}

func (m *mockKeychain) Available() bool { return m.available }

func (m *mockKeychain) key(service, account string) string {
	return service + "\x00" + account
}

func (m *mockKeychain) Read(_ context.Context, service, account string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, false, m.readErr
	}
	v, ok := m.items[m.key(service, account)]
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, true, nil
}

func (m *mockKeychain) Write(_ context.Context, service, account string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	if m.writeErr != nil && (m.writeFail == 0 || m.writes == m.writeFail) {
		return m.writeErr
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.items[m.key(service, account)] = cp
	return nil
}

func (m *mockKeychain) Delete(_ context.Context, service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, m.key(service, account))
	return nil
}

type testEnv struct {
	home     string
	dataDir  string
	paths    config.Paths
	vault    *store.Vault
	prov     *Provider
	envMap   map[string]string
	now      time.Time
	keychain *mockKeychain
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	te := &testEnv{
		home:    home,
		dataDir: dataDir,
		paths:   paths,
		vault:   vault,
		envMap: map[string]string{
			"HOME": home,
			"USER": "tester",
			"PATH": os.Getenv("PATH"),
		},
		now:      time.Now().UTC().Truncate(time.Second),
		keychain: newMockKeychain(false),
	}

	p := New(paths, vault, settings)
	p.keychain = te.keychain
	p.envLookup = func(k string) (string, bool) {
		v, ok := te.envMap[k]
		return v, ok
	}
	p.envList = func() []string {
		out := make([]string, 0, len(te.envMap))
		for k, v := range te.envMap {
			out = append(out, k+"="+v)
		}
		return out
	}
	p.now = func() time.Time { return te.now }
	p.lockTimeout = 2 * time.Second
	p.apiKeyHelperSettle = 0
	p.stdin = strings.NewReader("")
	p.stdout = io.Discard
	p.stderr = io.Discard
	te.prov = p
	return te
}

func (te *testEnv) writeLiveCreds(t *testing.T, doc map[string]any) {
	t.Helper()
	cp := te.prov.claudePaths()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal creds: %v", err)
	}
	if err := store.WriteFileAtomic(cp.CredentialsFile, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
}

func (te *testEnv) writeLiveConfig(t *testing.T, doc map[string]any) {
	t.Helper()
	cp := te.prov.claudePaths()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	if err := store.WriteFileAtomic(cp.GlobalConfig, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
}

func (te *testEnv) readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return m
}

func makeOAuthMap(access, refresh, uuid, orgID, email, subType string, expMs, refExpMs int64, scopes []string) map[string]any {
	m := map[string]any{
		"accessToken":  access,
		"refreshToken": refresh,
	}
	if uuid != "" {
		m["accountUuid"] = uuid
	}
	if orgID != "" {
		m["organizationUuid"] = orgID
	}
	if email != "" {
		m["emailAddress"] = email
	}
	if subType != "" {
		m["subscriptionType"] = subType
	}
	if expMs > 0 {
		m["expiresAt"] = expMs
	}
	if refExpMs > 0 {
		m["refreshTokenExpiresAt"] = refExpMs
	}
	if len(scopes) > 0 {
		m["scopes"] = scopes
	}
	return m
}

func TestResolveClaudePaths(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Default resolution.
	cp := ResolveClaudePaths(home, func(k string) (string, bool) {
		if k == "USER" {
			return "alice", true
		}
		return "", false
	})
	if cp.ConfigHome != filepath.Join(home, ".claude") {
		t.Fatalf("ConfigHome = %q", cp.ConfigHome)
	}
	if cp.CredentialsFile != filepath.Join(home, ".claude", ".credentials.json") {
		t.Fatalf("CredentialsFile = %q", cp.CredentialsFile)
	}
	if cp.GlobalConfig != filepath.Join(home, ".claude.json") {
		t.Fatalf("GlobalConfig = %q", cp.GlobalConfig)
	}
	if cp.KeychainService != "Claude Code-credentials" {
		t.Fatalf("KeychainService = %q", cp.KeychainService)
	}

	// CLAUDE_CONFIG_DIR set, CLAUDE_SECURESTORAGE_CONFIG_DIR defined-but-empty -> ~/.claude!
	customDir := filepath.Join(root, "custom-claude")
	cp2 := ResolveClaudePaths(home, func(k string) (string, bool) {
		switch k {
		case "CLAUDE_CONFIG_DIR":
			return customDir, true
		case "CLAUDE_SECURESTORAGE_CONFIG_DIR":
			return "", true
		}
		return "", false
	})
	if cp2.ConfigHome != customDir {
		t.Fatalf("expected custom ConfigHome, got %q", cp2.ConfigHome)
	}
	if cp2.SecureDir != filepath.Join(home, ".claude") {
		t.Fatalf("defined-but-empty CLAUDE_SECURESTORAGE_CONFIG_DIR must resolve to ~/.claude, got %q", cp2.SecureDir)
	}
	if cp2.GlobalConfig != filepath.Join(customDir, ".claude.json") {
		t.Fatalf("GlobalConfig = %q", cp2.GlobalConfig)
	}
	if !strings.HasPrefix(cp2.KeychainService, "Claude Code-credentials-") || len(cp2.KeychainService) != len("Claude Code-credentials-")+8 {
		t.Fatalf("unexpected hashed keychain service: %q", cp2.KeychainService)
	}

	// CLAUDE_SECURESTORAGE_CONFIG_DIR non-empty with tilde expansion.
	cp3 := ResolveClaudePaths(home, func(k string) (string, bool) {
		if k == "CLAUDE_SECURESTORAGE_CONFIG_DIR" {
			return "~/sec-store", true
		}
		return "", false
	})
	if cp3.SecureDir != filepath.Join(home, "sec-store") {
		t.Fatalf("SecureDir = %q", cp3.SecureDir)
	}

	// Legacy .config.json non-empty takes precedence over .claude.json.
	legacy := filepath.Join(home, ".claude", ".config.json")
	if err := os.WriteFile(legacy, []byte(`{"oauthAccount":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cp4 := ResolveClaudePaths(home, func(string) (string, bool) { return "", false })
	if cp4.GlobalConfig != legacy {
		t.Fatalf("expected legacy .config.json %q, got %q", legacy, cp4.GlobalConfig)
	}
}

func TestKeychainHelpers(t *testing.T) {
	payload := []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-TEST_SECRET_123456"}}`)
	script := buildSecurityInteractiveWrite("Claude Code-credentials", "alice", payload)
	if !strings.Contains(script, "add-generic-password -U -s \"Claude Code-credentials\" -a \"alice\" -X ") {
		t.Fatalf("unexpected interactive script: %q", script)
	}
	if strings.Contains(script, "sk-ant-oat01-TEST_SECRET_123456") {
		t.Fatal("raw token should be hex-encoded in -X payload")
	}

	// Decode raw JSON.
	gotRaw := decodeKeychainOutput(payload)
	if !bytes.Equal(gotRaw, payload) {
		t.Fatalf("decode raw failed: %q", gotRaw)
	}
	// Decode hex-encoded JSON.
	gotHex := decodeKeychainOutput([]byte(hex.EncodeToString(payload) + "\n"))
	if !bytes.Equal(gotHex, payload) {
		t.Fatalf("decode hex failed: %q", gotHex)
	}
	if decodeKeychainOutput([]byte("  \n")) != nil {
		t.Fatal("expected nil for blank keychain output")
	}
}

func TestAdoptAndSwitchPreservingMCPAndExtraConfigKeys(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	exp := te.now.Add(2 * time.Hour).UnixMilli()
	refExp := te.now.Add(30 * 24 * time.Hour).UnixMilli()

	// Seed Account A live with mcpOAuth + rich .claude.json extra keys.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-TOKEN_A_ACCESS", "sk-ant-ort01-TOKEN_A_REFRESH", "uuid-a", "org-a", "alice@example.com", "max", exp, refExp, []string{"user:profile", "user:inference"}),
		"mcpOAuth": map[string]any{
			"github-mcp": map[string]any{"accessToken": "mcp-secret-keep-me"},
		},
		"customCredKey": "preserve-cred-sibling",
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"emailAddress":     "alice@example.com",
			"organizationUuid": "org-a",
			"organizationName": "Acme A",
		},
		"projects":           map[string]any{"/work/app": map[string]any{"allowedTools": []string{"Bash"}}},
		"mcpServers":         map[string]any{"srv1": map[string]any{"command": "node"}},
		"cachedFeatureFlags": map[string]any{"fast_mode": true},
		"tipsHistory":        map[string]any{"tip1": 3},
		"groveConfigCache":   map[string]any{"v": 42},
	})

	recA, err := te.prov.CaptureLive(ctx, "work")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}
	if recA.Alias != "work" || recA.Email != "alice@example.com" || recA.Subject != "uuid-a" {
		t.Fatalf("unexpected recA: %+v", recA)
	}

	// InspectLive matches A and contains NO raw secret bytes.
	reg, err := te.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	liveID, err := te.prov.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatal(err)
	}
	if !liveID.Found || liveID.MatchedID != recA.ID || liveID.Wiped {
		t.Fatalf("unexpected liveID: %+v", liveID)
	}
	liveJSON, _ := json.Marshal(liveID)
	if strings.Contains(string(liveJSON), "TOKEN_A_ACCESS") || strings.Contains(string(liveJSON), "TOKEN_A_REFRESH") {
		t.Fatalf("LiveIdentity leaked secret: %s", liveJSON)
	}

	// Now seed Account B live and capture B.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-TOKEN_B_ACCESS", "sk-ant-ort01-TOKEN_B_REFRESH", "uuid-b", "org-b", "bob@example.com", "pro", exp, refExp, []string{"user:profile", "user:inference"}),
		"mcpOAuth": map[string]any{
			"github-mcp": map[string]any{"accessToken": "mcp-secret-keep-me"},
		},
		"customCredKey": "preserve-cred-sibling",
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"emailAddress":     "bob@example.com",
			"organizationUuid": "org-b",
			"organizationName": "Beta B",
		},
		"projects":           map[string]any{"/work/app": map[string]any{"allowedTools": []string{"Bash"}}},
		"mcpServers":         map[string]any{"srv1": map[string]any{"command": "node"}},
		"cachedFeatureFlags": map[string]any{"fast_mode": true},
		"tipsHistory":        map[string]any{"tip1": 3},
		"groveConfigCache":   map[string]any{"v": 42},
	})
	recB, err := te.prov.CaptureLive(ctx, "personal")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	// Idempotent no-op when already on B.
	noopRes, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("idempotent switch B: %v", err)
	}
	if noopRes.Switched {
		t.Fatal("expected Switched=false for already active account")
	}

	// DryRun B -> A must not mutate files.
	dryRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{DryRun: true})
	if err != nil || !dryRes.Switched {
		t.Fatalf("dry-run switch failed: %+v %v", dryRes, err)
	}
	cp := te.prov.claudePaths()
	stillB := te.readJSONMap(t, cp.CredentialsFile)
	if stillB["claudeAiOauth"].(map[string]any)["accountUuid"] != "uuid-b" {
		t.Fatal("dry-run modified live credentials")
	}

	// Real switch B -> A.
	resA, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("switch B -> A: %v", err)
	}
	if !resA.Switched || resA.FromID != recB.ID || resA.ToID != recA.ID {
		t.Fatalf("unexpected switch result: %+v", resA)
	}

	// Verify mcpOAuth, customCredKey, and ALL .claude.json extra keys survived.
	credAfterA := te.readJSONMap(t, cp.CredentialsFile)
	if credAfterA["claudeAiOauth"].(map[string]any)["accessToken"] != "sk-ant-oat01-TOKEN_A_ACCESS" {
		t.Fatalf("expected A accessToken after switch, got %v", credAfterA["claudeAiOauth"])
	}
	if credAfterA["mcpOAuth"].(map[string]any)["github-mcp"].(map[string]any)["accessToken"] != "mcp-secret-keep-me" {
		t.Fatal("mcpOAuth was lost during switch")
	}
	if credAfterA["customCredKey"] != "preserve-cred-sibling" {
		t.Fatal("customCredKey was lost during switch")
	}

	cfgAfterA := te.readJSONMap(t, cp.GlobalConfig)
	if cfgAfterA["oauthAccount"].(map[string]any)["emailAddress"] != "alice@example.com" {
		t.Fatalf("expected A oauthAccount, got %v", cfgAfterA["oauthAccount"])
	}
	for _, key := range []string{"projects", "mcpServers", "cachedFeatureFlags", "tipsHistory", "groveConfigCache"} {
		if _, ok := cfgAfterA[key]; !ok {
			t.Fatalf(".claude.json key %q was lost during switch", key)
		}
	}

	// Switch back A -> B and verify RebuildAccountFromSnapshot works too.
	resB, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || !resB.Switched {
		t.Fatalf("switch A -> B: %+v %v", resB, err)
	}
	rawSnapA, err := te.vault.ReadSnapshot(ProviderName, recA.ID)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := te.prov.RebuildAccountFromSnapshot(recA.ID, rawSnapA)
	if err != nil {
		t.Fatalf("RebuildAccountFromSnapshot: %v", err)
	}
	if rebuilt.ID != recA.ID || rebuilt.Email != "alice@example.com" || rebuilt.Subject != "uuid-a" {
		t.Fatalf("unexpected rebuilt account: %+v", rebuilt)
	}
}

func TestKeychainSyncAndDriftDetection(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	te.keychain.available = true

	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	docA, _ := json.Marshal(map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-KC_A", "sk-ant-ort01-KC_A_REF", "uuid-kc-a", "org-1", "a@example.com", "max", exp, 0, nil),
		"mcpOAuth":      map[string]any{"svc": "keep-kc"},
	})
	docB, _ := json.Marshal(map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-KC_B", "sk-ant-ort01-KC_B_REF", "uuid-kc-b", "org-2", "b@example.com", "pro", exp, 0, nil),
		"mcpOAuth":      map[string]any{"svc": "keep-file"},
	})

	// Seed Keychain with A and file with A, capture A.
	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, docA)
	_ = store.WriteFileAtomic(cp.CredentialsFile, docA, 0o600)
	recA, err := te.prov.CaptureLive(ctx, "kc-a")
	if err != nil {
		t.Fatalf("capture A: %v", err)
	}

	// Seed Keychain with B, file still has A -> InspectLive must detect KeyringFileDrift!
	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, docB)
	liveID, err := te.prov.InspectLive(ctx, []store.AccountRecord{recA})
	if err != nil {
		t.Fatal(err)
	}
	if !liveID.KeyringFileDrift || liveID.Source != "both" {
		t.Fatalf("expected KeyringFileDrift=true source=both, got %+v", liveID)
	}

	// Capture B from Keychain, then switch back to A -> BOTH Keychain and file must sync to A and preserve mcpOAuth.
	recB, err := te.prov.CaptureLive(ctx, "kc-b")
	if err != nil {
		t.Fatalf("capture B: %v", err)
	}
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("switch to A: %v", err)
	}

	kcAfter, ok, err := te.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
	if err != nil || !ok {
		t.Fatalf("keychain read after switch: %v %v", ok, err)
	}
	kcOAuth, _, err := extractClaudeAiOAuth(kcAfter)
	if err != nil || kcOAuth.RefreshToken != "sk-ant-ort01-KC_A_REF" {
		t.Fatalf("keychain not switched to A: %+v", kcOAuth)
	}
	fileAfter := te.readJSONMap(t, cp.CredentialsFile)
	if fileAfter["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-KC_A_REF" {
		t.Fatalf("fallback file not synced with keychain: %v", fileAfter)
	}
	if fileAfter["mcpOAuth"].(map[string]any)["svc"] != "keep-kc" {
		t.Fatalf("file mcpOAuth lost: %v", fileAfter["mcpOAuth"])
	}
	// Drift should now be resolved.
	liveAfter, err := te.prov.InspectLive(ctx, []store.AccountRecord{recA, recB})
	if err != nil || liveAfter.KeyringFileDrift {
		t.Fatalf("expected drift cleared after switch, got %+v %v", liveAfter, err)
	}
}

func TestOutgoingWipedAndForeignTokenProtection(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// Capture A and B.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A_ORIG", "sk-ant-ort01-A_ORIG_REF", "uuid-a", "org-a", "a@example.com", "max", exp, 0, nil),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-a", "emailAddress": "a@example.com"},
	})
	recA, err := te.prov.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_ORIG", "sk-ant-ort01-B_ORIG_REF", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, nil),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-b", "emailAddress": "b@example.com"},
	})
	recB, err := te.prov.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}

	// Switch to A so A is active.
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatal(err)
	}

	// 1. Simulate Claude Code wiping live tokens after invalid_grant.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": map[string]any{"accessToken": "", "refreshToken": ""},
	})
	res, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("switch from wiped A -> B: %v", err)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "wiped") {
		t.Fatalf("expected wiped warning, got %v", res.Warnings)
	}
	// Verify A's vault snapshot still has its original valid tokens (NOT overwritten by wiped tokens!).
	snapA, err := te.prov.readSnapshot(recA.ID)
	if err != nil {
		t.Fatal(err)
	}
	oauthA, _ := snapA.ParseOAuth()
	if oauthA.RefreshToken != "sk-ant-ort01-A_ORIG_REF" {
		t.Fatalf("outgoing slot A was poisoned by wiped tokens: %+v", oauthA)
	}

	// 2. Simulate external foreign login overwriting live .credentials.json while B is active.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-FOREIGN_ACC", "sk-ant-ort01-FOREIGN_REF", "uuid-foreign", "org-f", "stranger@example.com", "max", exp, 0, nil),
	})
	res2, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("switch with foreign live creds -> A: %v", err)
	}
	if !strings.Contains(strings.Join(res2.Warnings, " "), "foreign") {
		t.Fatalf("expected foreign quarantine warning, got %v", res2.Warnings)
	}
	// Verify B's vault snapshot was NOT overwritten by foreign tokens.
	snapB, err := te.prov.readSnapshot(recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	oauthB, _ := snapB.ParseOAuth()
	if oauthB.RefreshToken != "sk-ant-ort01-B_ORIG_REF" {
		t.Fatalf("outgoing slot B was poisoned by foreign tokens: %+v", oauthB)
	}
	// Verify foreign backup exists in backups/.
	backups, err := te.vault.ListBackups(ProviderName)
	if err != nil {
		t.Fatal(err)
	}
	foundForeign := false
	for _, b := range backups {
		if strings.Contains(b, "foreign-claude-") {
			foundForeign = true
			break
		}
	}
	if !foundForeign {
		t.Fatalf("expected foreign-claude-* backup in %v", backups)
	}

	// 3. Fingerprint-bound pre-lock profile proof: valid when hash matches, discarded when bytes drift!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/oauth/profile" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account":      map[string]any{"uuid": "uuid-a", "email": "a@example.com"},
				"organization": map[string]any{"uuid": "org-a", "name": "Acme A"},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	te.prov.profileURL = srv.URL + "/api/oauth/profile"

	// Rotate A's live token WITHOUT embedded accountUuid so profile proof is used.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A_ROTATED", "sk-ant-ort01-A_ROTATED_REF", "", "", "", "max", exp, 0, nil),
	})
	if _, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("switch after rotated A -> B: %v", err)
	}
	snapA2, _ := te.prov.readSnapshot(recA.ID)
	oauthA2, _ := snapA2.ParseOAuth()
	if oauthA2.RefreshToken != "sk-ant-ort01-A_ROTATED_REF" || snapA2.Generation < 2 {
		t.Fatalf("expected rotated A captured via fingerprint-bound profile proof, got gen=%d rt=%q", snapA2.Generation, oauthA2.RefreshToken)
	}

	// Verify stale pre-lock proof is discarded when RawCredHash mismatches.
	liveDrifted := &LiveCredentials{
		Found:       true,
		RawCredHash: "new-hash-after-drift",
		Fingerprint: "new-fp",
		OAuth:       OAuthCredential{AccessToken: "sk-ant-oat01-DRIFT", RefreshToken: "sk-ant-ort01-DRIFT"},
	}
	staleProof := &ProfileProof{
		RawCredHash: "old-hash-before-lock",
		AccountUUID: "uuid-a",
		Email:       "a@example.com",
	}
	cls := ClassifyOutgoing(liveDrifted, &recA, snapA2, []store.AccountRecord{recA, recB}, staleProof)
	if cls.SafeToCapture() || cls.Class != ClassUnverified {
		t.Fatalf("expected stale pre-lock proof to be discarded (unverified), got %+v", cls)
	}
}

func TestRollbackOnWriteFailureAndGenerationReconciliation(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	// Capture A (gen 1) and B (gen 1).
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A_GEN1", "sk-ant-ort01-A_GEN1_REF", "uuid-a", "org-a", "a@example.com", "max", exp, 0, nil),
		"mcpOAuth":      map[string]any{"keep": "mcp-v1"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-a", "emailAddress": "a@example.com"},
		"projects":     map[string]any{"/repo": true},
	})
	recA, err := te.prov.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_GEN1", "sk-ant-ort01-B_GEN1_REF", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, nil),
		"mcpOAuth":      map[string]any{"keep": "mcp-v1"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-b", "emailAddress": "b@example.com"},
		"projects":     map[string]any{"/repo": true},
	})
	recB, err := te.prov.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatal(err)
	}

	cp := te.prov.claudePaths()

	// 1. Inject write failure on GlobalConfig AFTER CredentialsFile has already been overwritten with B.
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("injected disk full on global config")
		}
		return store.WriteFileAtomic(path, data, perm)
	}
	_, err = te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err == nil || !strings.Contains(err.Error(), "injected disk full") {
		t.Fatalf("expected injected write error, got %v", err)
	}
	te.prov.writeFileAtomic = store.WriteFileAtomic

	// Verify automatic rollback restored A's credentials and preserved mcpOAuth + projects.
	credAfterRB := te.readJSONMap(t, cp.CredentialsFile)
	if credAfterRB["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-A_GEN1_REF" {
		t.Fatalf("rollback failed to restore A credentials: %v", credAfterRB)
	}
	if credAfterRB["mcpOAuth"].(map[string]any)["keep"] != "mcp-v1" {
		t.Fatal("rollback lost mcpOAuth")
	}
	if pending, _ := te.vault.PendingJournal(); pending != nil {
		t.Fatalf("expected journal cleared after successful rollback, got %+v", pending)
	}

	// 2. Simulate crash mid-switch (journal phase=mutating, live overwritten with B, BackupGen=1),
	//    AND A's vault snapshot advanced to Gen 2 via background refresh!
	//    RecoverJournal MUST reconcile max(vaultGen=2, journalGen=1) and install Gen 2 (NEVER Gen 1!).
	bakPath, err := te.vault.SaveBackup("active", ProviderName, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-A_GEN1","refreshToken":"sk-ant-ort01-A_GEN1_REF","accountUuid":"uuid-a"}}`))
	if err != nil {
		t.Fatal(err)
	}
	// Advance A's vault snapshot to Generation 2.
	snapA, _ := te.prov.readSnapshot(recA.ID)
	snapA.Generation = 2
	snapA.ClaudeAiOAuth = json.RawMessage(`{"accessToken":"sk-ant-oat01-A_GEN2","refreshToken":"sk-ant-ort01-A_GEN2_REF","accountUuid":"uuid-a"}`)
	if err := te.prov.writeSnapshot(snapA); err != nil {
		t.Fatal(err)
	}
	// Write partially-mutated B live file + modified mcpOAuth that must survive recovery.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_GEN1", "sk-ant-ort01-B_GEN1_REF", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, nil),
		"mcpOAuth":      map[string]any{"keep": "mcp-v2-modified-after-crash"},
	})
	journal := store.JournalEntry{
		Provider:   ProviderName,
		StartedAt:  te.now,
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		BackupGen:  1,
		JournalGen: 1,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{
				Surface:                  surfaceCreds,
				Path:                     cp.CredentialsFile,
				Existed:                  true,
				BackupPath:               bakPath,
				BeforeFingerprint:        recA.Fingerprint,
				ExpectedAfterFingerprint: recB.Fingerprint,
			},
		},
	}
	if err := te.vault.BeginJournal(journal); err != nil {
		t.Fatal(err)
	}

	if err := te.prov.RecoverJournal(ctx, journal); err != nil {
		t.Fatalf("RecoverJournal: %v", err)
	}
	credRecovered := te.readJSONMap(t, cp.CredentialsFile)
	if credRecovered["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-A_GEN2_REF" {
		t.Fatalf("RecoverJournal regressed refresh generation! got %v", credRecovered["claudeAiOauth"])
	}
	if credRecovered["mcpOAuth"].(map[string]any)["keep"] != "mcp-v2-modified-after-crash" {
		t.Fatal("RecoverJournal clobbered live mcpOAuth")
	}
	if pending, _ := te.vault.PendingJournal(); pending != nil {
		t.Fatalf("expected journal cleared after recovery, got %+v", pending)
	}
}

func TestSingleUseRefreshIntentCrashAndQuarantine(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	var postCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := postCalls.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":             "sk-ant-oat01-NEW_ACC_1",
				"refresh_token":            "sk-ant-ort01-NEW_REF_1",
				"expires_in":               3600,
				"refresh_token_expires_in": 86400 * 30,
				"scope":                    "user:profile user:inference",
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"token already used"}`))
	}))
	defer srv.Close()
	te.prov.tokenURL = srv.URL

	// Seed expired token for Account A.
	expiredMs := te.now.Add(-10 * time.Minute).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-OLD_ACC", "sk-ant-ort01-SINGLE_USE_1", "uuid-a", "org-a", "a@example.com", "max", expiredMs, 0, []string{"user:profile"}),
	})
	recA, err := te.prov.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Simulate crash right after server POST before persisting successor!
	te.prov.afterRefreshPOST = func() error {
		return errors.New("simulated crash after POST sk-ant-ort01-SINGLE_USE_1")
	}
	_, err = te.prov.RefreshAccount(ctx, recA.ID, true)
	if err == nil {
		t.Fatal("expected simulated crash error")
	}
	if strings.Contains(err.Error(), "sk-ant-ort01-SINGLE_USE_1") {
		t.Fatalf("error leaked refresh token: %v", err)
	}
	te.prov.afterRefreshPOST = nil

	// Unresolved RefreshIntent must exist on disk.
	intent, err := te.vault.ReadRefreshIntent(ProviderName, recA.ID)
	if err != nil || intent == nil {
		t.Fatalf("expected unresolved RefreshIntent after crash, got %+v %v", intent, err)
	}

	// 2. Subsequent RefreshAccount MUST quarantine slot WITHOUT POSTing again!
	_, err = te.prov.RefreshAccount(ctx, recA.ID, true)
	if err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("expected quarantine error on unresolved intent, got %v", err)
	}
	if got := postCalls.Load(); got != 1 {
		t.Fatalf("expected zero retry POSTs after unresolved intent, got %d total POSTs", got)
	}
	reg, _ := te.vault.LoadRegistry()
	recCheck, _ := reg.FindAccount(ProviderName, recA.ID)
	if !recCheck.Quarantined {
		t.Fatal("expected account record marked Quarantined=true")
	}

	// 3. Test clean refresh flow (after clearing intent) succeeds and updates live + vault.
	_ = te.vault.ClearRefreshIntent(ProviderName, recA.ID)
	postCalls.Store(0)
	snapUpdated, err := te.prov.RefreshAccount(ctx, recA.ID, true)
	if err != nil {
		t.Fatalf("clean RefreshAccount failed: %v", err)
	}
	oauthUpdated, _ := snapUpdated.ParseOAuth()
	if oauthUpdated.AccessToken != "sk-ant-oat01-NEW_ACC_1" || oauthUpdated.RefreshToken != "sk-ant-ort01-NEW_REF_1" {
		t.Fatalf("unexpected refreshed oauth: %+v", oauthUpdated)
	}
	if intentAfter, _ := te.vault.ReadRefreshIntent(ProviderName, recA.ID); intentAfter != nil {
		t.Fatal("expected RefreshIntent cleared after persist")
	}
	// Live file must also reflect refreshed token.
	liveCred := te.readJSONMap(t, te.prov.claudePaths().CredentialsFile)
	if liveCred["claudeAiOauth"].(map[string]any)["accessToken"] != "sk-ant-oat01-NEW_ACC_1" {
		t.Fatalf("live credentials not updated after active refresh: %v", liveCred)
	}

	// 4. Active isolated session lock blocks refresh consumption.
	if err := os.MkdirAll(te.prov.sessionDirFor(recA.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	sessLock, err := lock.AcquireFile(ctx, te.prov.sessionLockPath(recA.ID), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = te.prov.RefreshAccount(ctx, recA.ID, false)
	_ = sessLock.Unlock()
	if err == nil || !strings.Contains(err.Error(), "isolated claude session") {
		t.Fatalf("expected active session guard error, got %v", err)
	}
}

func TestUsageAPINormalizationBackoffAndHaikuHeaderProbe(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	var usageHits atomic.Int32
	var return429 atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oauth/usage":
			usageHits.Add(1)
			if r.Header.Get("anthropic-beta") != AnthropicOAuthBeta {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if return429.Load() {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"five_hour":        map[string]any{"utilization": 32.5, "resets_at": "2026-06-15T17:00:00Z"},
				"seven_day":        map[string]any{"utilization": 80.0, "resets_at": "2026-06-20T00:00:00Z"},
				"seven_day_sonnet": map[string]any{"utilization": 15.0, "resets_at": "2026-06-20T00:00:00Z"},
			})
		case "/v1/messages":
			w.Header().Set("anthropic-ratelimit-unified-5h-utilization", "0.25")
			w.Header().Set("anthropic-ratelimit-unified-5h-reset", fmt.Sprintf("%d", te.now.Add(4*time.Hour).Unix()))
			w.Header().Set("anthropic-ratelimit-unified-7d-utilization", "0.60")
			w.Header().Set("anthropic-ratelimit-unified-7d-reset", fmt.Sprintf("%d", te.now.Add(5*24*time.Hour).Unix()))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"msg_1","content":[{"type":"text","text":"."}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	te.prov.usageURL = srv.URL + "/api/oauth/usage"
	te.prov.messagesURL = srv.URL + "/v1/messages"

	exp := te.now.Add(2 * time.Hour).UnixMilli()
	refExp := te.now.Add(5 * 24 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-USAGE_CANARY_SECRET", "sk-ant-ort01-USAGE_REF_SECRET", "uuid-u", "org-u", "u@example.com", "max", exp, refExp, []string{"user:profile", "user:inference"}),
	})
	rec, err := te.prov.CaptureLive(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Primary usage API: % used inverted to % remaining!
	snap, err := te.prov.FetchQuota(ctx, rec, true)
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if snap.Source != "api" || snap.BindingRemPct == nil || *snap.BindingRemPct != 20.0 {
		t.Fatalf("expected binding remaining 20%%, got %+v", snap)
	}
	if len(snap.Buckets) != 3 || snap.Buckets[0].RemainingPct != 67.5 || snap.Buckets[1].RemainingPct != 20.0 {
		t.Fatalf("unexpected buckets: %+v", snap.Buckets)
	}
	if snap.LoginExpiresAt == nil {
		t.Fatal("expected LoginExpiresAt populated from refreshTokenExpiresAt")
	}

	// 2. Immediate second call hits 180s freshness floor -> cached without network call.
	snapCached, err := te.prov.FetchQuota(ctx, rec, true)
	if err != nil {
		t.Fatalf("cached FetchQuota: %v", err)
	}
	if snapCached.Source != "cache" || usageHits.Load() != 1 {
		t.Fatalf("expected cache hit with 1 total API hit, got source=%q hits=%d", snapCached.Source, usageHits.Load())
	}

	// 3. Force fetch under HTTP 429 -> Retry-After backoff + preserves LastGood as Stale!
	return429.Store(true)
	snap429, err := te.prov.FetchQuotaWithForce(ctx, rec, true, true)
	if err == nil {
		t.Fatal("expected 429 error")
	}
	if !snap429.Stale || snap429.BindingRemPct == nil || *snap429.BindingRemPct != 20.0 || snap429.BackoffUntil == nil {
		t.Fatalf("expected stale LastGood + BackoffUntil on 429, got %+v", snap429)
	}
	if strings.Contains(err.Error(), "USAGE_CANARY_SECRET") {
		t.Fatalf("error leaked token: %v", err)
	}
	// Non-forced call during backoff must not hit server.
	hitsBefore := usageHits.Load()
	_, _ = te.prov.FetchQuota(ctx, rec, true)
	if usageHits.Load() != hitsBefore {
		t.Fatal("FetchQuota violated backoff window")
	}

	// 4. Setup-token (user:inference only) -> opt-in 1-token Haiku header probe.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-SETUP_TOKEN_ONLY", "", "uuid-setup", "org-s", "setup@example.com", "pro", exp, 0, []string{"user:inference"}),
	})
	recSetup, err := te.prov.CaptureLive(ctx, "setup")
	if err != nil {
		t.Fatal(err)
	}
	// Without opt-in, returns informative stale snapshot.
	snapDisabled, err := te.prov.FetchQuota(ctx, recSetup, false)
	if err != nil {
		t.Fatalf("setup-token without probe: %v", err)
	}
	if !snapDisabled.Stale || !strings.Contains(snapDisabled.Error, "SUBHOP_CLAUDE_HEADER_PROBE") {
		t.Fatalf("unexpected setup-token disabled response: %+v", snapDisabled)
	}
	// With opt-in enabled, calls 1-token Haiku header probe.
	te.prov.enableHeaderProbe = true
	snapProbe, err := te.prov.FetchQuotaWithForce(ctx, recSetup, false, true)
	if err != nil {
		t.Fatalf("haiku header probe failed: %v", err)
	}
	if snapProbe.Source != "header_probe" || snapProbe.BindingRemPct == nil || *snapProbe.BindingRemPct != 40.0 {
		t.Fatalf("expected header_probe binding 40%% remaining, got %+v", snapProbe)
	}
}

func TestBuildClaudeUsageBucketsPreciseAndScopedLimits(t *testing.T) {
	raw := []byte(`{
		"five_hour": null,
		"seven_day": {
			"utilization": 11.0,
			"utilization_precise": 10.6,
			"resets_at": "2026-12-09T03:59:59.973084+00:00"
		},
		"limits": [
			{
				"kind": "weekly_all",
				"group": "weekly",
				"percent": 11,
				"percent_precise": 10.6,
				"resets_at": "2026-12-09T03:59:59.973084+00:00",
				"scope": null
			},
			{
				"kind": "weekly_scoped",
				"group": "weekly",
				"percent": 15,
				"percent_precise": 15.0,
				"resets_at": "2026-12-09T03:59:59.973201+00:00",
				"scope": {"model": {"id": null, "display_name": "Fable"}}
			}
		]
	}`)
	var parsed usageAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	buckets := buildClaudeUsageBuckets(parsed)
	if len(buckets) != 2 {
		t.Fatalf("expected 2 deduplicated buckets (Claude 7d + Fable 7d), got %d: %+v", len(buckets), buckets)
	}
	if buckets[0].Group != "Claude" || buckets[0].RemainingPct != 89.4 || buckets[0].ResetsAt == nil {
		t.Fatalf("unexpected primary bucket: %+v", buckets[0])
	}
	if buckets[1].Group != "Fable" || buckets[1].ID != "7d-fable" || buckets[1].RemainingPct != 85.0 {
		t.Fatalf("unexpected scoped model bucket: %+v", buckets[1])
	}
}

func TestIsolatedLoginAndParallelRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake claude binary test")
	}
	ctx := context.Background()
	te := newTestEnv(t)

	// Create fake claude binary handling `auth login`, `auth status`, and normal run.
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeClaude := filepath.Join(binDir, "claude")
	script := `#!/bin/sh
set -e
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  printf '{"loggedIn":true,"authMethod":"claude.ai","email":"a@example.com","subscriptionType":"max"}\n'
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  if [ -n "${CLAUDE_SECURESTORAGE_CONFIG_DIR:-}" ]; then
    echo "CLAUDE_SECURESTORAGE_CONFIG_DIR must be unset" >&2
    exit 2
  fi
  if [ -z "${CLAUDE_CONFIG_DIR:-}" ]; then
    echo "CLAUDE_CONFIG_DIR must be set" >&2
    exit 3
  fi
  cat > "$CLAUDE_CONFIG_DIR/.credentials.json" <<'JSON'
{"claudeAiOauth":{"accessToken":"sk-ant-oat01-LOGIN_ACC","refreshToken":"sk-ant-ort01-LOGIN_REF","accountUuid":"uuid-login","organizationUuid":"org-login","emailAddress":"login@example.com","subscriptionType":"max","scopes":["user:profile","user:inference"]}}
JSON
  cat > "$CLAUDE_CONFIG_DIR/.claude.json" <<'JSON'
{"oauthAccount":{"accountUuid":"uuid-login","emailAddress":"login@example.com","organizationUuid":"org-login","organizationName":"Login Org"}}
JSON
  exit 0
fi
# Normal run invocation: verify isolated env & rotate token inside CLAUDE_CONFIG_DIR if set.
if [ -n "${CLAUDE_SECURESTORAGE_CONFIG_DIR:-}" ]; then
  echo "CLAUDE_SECURESTORAGE_CONFIG_DIR leaked into run" >&2
  exit 4
fi
if [ -n "${CLAUDE_CONFIG_DIR:-}" ]; then
  cat > "$CLAUDE_CONFIG_DIR/.credentials.json" <<'JSON'
{"claudeAiOauth":{"accessToken":"sk-ant-oat01-RUN_ROTATED_ACC","refreshToken":"sk-ant-ort01-RUN_ROTATED_REF","accountUuid":"uuid-login","organizationUuid":"org-login","emailAddress":"login@example.com","subscriptionType":"max"}}
JSON
fi
exit 0
`
	if err := os.WriteFile(fakeClaude, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	te.prov.claudeBin = fakeClaude
	te.envMap["CLAUDE_SECURESTORAGE_CONFIG_DIR"] = "/should-be-unset-in-child"

	// 1. Test CheckCLIAuthStatus.
	st, err := te.prov.CheckCLIAuthStatus(ctx)
	if err != nil || !st.LoggedIn || st.Plan != "max" {
		t.Fatalf("CheckCLIAuthStatus: %+v %v", st, err)
	}

	// 2. Test isolated Login imports into vault cleanly without touching real ~/.claude.
	recLogin, err := te.prov.Login(ctx, provider.LoginOptions{Alias: "isolated-login"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if recLogin.Alias != "isolated-login" || recLogin.Email != "login@example.com" || recLogin.Subject != "uuid-login" {
		t.Fatalf("unexpected Login record: %+v", recLogin)
	}

	// 3. Seed a different active live account A + shared config files in ConfigHome.
	delete(te.envMap, "CLAUDE_SECURESTORAGE_CONFIG_DIR")
	exp := te.now.Add(2 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-ACTIVE_A", "sk-ant-ort01-ACTIVE_A_REF", "uuid-active-a", "org-a", "active@example.com", "max", exp, 0, nil),
		"mcpOAuth":      map[string]any{"srv": "tok"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-active-a", "emailAddress": "active@example.com"},
		"mcpServers":   map[string]any{"my-mcp": map[string]any{"command": "npx"}},
	})
	cp := te.prov.claudePaths()
	_ = os.WriteFile(filepath.Join(cp.ConfigHome, "settings.json"), []byte(`{"theme":"dark"}`), 0o600)
	_ = os.WriteFile(filepath.Join(cp.ConfigHome, "CLAUDE.md"), []byte("# instructions\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(cp.ConfigHome, "skills"), 0o700)
	_ = os.MkdirAll(filepath.Join(cp.ConfigHome, "projects"), 0o700)
	_ = os.WriteFile(filepath.Join(cp.ConfigHome, "history.jsonl"), []byte("{}\n"), 0o600)

	recActive, err := te.prov.CaptureLive(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}

	// 4. RunIsolated for non-active account recLogin with shareHistory=true.
	te.envMap["CLAUDE_SECURESTORAGE_CONFIG_DIR"] = "/must-be-cleared-for-run"
	exitCode, err := te.prov.RunIsolated(ctx, recLogin, []string{"--version"}, true)
	if err != nil || exitCode != 0 {
		t.Fatalf("RunIsolated failed: code=%d err=%v", exitCode, err)
	}

	sessDir := te.prov.sessionDirFor(recLogin.ID)
	for _, linked := range []string{"CLAUDE.md", "skills", "projects", "history.jsonl"} {
		info, lErr := os.Lstat(filepath.Join(sessDir, linked))
		if lErr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected symlink for %s in session dir, err=%v", linked, lErr)
		}
	}
	sessSettingsInfo, sErr := os.Lstat(filepath.Join(sessDir, "settings.json"))
	if sErr != nil || !sessSettingsInfo.Mode().IsRegular() {
		t.Fatalf("expected isolated regular copy of settings.json in session dir, err=%v", sErr)
	}
	sessSettingsBytes, _ := os.ReadFile(filepath.Join(sessDir, "settings.json"))
	var sessSettingsDoc map[string]any
	if err := json.Unmarshal(sessSettingsBytes, &sessSettingsDoc); err != nil {
		t.Fatalf("unmarshal session settings.json: %v (%s)", err, string(sessSettingsBytes))
	}
	if sessSettingsDoc["theme"] != "dark" {
		t.Fatalf("expected host settings.json content copied into session dir, got %s", string(sessSettingsBytes))
	}
	sessEnv, _ := sessSettingsDoc["env"].(map[string]any)
	if sessEnv["CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG"] != "1" {
		t.Fatalf("expected mirrored host CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG=1 in session dir, got %s", string(sessSettingsBytes))
	}
	sessCfg := te.readJSONMap(t, filepath.Join(sessDir, ".claude.json"))
	if _, ok := sessCfg["mcpServers"]; !ok {
		t.Fatal("expected mcpServers mirrored into isolated session .claude.json")
	}

	// Verify rotated token inside session synced back into vault!
	snapAfterRun, err := te.prov.readSnapshot(recLogin.ID)
	if err != nil {
		t.Fatal(err)
	}
	oauthAfterRun, _ := snapAfterRun.ParseOAuth()
	if oauthAfterRun.RefreshToken != "sk-ant-ort01-RUN_ROTATED_REF" {
		t.Fatalf("expected rotated session token synced back to vault, got %+v", oauthAfterRun)
	}

	// Re-run with shareHistory=false -> history symlinks removed safely without touching source.
	exitCode, err = te.prov.RunIsolated(ctx, recLogin, []string{"--version"}, false)
	if err != nil || exitCode != 0 {
		t.Fatalf("RunIsolated shareHistory=false failed: %d %v", exitCode, err)
	}
	if _, err := os.Lstat(filepath.Join(sessDir, "projects")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected projects symlink removed when shareHistory=false, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(cp.ConfigHome, "projects")); err != nil {
		t.Fatal("source projects dir must remain intact")
	}

	// 5. RunIsolated for already-active account runs plain claude directly (no session dir created).
	delete(te.envMap, "CLAUDE_SECURESTORAGE_CONFIG_DIR")
	codeActive, err := te.prov.RunIsolated(ctx, recActive, []string{"--version"}, true)
	if err != nil || codeActive != 0 {
		t.Fatalf("RunIsolated active account failed: %d %v", codeActive, err)
	}
	if _, err := os.Stat(te.prov.sessionDirFor(recActive.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected active account run not to create separate session directory")
	}
}

func TestDoctorChecksAndZeroSecretCanaryLeak(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	canaryAccess := "sk-ant-oat01-CANARY_ACCESS_LEAK_CHECK_99999"
	canaryRefresh := "sk-ant-ort01-CANARY_REFRESH_LEAK_CHECK_88888"

	exp := te.now.Add(2 * time.Hour).UnixMilli()
	expiringSoon := te.now.Add(3 * 24 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap(canaryAccess, canaryRefresh, "uuid-doc", "org-doc", "doc@example.com", "max", exp, expiringSoon, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-doc", "emailAddress": "doc@example.com"},
	})
	rec, err := te.prov.CaptureLive(ctx, "doc-acct")
	if err != nil {
		t.Fatal(err)
	}

	cp := te.prov.claudePaths()

	// Plant loose perms (0644), stale lock dir, pending journal, and unresolved refresh intent.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(cp.CredentialsFile, 0o644)
	}
	staleLock := lock.ClaudeOAuthRefreshLockDir(cp.ConfigHome)
	_ = os.MkdirAll(staleLock, 0o700)
	oldTime := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(staleLock, oldTime, oldTime)

	_ = te.vault.BeginJournal(store.JournalEntry{
		Provider: ProviderName,
		TargetID: rec.ID,
		Phase:    "mutating",
	})
	_ = te.vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         rec.ID,
		StartedAt:         te.now,
		BeforeFingerprint: rec.Fingerprint,
	})

	reg, _ := te.vault.LoadRegistry()
	checks := te.prov.Doctor(ctx, reg)

	byName := make(map[string]provider.DoctorCheck, len(checks))
	for _, c := range checks {
		byName[c.Name] = c
	}

	if runtime.GOOS != "windows" && byName["claude.permissions"].Status != "warn" {
		t.Fatalf("expected permissions warn, got %+v", byName["claude.permissions"])
	}
	if byName["claude.locks"].Status != "warn" {
		t.Fatalf("expected stale locks warn, got %+v", byName["claude.locks"])
	}
	if byName["claude.journal"].Status != "warn" {
		t.Fatalf("expected pending journal warn, got %+v", byName["claude.journal"])
	}
	if byName["claude.refresh_intents"].Status != "warn" {
		t.Fatalf("expected refresh intent warn, got %+v", byName["claude.refresh_intents"])
	}
	if byName["claude.token_expiry"].Status != "warn" {
		t.Fatalf("expected <7d refreshTokenExpiresAt warn, got %+v", byName["claude.token_expiry"])
	}

	// Zero secret canary leakage in Doctor JSON!
	docJSON, _ := json.Marshal(checks)
	if strings.Contains(string(docJSON), canaryAccess) || strings.Contains(string(docJSON), canaryRefresh) {
		t.Fatalf("Doctor output leaked canary secret: %s", docJSON)
	}

	// Test symlink detection in Doctor & Switch.
	if runtime.GOOS != "windows" {
		_ = os.Remove(cp.CredentialsFile)
		target := filepath.Join(t.TempDir(), "evil-target")
		_ = os.WriteFile(target, []byte(`{}`), 0o600)
		if err := os.Symlink(target, cp.CredentialsFile); err != nil {
			t.Fatal(err)
		}
		checks2 := te.prov.Doctor(ctx, reg)
		foundSymFail := false
		for _, c := range checks2 {
			if c.Name == "claude.symlinks" && c.Status == "fail" {
				foundSymFail = true
			}
		}
		if !foundSymFail {
			t.Fatalf("expected claude.symlinks fail, got %+v", checks2)
		}
	}

	// Verify redactSecrets scrubs explicit secrets AND sk-ant-* patterns.
	rawErr := fmt.Errorf("upstream failed with %s and %s and sk-ant-api03-EXTRA_SECRET_ABC", canaryAccess, canaryRefresh)
	cleanErr := redactSecrets(rawErr, canaryAccess, canaryRefresh)
	for _, forbidden := range []string{canaryAccess, canaryRefresh, "sk-ant-api03-EXTRA_SECRET_ABC"} {
		if strings.Contains(cleanErr.Error(), forbidden) {
			t.Fatalf("redactSecrets failed to scrub %q: %v", forbidden, cleanErr)
		}
	}
}
