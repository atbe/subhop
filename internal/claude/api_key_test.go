package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestValidateAPIKey(t *testing.T) {
	t.Parallel()

	valid := "sk-ant-api03-validtestkey0123456789abcdef"
	got, err := ValidateAPIKey("  " + valid + "\n")
	if err != nil {
		t.Fatalf("ValidateAPIKey(valid) unexpected error: %v", err)
	}
	if got != valid {
		t.Fatalf("ValidateAPIKey(valid) = %q, want %q", got, valid)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: "   "},
		{name: "wrong prefix", raw: "sk-proj-not-anthropic-1234567890"},
		{name: "too short", raw: "sk-ant-short"},
		{name: "whitespace inside", raw: "sk-ant-api03-has space 1234567890"},
		{name: "control char", raw: "sk-ant-api03-ctrl\x001234567890"},
		{name: "oauth access token", raw: "sk-ant-oat01-secretaccesstoken1234567890"},
		{name: "oauth refresh token", raw: "sk-ant-ort01-secretrefreshtoken1234567890"},
		{name: "oauth uppercase", raw: "sk-ant-OAT01-secretaccesstoken1234567890"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateAPIKey(tc.raw)
			if err == nil {
				t.Fatalf("ValidateAPIKey(%s) succeeded, want error", tc.name)
			}
			trimmed := strings.TrimSpace(tc.raw)
			if len(trimmed) >= 12 && strings.Contains(err.Error(), trimmed) {
				t.Fatalf("ValidateAPIKey error leaked raw secret: %q", err.Error())
			}
		})
	}
}

func TestClaudeAPIKeyLinuxLifecycle(t *testing.T) {
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed an active OAuth account with unrelated mcpOAuth, projects, mcpServers, approvedAccountMoves.
	oauthCreds := `{
  "claudeAiOauth": {
    "accessToken": "sk-ant-oat01-alice-access-1234567890",
    "refreshToken": "sk-ant-ort01-alice-refresh-1234567890",
    "expiresAt": 4102444800000,
    "accountUuid": "uuid-alice",
    "organizationUuid": "org-alice",
    "subscriptionType": "max"
  },
  "mcpOAuth": {
    "linear": {"token": "mcp-keep-me"}
  }
}`
	globalCfg := `{
  "oauthAccount": {
    "accountUuid": "uuid-alice",
    "emailAddress": "alice@example.com",
    "organizationUuid": "org-alice",
    "organizationName": "Alice Org"
  },
  "projects": {"/tmp/proj": {"trusted": true}},
  "mcpServers": {"github": {"command": "gh"}},
  "approvedAccountMoves": {"login:u1:o1>login:u2:o2": true}
}`
	if err := os.WriteFile(cp.CredentialsFile, []byte(oauthCreds), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(globalCfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	oauthRec, err := te.prov.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatalf("CaptureLive OAuth: %v", err)
	}

	// Add two Anthropic API-key accounts via AddAPIKey (does not disturb active OAuth).
	apiKey1 := "sk-ant-api03-fallbackone111111111111111111"
	apiKey2 := "sk-ant-api03-fallbacktwo222222222222222222"

	apiRec1, err := te.prov.AddAPIKey(ctx, apiKey1, "api-one")
	if err != nil {
		t.Fatalf("AddAPIKey 1: %v", err)
	}
	if apiRec1.AuthMethod != AuthMethodAPIKey || apiRec1.Plan != PlanAPIKey {
		t.Fatalf("unexpected apiRec1 auth/plan: %+v", apiRec1)
	}
	if apiRec1.Fingerprint != APIKeyFingerprint(apiKey1) {
		t.Fatalf("unexpected apiRec1 fingerprint: got %q want %q", apiRec1.Fingerprint, APIKeyFingerprint(apiKey1))
	}
	if strings.Contains(apiRec1.ID, apiKey1) || strings.Contains(apiRec1.Email, apiKey1) || strings.Contains(apiRec1.Fingerprint, apiKey1) {
		t.Fatalf("raw API key leaked into AccountRecord metadata: %+v", apiRec1)
	}
	// Verify registry.json on disk never stores raw API key.
	regBytes, err := os.ReadFile(te.paths.RegistryFile)
	if err != nil {
		t.Fatalf("read registry.json: %v", err)
	}
	if bytes.Contains(regBytes, []byte(apiKey1)) {
		t.Fatalf("raw API key leaked into registry.json")
	}

	apiRec2, err := te.prov.AddAPIKey(ctx, apiKey2, "api-two")
	if err != nil {
		t.Fatalf("AddAPIKey 2: %v", err)
	}

	// Switch OAuth -> API key 1.
	swRes, err := te.prov.Switch(ctx, apiRec1.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch OAuth -> API key 1: %v", err)
	}
	if !swRes.Switched || swRes.FromID != oauthRec.ID || swRes.ToID != apiRec1.ID {
		t.Fatalf("unexpected switch result: %+v", swRes)
	}

	// Verify .credentials.json cleared claudeAiOauth and preserved mcpOAuth.
	credAfter, err := os.ReadFile(cp.CredentialsFile)
	if err != nil {
		t.Fatalf("read creds after switch: %v", err)
	}
	var credObj map[string]any
	if err := json.Unmarshal(credAfter, &credObj); err != nil {
		t.Fatalf("unmarshal creds after: %v", err)
	}
	if _, hasOAuth := credObj["claudeAiOauth"]; hasOAuth {
		t.Fatalf("expected claudeAiOauth to be removed on API-key switch, got %s", string(credAfter))
	}
	if _, hasMCP := credObj["mcpOAuth"]; !hasMCP {
		t.Fatalf("expected mcpOAuth to be preserved, got %s", string(credAfter))
	}

	// Verify ~/.claude.json cleared oauthAccount, wrote primaryApiKey, preserved unrelated keys, mode 0600.
	cfgAfter, err := os.ReadFile(cp.GlobalConfig)
	if err != nil {
		t.Fatalf("read global config after switch: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cp.GlobalConfig)
		if err != nil {
			t.Fatalf("stat global config: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("global config perm = %04o, want 0600", info.Mode().Perm())
		}
	}
	var cfgObj map[string]any
	if err := json.Unmarshal(cfgAfter, &cfgObj); err != nil {
		t.Fatalf("unmarshal global config: %v", err)
	}
	if _, hasOAuthAcct := cfgObj["oauthAccount"]; hasOAuthAcct {
		t.Fatalf("expected oauthAccount removed on API-key switch, got %s", string(cfgAfter))
	}
	if gotKey, _ := cfgObj["primaryApiKey"].(string); gotKey != apiKey1 {
		t.Fatalf("primaryApiKey = %q, want %q", gotKey, apiKey1)
	}
	for _, keepKey := range []string{"projects", "mcpServers", "approvedAccountMoves"} {
		if _, ok := cfgObj[keepKey]; !ok {
			t.Fatalf("expected %s to be preserved in global config", keepKey)
		}
	}

	// InspectLive detects API-key mode, matches apiRec1, and never leaks raw key.
	reg, err := te.vault.LoadRegistry()
	if err != nil {
		t.Fatalf("load registry: %v", err)
	}
	liveID, err := te.prov.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if !liveID.Found || liveID.Wiped || liveID.AuthMethod != AuthMethodAPIKey || liveID.MatchedID != apiRec1.ID {
		t.Fatalf("unexpected live identity: %+v", liveID)
	}
	if strings.Contains(liveID.Email, apiKey1) || strings.Contains(liveID.Fingerprint, apiKey1) {
		t.Fatalf("raw API key leaked into LiveIdentity: %+v", liveID)
	}

	// Idempotent no-op when switching to already-active API-key account.
	noopRes, err := te.prov.Switch(ctx, apiRec1.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch API key 1 -> 1: %v", err)
	}
	if noopRes.Switched {
		t.Fatalf("expected idempotent no-op switching to already-active API key")
	}

	// Switch API key 1 -> API key 2.
	sw2, err := te.prov.Switch(ctx, apiRec2.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch API key 1 -> 2: %v", err)
	}
	if !sw2.Switched || sw2.FromID != apiRec1.ID || sw2.ToID != apiRec2.ID {
		t.Fatalf("unexpected API key swap result: %+v", sw2)
	}
	cfgAfter2, _ := os.ReadFile(cp.GlobalConfig)
	if gotKey, ok, _ := extractPrimaryAPIKey(cfgAfter2); !ok || gotKey != apiKey2 {
		t.Fatalf("primaryApiKey after swap = %q (ok=%v), want %q", gotKey, ok, apiKey2)
	}

	// Switch API key 2 -> OAuth.
	swBack, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch API key 2 -> OAuth: %v", err)
	}
	if !swBack.Switched || swBack.FromID != apiRec2.ID || swBack.ToID != oauthRec.ID {
		t.Fatalf("unexpected switch back result: %+v", swBack)
	}
	cfgRestored, _ := os.ReadFile(cp.GlobalConfig)
	if _, hasKey, _ := extractPrimaryAPIKey(cfgRestored); hasKey {
		t.Fatalf("expected primaryApiKey deleted when switching back to OAuth")
	}
	acctRestored, _, _ := extractOAuthAccount(cfgRestored)
	if acctRestored.EmailAddress != "alice@example.com" {
		t.Fatalf("oauthAccount not restored: %+v", acctRestored)
	}
	credRestored, _ := os.ReadFile(cp.CredentialsFile)
	oauthRestored, _, _ := extractClaudeAiOAuth(credRestored)
	if oauthRestored.AccessToken != "sk-ant-oat01-alice-access-1234567890" {
		t.Fatalf("claudeAiOauth not restored: %+v", oauthRestored)
	}

	// RebuildAccountFromSnapshot reconstructs API-key account cleanly.
	snapPlain, err := te.vault.ReadSnapshot(ProviderName, apiRec1.ID)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	rebuilt, err := te.prov.RebuildAccountFromSnapshot(apiRec1.ID, snapPlain)
	if err != nil {
		t.Fatalf("RebuildAccountFromSnapshot: %v", err)
	}
	if rebuilt.AuthMethod != AuthMethodAPIKey || rebuilt.Plan != PlanAPIKey || rebuilt.Fingerprint != apiRec1.Fingerprint {
		t.Fatalf("unexpected rebuilt API-key account: %+v", rebuilt)
	}

	// Doctor checks stay clean with API-key accounts present.
	reg, _ = te.vault.LoadRegistry()
	for _, chk := range te.prov.DoctorReadOnly(ctx, reg) {
		if chk.Name == "claude.token_expiry" && chk.Status != "ok" {
			t.Fatalf("unexpected token_expiry warning with API-key account: %+v", chk)
		}
		if chk.Name == "claude.duplicate_lineage" && chk.Status != "ok" {
			t.Fatalf("unexpected duplicate_lineage warning: %+v", chk)
		}
	}
}

func TestClaudeAPIKeyCaptureLiveAndRejectOAuthInPrimaryAPIKey(t *testing.T) {
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// OAuth token placed inside primaryApiKey must NEVER be treated as an API key.
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"primaryApiKey":"sk-ant-oat01-not-an-api-key-123456"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := te.prov.CaptureLive(ctx, "bad"); err == nil {
		t.Fatalf("expected CaptureLive to reject OAuth token in primaryApiKey")
	}

	// Valid managed primaryApiKey is adopted cleanly by CaptureLive with zero HTTP calls.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	te.prov.SetEndpoints(srv.URL, srv.URL, srv.URL, srv.URL)

	liveKey := "sk-ant-api03-capturedlive999999999999999"
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"primaryApiKey":"`+liveKey+`","projects":{"/work":{}}}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	rec, err := te.prov.CaptureLive(ctx, "live-api")
	if err != nil {
		t.Fatalf("CaptureLive API key: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls capturing API key, got %d", hits.Load())
	}
	if rec.AuthMethod != AuthMethodAPIKey || rec.Plan != PlanAPIKey || rec.Alias != "live-api" {
		t.Fatalf("unexpected captured record: %+v", rec)
	}
}

func TestClaudeAPIKeyMacOSKeychainLifecycle(t *testing.T) {
	t.Parallel()
	te := newTestEnv(t)
	te.keychain = newMockKeychain(true)
	te.prov.keychain = te.keychain
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed OAuth in macOS Keychain ("Claude Code-credentials") and ~/.claude.json.
	oauthDoc := []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-mac-access-1234567890","refreshToken":"sk-ant-ort01-mac-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-mac","organizationUuid":"org-mac","subscriptionType":"pro"},"mcpOAuth":{"slack":{"token":"keep"}}}`)
	if err := te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, oauthDoc); err != nil {
		t.Fatalf("seed keychain: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-mac","emailAddress":"mac@example.com","organizationUuid":"org-mac"},"projects":{"/mac":{}}}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	oauthRec, err := te.prov.CaptureLive(ctx, "mac-oauth")
	if err != nil {
		t.Fatalf("CaptureLive macOS OAuth: %v", err)
	}

	apiKey := "sk-ant-api03-mackeychain7777777777777777"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "mac-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Switch OAuth -> API key on macOS default profile:
	// writes "Claude Code" Keychain item, strips claudeAiOauth from "Claude Code-credentials"
	// (preserving mcpOAuth), clears oauthAccount and primaryApiKey from ~/.claude.json.
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch OAuth -> API key (macOS): %v", err)
	}

	gotKCKey, foundKCKey, err := te.keychain.Read(ctx, defaultAPIKeyKeychainService, cp.KeychainAccount)
	if err != nil || !foundKCKey || string(gotKCKey) != apiKey {
		t.Fatalf("macOS Keychain %q = %q (found=%v err=%v), want %q", defaultAPIKeyKeychainService, string(gotKCKey), foundKCKey, err, apiKey)
	}
	// OAuth Keychain item retained mcpOAuth while stripping claudeAiOauth.
	gotOAuthKC, foundOAuthKC, _ := te.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
	if !foundOAuthKC || bytes.Contains(gotOAuthKC, []byte("claudeAiOauth")) || !bytes.Contains(gotOAuthKC, []byte("mcpOAuth")) {
		t.Fatalf("unexpected OAuth Keychain state after API-key switch: found=%v body=%s", foundOAuthKC, string(gotOAuthKC))
	}
	cfgAfter, _ := os.ReadFile(cp.GlobalConfig)
	if _, hasKey, _ := extractPrimaryAPIKey(cfgAfter); hasKey {
		t.Fatalf("expected primaryApiKey absent from ~/.claude.json on macOS default profile")
	}
	if _, rawAcct, _ := extractOAuthAccount(cfgAfter); len(rawAcct) > 0 {
		t.Fatalf("expected oauthAccount cleared on API-key switch")
	}

	// InspectLive recognizes macOS Keychain "Claude Code" API key.
	reg, _ := te.vault.LoadRegistry()
	liveID, err := te.prov.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive macOS API key: %v", err)
	}
	if !liveID.Found || liveID.MatchedID != apiRec.ID || liveID.AuthMethod != AuthMethodAPIKey || liveID.Source != "keychain" {
		t.Fatalf("unexpected macOS live identity: %+v", liveID)
	}

	// Switch API key -> OAuth: removes "Claude Code" Keychain item and restores OAuth.
	if _, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch API key -> OAuth (macOS): %v", err)
	}
	if _, stillThere, _ := te.keychain.Read(ctx, defaultAPIKeyKeychainService, cp.KeychainAccount); stillThere {
		t.Fatalf("expected %q Keychain item deleted when switching back to OAuth", defaultAPIKeyKeychainService)
	}
	restoredKC, foundRestoredKC, _ := te.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
	if !foundRestoredKC || !bytes.Contains(restoredKC, []byte("sk-ant-oat01-mac-access-1234567890")) {
		t.Fatalf("expected OAuth Keychain restored, got found=%v", foundRestoredKC)
	}

	// Custom CLAUDE_CONFIG_DIR uses <CLAUDE_CONFIG_DIR>/.claude.json primaryApiKey even when Keychain is available.
	customDir := filepath.Join(te.home, "custom-claude")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatalf("mkdir custom dir: %v", err)
	}
	te.envMap["CLAUDE_CONFIG_DIR"] = customDir
	customCP := te.prov.claudePaths()
	if !customCP.CustomConfigDir {
		t.Fatalf("expected CustomConfigDir=true for CLAUDE_CONFIG_DIR")
	}
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to API key under custom CLAUDE_CONFIG_DIR: %v", err)
	}
	customCfg, err := os.ReadFile(customCP.GlobalConfig)
	if err != nil {
		t.Fatalf("read custom global config: %v", err)
	}
	if gotKey, ok, _ := extractPrimaryAPIKey(customCfg); !ok || gotKey != apiKey {
		t.Fatalf("custom CLAUDE_CONFIG_DIR primaryApiKey = %q (ok=%v), want %q", gotKey, ok, apiKey)
	}
	if _, wroteDefaultKC, _ := te.keychain.Read(ctx, defaultAPIKeyKeychainService, customCP.KeychainAccount); wroteDefaultKC {
		t.Fatalf("custom CLAUDE_CONFIG_DIR must not write default %q Keychain item", defaultAPIKeyKeychainService)
	}
}

func TestClaudeAPIKeySwitchRollbackAndRedaction(t *testing.T) {
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	oauthCreds := `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-rb-access-1234567890","refreshToken":"sk-ant-ort01-rb-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-rb","organizationUuid":"org-rb"},"mcpOAuth":{"k":{"t":"v"}}}`
	globalCfg := `{"oauthAccount":{"accountUuid":"uuid-rb","emailAddress":"rb@example.com","organizationUuid":"org-rb"},"projects":{"/rb":{}}}`
	if err := os.WriteFile(cp.CredentialsFile, []byte(oauthCreds), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(globalCfg), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	oauthRec, err := te.prov.CaptureLive(ctx, "rb-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-rollbacksecret88888888888888"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "rb-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Fault-inject failure when writing ~/.claude.json during OAuth -> API key;
	// include the raw API key in the injected error to verify redaction too.
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("simulated disk full with key " + apiKey)
		}
		return store.WriteFileAtomic(path, data, perm)
	})

	_, err = te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{})
	if err == nil {
		t.Fatalf("expected Switch to fail on injected global config write error")
	}
	if strings.Contains(err.Error(), apiKey) {
		t.Fatalf("raw API key leaked in Switch error: %q", err.Error())
	}

	// Verify OAuth credentials and oauthAccount were rolled back intact.
	credAfter, _ := os.ReadFile(cp.CredentialsFile)
	oauthAfter, _, _ := extractClaudeAiOAuth(credAfter)
	if oauthAfter.AccessToken != "sk-ant-oat01-rb-access-1234567890" {
		t.Fatalf("rollback failed to restore claudeAiOauth: %+v", oauthAfter)
	}
	cfgAfter, _ := os.ReadFile(cp.GlobalConfig)
	if _, hasKey, _ := extractPrimaryAPIKey(cfgAfter); hasKey {
		t.Fatalf("rollback left primaryApiKey behind")
	}
	acctAfter, _, _ := extractOAuthAccount(cfgAfter)
	if acctAfter.EmailAddress != "rb@example.com" {
		t.Fatalf("rollback failed to restore oauthAccount: %+v", acctAfter)
	}

	// Now succeed switching to API key, then fault-inject rollback on API key -> OAuth!
	te.prov.SetWriteFileAtomic(nil)
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to API key: %v", err)
	}
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("simulated config write failure")
		}
		return store.WriteFileAtomic(path, data, perm)
	})
	if _, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch API key -> OAuth to fail on injected error")
	}
	// Rollback must restore primaryApiKey and remove claudeAiOauth!
	cfgAfter2, _ := os.ReadFile(cp.GlobalConfig)
	if gotKey, ok, _ := extractPrimaryAPIKey(cfgAfter2); !ok || gotKey != apiKey {
		t.Fatalf("rollback failed to restore primaryApiKey: got %q (ok=%v)", gotKey, ok)
	}
	credAfter2, _ := os.ReadFile(cp.CredentialsFile)
	if _, rawOAuth, _ := extractClaudeAiOAuth(credAfter2); len(rawOAuth) > 0 {
		t.Fatalf("rollback left claudeAiOauth behind after failed API-key -> OAuth switch")
	}
}

func TestClaudeAPIKeyFetchQuotaAndRefreshZeroHTTP(t *testing.T) {
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()

	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	te.prov.SetEndpoints(srv.URL+"/token", srv.URL+"/usage", srv.URL+"/profile", srv.URL+"/messages")

	apiRec, err := te.prov.AddAPIKey(ctx, "sk-ant-api03-quota0000000000000000000000", "api-quota")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	q, err := te.prov.FetchQuota(ctx, apiRec, true)
	if err != nil {
		t.Fatalf("FetchQuota API-key account failed: %v", err)
	}
	if httpHits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for API-key FetchQuota, got %d", httpHits.Load())
	}
	if q.Plan != PlanAPIKey || q.Error != "" || q.Stale {
		t.Fatalf("unexpected API-key QuotaSnapshot: %+v", q)
	}

	// RefreshAccount must also perform 0 HTTP requests and never quarantine.
	snap, err := te.prov.RefreshAccount(ctx, apiRec.ID, true)
	if err != nil || snap == nil || !snap.IsAPIKeyMode() {
		t.Fatalf("RefreshAccount API-key account failed: snap=%v err=%v", snap, err)
	}
	if httpHits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for API-key RefreshAccount, got %d", httpHits.Load())
	}
	reg, _ := te.vault.LoadRegistry()
	if rec, ok := reg.FindAccount(ProviderName, apiRec.ID); !ok || rec.Quarantined {
		t.Fatalf("API-key account must never be quarantined: ok=%v rec=%+v", ok, rec)
	}
}

func TestClaudeAPIKeyRunIsolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed an active OAuth account.
	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-run-access-1234567890","refreshToken":"sk-ant-ort01-run-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-run","organizationUuid":"org-run"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-run","emailAddress":"run@example.com","organizationUuid":"org-run"},"mcpServers":{"srv":{}}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	oauthRec, err := te.prov.CaptureLive(ctx, "run-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-runisolated5555555555555555"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "run-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Install fake claude binary that prints ANTHROPIC_API_KEY and CLAUDE_CONFIG_DIR.
	fakeBin := filepath.Join(t.TempDir(), "fake-claude")
	script := "#!/bin/sh\nprintf 'KEY=%s|DIR=%s\\n' \"$ANTHROPIC_API_KEY\" \"$CLAUDE_CONFIG_DIR\"\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake claude: %v", err)
	}
	te.prov.SetClaudeBin(fakeBin)
	te.envMap["ANTHROPIC_API_KEY"] = "sk-ant-api03-unrelatedshellkey000000000000"

	// 1. Running OAuth target strips shell ANTHROPIC_API_KEY.
	var outBuf bytes.Buffer
	te.prov.stdout = &outBuf
	code, err := te.prov.RunIsolated(ctx, oauthRec, nil, false)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated OAuth failed: code=%d err=%v", code, err)
	}
	if !strings.HasPrefix(outBuf.String(), "KEY=|") {
		t.Fatalf("expected ANTHROPIC_API_KEY stripped for OAuth target, got %q", outBuf.String())
	}

	// 2. Running API-key target sets ANTHROPIC_API_KEY to target key, writes primaryApiKey
	// and customApiKeyResponses.approved to session .claude.json, and seeds switch-dialog
	// suppression env vars in session settings.json even if host settings.json is absent.
	_ = os.Remove(cp.SettingsFile)
	outBuf.Reset()
	code, err = te.prov.RunIsolated(ctx, apiRec, nil, false)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated API-key failed: code=%d err=%v", code, err)
	}
	if !strings.Contains(outBuf.String(), "KEY="+apiKey+"|") {
		t.Fatalf("expected target ANTHROPIC_API_KEY in child env, got %q", outBuf.String())
	}
	sessCfgBytes, err := os.ReadFile(filepath.Join(te.prov.sessionDirFor(apiRec.ID), ".claude.json"))
	if err != nil {
		t.Fatalf("read session .claude.json: %v", err)
	}
	if gotKey, ok, _ := extractPrimaryAPIKey(sessCfgBytes); !ok || gotKey != apiKey {
		t.Fatalf("session .claude.json primaryApiKey = %q (ok=%v), want %q", gotKey, ok, apiKey)
	}
	var sessCfgDoc struct {
		CustomAPIKeyResponses struct {
			Approved []string `json:"approved"`
		} `json:"customApiKeyResponses"`
	}
	if err := json.Unmarshal(sessCfgBytes, &sessCfgDoc); err != nil {
		t.Fatalf("unmarshal session .claude.json: %v", err)
	}
	foundApproved := false
	for _, s := range sessCfgDoc.CustomAPIKeyResponses.Approved {
		if s == approvedAPIKeySuffix(apiKey) {
			foundApproved = true
			break
		}
	}
	if !foundApproved {
		t.Fatalf("session .claude.json must approve %q in customApiKeyResponses.approved, got %v", approvedAPIKeySuffix(apiKey), sessCfgDoc.CustomAPIKeyResponses.Approved)
	}
	if _, rawAcct, _ := extractOAuthAccount(sessCfgBytes); len(rawAcct) > 0 {
		t.Fatalf("session .claude.json must not contain oauthAccount for API-key target")
	}
	sessSettingsBytes, err := os.ReadFile(filepath.Join(te.prov.sessionDirFor(apiRec.ID), "settings.json"))
	if err != nil {
		t.Fatalf("read session settings.json: %v", err)
	}
	if missing, serr := settingsMissingSwitchDialogEnvVars(sessSettingsBytes); serr != nil || len(missing) != 0 {
		t.Fatalf("session settings.json missing switch-dialog env vars: missing=%v err=%v body=%s", missing, serr, string(sessSettingsBytes))
	}
	sessCredBytes, err := os.ReadFile(filepath.Join(te.prov.sessionDirFor(apiRec.ID), ".credentials.json"))
	if err != nil {
		t.Fatalf("read session .credentials.json: %v", err)
	}
	if _, rawOAuth, _ := extractClaudeAiOAuth(sessCredBytes); len(rawOAuth) > 0 {
		t.Fatalf("session .credentials.json must not contain claudeAiOauth for API-key target")
	}
}

func TestClaudeAPIKeyHelperHotSwapOrderSettleAndCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed OAuth account and pre-existing settings.json with unrelated user keys and mode 0644.
	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-hot-access-1234567890","refreshToken":"sk-ant-ort01-hot-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-hot","organizationUuid":"org-hot"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-hot","emailAddress":"hot@example.com","organizationUuid":"org-hot"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	if err := os.WriteFile(cp.SettingsFile, []byte(`{"theme":"dark","permissions":{"allow":["Bash"]}}`+"\n"), 0o644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	oauthRec, err := te.prov.CaptureLive(ctx, "hot-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey1 := "sk-ant-api03-hotswapkeyone111111111111111"
	apiKey2 := "sk-ant-api03-hotswapkeytwo222222222222222"
	apiRec1, err := te.prov.AddAPIKey(ctx, apiKey1, "hot-api-1")
	if err != nil {
		t.Fatalf("AddAPIKey 1: %v", err)
	}
	apiRec2, err := te.prov.AddAPIKey(ctx, apiKey2, "hot-api-2")
	if err != nil {
		t.Fatalf("AddAPIKey 2: %v", err)
	}

	// Reset settings.json without env vars to simulate an upgrade where the very first
	// OAuth -> API-key switch must write BOTH apiKeyHelper AND switch-dialog env vars
	// into settings.json BEFORE the settle wait and BEFORE .credentials.json is cleared.
	if err := os.WriteFile(cp.SettingsFile, []byte(`{"theme":"dark","permissions":{"allow":["Bash"]}}`+"\n"), 0o644); err != nil {
		t.Fatalf("reset settings.json: %v", err)
	}

	// Track write order and timestamps to verify settings.json is written and settled BEFORE .credentials.json is cleared.
	te.prov.SetAPIKeyHelperSettle(40 * time.Millisecond)
	var writeOrder []string
	var settingsWriteAt, credsWriteAt time.Time
	var settingsDataBeforeCreds []byte
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		writeOrder = append(writeOrder, filepath.Base(path))
		now := time.Now()
		switch path {
		case cp.SettingsFile:
			settingsWriteAt = now
			settingsDataBeforeCreds = append([]byte(nil), data...)
		case cp.CredentialsFile:
			credsWriteAt = now
		}
		return store.WriteFileAtomic(path, data, perm)
	})

	if _, err := te.prov.Switch(ctx, apiRec1.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch OAuth -> API key 1: %v", err)
	}
	wantOrder := []string{".subhop-api-key", "subhop-api-key-helper.sh", "settings.json", ".credentials.json", ".claude.json"}
	if strings.Join(writeOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("OAuth -> API key write order = %v, want %v", writeOrder, wantOrder)
	}
	if missing, serr := settingsMissingSwitchDialogEnvVars(settingsDataBeforeCreds); serr != nil || len(missing) != 0 {
		t.Fatalf("expected settings.json written before .credentials.json to include all switch-dialog env vars, missing=%v err=%v body=%s", missing, serr, string(settingsDataBeforeCreds))
	}
	if credsWriteAt.Sub(settingsWriteAt) < 35*time.Millisecond {
		t.Fatalf("expected settle delay between settings.json write and .credentials.json clear, got %v", credsWriteAt.Sub(settingsWriteAt))
	}

	// Verify settings.json preserved user keys, mode 0644, and installed subhop apiKeyHelper with 12-hex fingerprint.
	settingsInfo, err := os.Stat(cp.SettingsFile)
	if err != nil {
		t.Fatalf("stat settings.json: %v", err)
	}
	if settingsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("settings.json perm = %04o, want 0644", settingsInfo.Mode().Perm())
	}
	settingsBytes, _ := os.ReadFile(cp.SettingsFile)
	var settingsObj map[string]any
	if err := json.Unmarshal(settingsBytes, &settingsObj); err != nil {
		t.Fatalf("unmarshal settings.json: %v", err)
	}
	if settingsObj["theme"] != "dark" {
		t.Fatalf("expected unrelated theme key preserved in settings.json, got %s", string(settingsBytes))
	}
	cmd1, _ := settingsObj["apiKeyHelper"].(string)
	wantCmd1 := apiKeyHelperCommand(cp.APIKeyHelperScript, apiRec1.Fingerprint)
	if cmd1 != wantCmd1 {
		t.Fatalf("settings.json apiKeyHelper = %q, want %q", cmd1, wantCmd1)
	}

	// Execute the installed apiKeyHelper command via /bin/sh -c and verify it outputs apiKey1.
	out1, err := exec.Command("/bin/sh", "-c", cmd1).Output()
	if err != nil {
		t.Fatalf("exec apiKeyHelper 1 failed: %v", err)
	}
	if strings.TrimSpace(string(out1)) != apiKey1 {
		t.Fatalf("apiKeyHelper 1 output = %q, want %q", strings.TrimSpace(string(out1)), apiKey1)
	}

	// Verify ~/.claude.json recorded key1[-20:] in customApiKeyResponses.approved.
	cfg1Bytes, _ := os.ReadFile(cp.GlobalConfig)
	if !strings.Contains(string(cfg1Bytes), approvedAPIKeySuffix(apiKey1)) {
		t.Fatalf("expected customApiKeyResponses.approved to include %q, got %s", approvedAPIKeySuffix(apiKey1), string(cfg1Bytes))
	}

	// Key 1 -> Key 2: command string fingerprint changes so Claude Code busts its helper cache.
	writeOrder = nil
	if _, err := te.prov.Switch(ctx, apiRec2.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch API key 1 -> 2: %v", err)
	}
	settingsBytes2, _ := os.ReadFile(cp.SettingsFile)
	cmd2, hasCmd2, _ := extractSettingsAPIKeyHelper(settingsBytes2)
	if !hasCmd2 || cmd2 == cmd1 || cmd2 != apiKeyHelperCommand(cp.APIKeyHelperScript, apiRec2.Fingerprint) {
		t.Fatalf("expected updated apiKeyHelper command for key 2, got %q (prev %q)", cmd2, cmd1)
	}
	out2, err := exec.Command("/bin/sh", "-c", cmd2).Output()
	if err != nil {
		t.Fatalf("exec apiKeyHelper 2 failed: %v", err)
	}
	if strings.TrimSpace(string(out2)) != apiKey2 {
		t.Fatalf("apiKeyHelper 2 output = %q, want %q", strings.TrimSpace(string(out2)), apiKey2)
	}

	// API key 2 -> OAuth: OAuth written FIRST, then settings.json apiKeyHelper removed and helper files deleted.
	writeOrder = nil
	if _, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch API key 2 -> OAuth: %v", err)
	}
	wantBackOrder := []string{".credentials.json", ".claude.json", "settings.json"}
	if strings.Join(writeOrder, ",") != strings.Join(wantBackOrder, ",") {
		t.Fatalf("API key -> OAuth write order = %v, want %v", writeOrder, wantBackOrder)
	}
	settingsBack, _ := os.ReadFile(cp.SettingsFile)
	if _, hasHelper, _ := extractSettingsAPIKeyHelper(settingsBack); hasHelper {
		t.Fatalf("expected apiKeyHelper removed from settings.json on return to OAuth, got %s", string(settingsBack))
	}
	if !strings.Contains(string(settingsBack), `"theme": "dark"`) {
		t.Fatalf("expected unrelated settings.json keys preserved on return to OAuth, got %s", string(settingsBack))
	}
	if _, err := os.Stat(cp.APIKeyHelperScript); !os.IsNotExist(err) {
		t.Fatalf("expected apiKeyHelper script deleted on return to OAuth, stat err=%v", err)
	}
	if _, err := os.Stat(cp.APIKeyHelperKeyFile); !os.IsNotExist(err) {
		t.Fatalf("expected apiKeyHelper key file deleted on return to OAuth, stat err=%v", err)
	}
}

func TestClaudeAPIKeyHelperForeignAndCorruptSettingsPreserved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-for-access-1234567890","refreshToken":"sk-ant-ort01-for-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-for","organizationUuid":"org-for"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-for","emailAddress":"for@example.com","organizationUuid":"org-for"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	foreignCmd := "/usr/local/bin/my-1password-helper"
	if err := os.WriteFile(cp.SettingsFile, []byte(`{"apiKeyHelper":"`+foreignCmd+`","theme":"light"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	oauthRec, err := te.prov.CaptureLive(ctx, "for-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiRec, err := te.prov.AddAPIKey(ctx, "sk-ant-api03-foreignpreserve111111111111", "for-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Switch to API key: foreign apiKeyHelper must NEVER be overwritten, warning emitted.
	swRes, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch to API key with foreign helper: %v", err)
	}
	if len(swRes.Warnings) == 0 || !strings.Contains(strings.Join(swRes.Warnings, "\n"), "custom apiKeyHelper") {
		t.Fatalf("expected warning about custom apiKeyHelper, got %v", swRes.Warnings)
	}
	gotSettings, _ := os.ReadFile(cp.SettingsFile)
	gotCmd, hasCmd, _ := extractSettingsAPIKeyHelper(gotSettings)
	if !hasCmd || gotCmd != foreignCmd {
		t.Fatalf("foreign apiKeyHelper was modified: got %q want %q", gotCmd, foreignCmd)
	}

	// Switch back to OAuth: foreign apiKeyHelper must NEVER be deleted.
	if _, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch back to OAuth with foreign helper: %v", err)
	}
	gotSettingsBack, _ := os.ReadFile(cp.SettingsFile)
	gotCmdBack, hasCmdBack, _ := extractSettingsAPIKeyHelper(gotSettingsBack)
	if !hasCmdBack || gotCmdBack != foreignCmd {
		t.Fatalf("foreign apiKeyHelper was deleted on return to OAuth: got %q (has=%v)", gotCmdBack, hasCmdBack)
	}

	// Corrupt settings.json must NEVER be clobbered.
	corruptPayload := "{not valid json"
	if err := os.WriteFile(cp.SettingsFile, []byte(corruptPayload), 0o600); err != nil {
		t.Fatalf("write corrupt settings.json: %v", err)
	}
	swRes2, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch to API key with corrupt settings.json: %v", err)
	}
	if !strings.Contains(strings.Join(swRes2.Warnings, "\n"), "could not be parsed") {
		t.Fatalf("expected warning for unparsable settings.json, got %v", swRes2.Warnings)
	}
	afterCorrupt, _ := os.ReadFile(cp.SettingsFile)
	if string(afterCorrupt) != corruptPayload {
		t.Fatalf("corrupt settings.json was modified: got %q", string(afterCorrupt))
	}
}

func TestClaudeAPIKeyHelperMacOSKeychainScriptAndSpacesPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	te.keychain = newMockKeychain(true)
	te.prov.keychain = te.keychain
	ctx := context.Background()
	cp := te.prov.claudePaths()

	apiKey := "sk-ant-api03-mackeychainhelper11111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "mac-helper-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to API key on macOS Keychain: %v", err)
	}

	// Helper script reads from macOS Keychain; no plaintext .subhop-api-key file on disk.
	scriptBytes, err := os.ReadFile(cp.APIKeyHelperScript)
	if err != nil {
		t.Fatalf("read macOS helper script: %v", err)
	}
	if !strings.Contains(string(scriptBytes), "/usr/bin/security find-generic-password -s 'Claude Code' -a 'tester' -w") {
		t.Fatalf("unexpected macOS helper script:\n%s", string(scriptBytes))
	}
	if _, err := os.Stat(cp.APIKeyHelperKeyFile); !os.IsNotExist(err) {
		t.Fatalf("macOS Keychain mode must not write plaintext .subhop-api-key file")
	}
	// ~/.claude.json must approve key[-20:] without writing plaintext primaryApiKey.
	cfgBytes, _ := os.ReadFile(cp.GlobalConfig)
	if _, hasPrimary, _ := extractPrimaryAPIKey(cfgBytes); hasPrimary {
		t.Fatalf("macOS Keychain mode must not write primaryApiKey to ~/.claude.json")
	}
	if !strings.Contains(string(cfgBytes), approvedAPIKeySuffix(apiKey)) {
		t.Fatalf("macOS Keychain mode must still approve key suffix in customApiKeyResponses.approved")
	}

	// Custom CLAUDE_CONFIG_DIR with spaces and single quote in path produces valid shell-quoted command and script.
	trickyDir := filepath.Join(te.home, "my claude's dir")
	if err := os.MkdirAll(trickyDir, 0o700); err != nil {
		t.Fatalf("mkdir tricky dir: %v", err)
	}
	te.envMap["CLAUDE_CONFIG_DIR"] = trickyDir
	trickyCP := te.prov.claudePaths()
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch under tricky CLAUDE_CONFIG_DIR: %v", err)
	}
	trickySettings, err := os.ReadFile(trickyCP.SettingsFile)
	if err != nil {
		t.Fatalf("read tricky settings.json: %v", err)
	}
	trickyCmd, ok, err := extractSettingsAPIKeyHelper(trickySettings)
	if err != nil || !ok {
		t.Fatalf("extract tricky apiKeyHelper: ok=%v err=%v", ok, err)
	}
	out, err := exec.Command("/bin/sh", "-c", trickyCmd).Output()
	if err != nil {
		t.Fatalf("exec tricky apiKeyHelper (%s) failed: %v", trickyCmd, err)
	}
	if strings.TrimSpace(string(out)) != apiKey {
		t.Fatalf("tricky apiKeyHelper output = %q, want %q", strings.TrimSpace(string(out)), apiKey)
	}
}

func TestClaudeAPIKeyHelperRollbackOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-rbh-access-1234567890","refreshToken":"sk-ant-ort01-rbh-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-rbh","organizationUuid":"org-rbh"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-rbh","emailAddress":"rbh@example.com","organizationUuid":"org-rbh"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	if _, err := te.prov.CaptureLive(ctx, "rbh-oauth"); err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiRec, err := te.prov.AddAPIKey(ctx, "sk-ant-api03-rbhelper9999999999999999999", "rbh-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Case 1: With default claude_auto_approve_moves=true, CaptureLive/AddAPIKey proactively
	// created settings.json with env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1".
	// Fault-inject failure when writing ~/.claude.json (after settings.json, script, and key file were written).
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("simulated config write failure")
		}
		return store.WriteFileAtomic(path, data, perm)
	})
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch to fail on injected global config write error")
	}

	// Rollback must strip apiKeyHelper while preserving pre-existing settings.json keys,
	// remove script and key file, and restore OAuth.
	settingsAfter, err := os.ReadFile(cp.SettingsFile)
	if err != nil {
		t.Fatalf("expected pre-existing settings.json preserved on rollback, err=%v", err)
	}
	if _, hasHelper, _ := extractSettingsAPIKeyHelper(settingsAfter); hasHelper {
		t.Fatalf("expected apiKeyHelper stripped on rollback, got %s", string(settingsAfter))
	}
	if missing, derr := settingsMissingSwitchDialogEnvVars(settingsAfter); derr != nil || len(missing) != 0 {
		t.Fatalf("expected switch-dialog env vars preserved on rollback, missing=%v err=%v body=%s", missing, derr, string(settingsAfter))
	}
	if _, err := os.Stat(cp.APIKeyHelperScript); !os.IsNotExist(err) {
		t.Fatalf("expected helper script removed on rollback, stat err=%v", err)
	}
	if _, err := os.Stat(cp.APIKeyHelperKeyFile); !os.IsNotExist(err) {
		t.Fatalf("expected helper key file removed on rollback, stat err=%v", err)
	}
	credAfter, _ := os.ReadFile(cp.CredentialsFile)
	oauthAfter, _, _ := extractClaudeAiOAuth(credAfter)
	if oauthAfter.AccessToken != "sk-ant-oat01-rbh-access-1234567890" {
		t.Fatalf("rollback failed to restore claudeAiOauth: %+v", oauthAfter)
	}

	// Case 2: When settings.json did not exist prior to Switch (e.g. claude_auto_approve_moves=false),
	// rollback must remove the newly created settings.json completely.
	if err := os.Remove(cp.SettingsFile); err != nil {
		t.Fatalf("remove settings.json: %v", err)
	}
	te.prov.settings.ClaudeAutoApproveMoves = false
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch to fail on injected global config write error (absent settings.json)")
	}
	if _, err := os.Stat(cp.SettingsFile); !os.IsNotExist(err) {
		t.Fatalf("expected newly created settings.json removed on rollback, stat err=%v", err)
	}
	if _, err := os.Stat(cp.APIKeyHelperScript); !os.IsNotExist(err) {
		t.Fatalf("expected helper script removed on rollback (case 2), stat err=%v", err)
	}
	if _, err := os.Stat(cp.APIKeyHelperKeyFile); !os.IsNotExist(err) {
		t.Fatalf("expected helper key file removed on rollback (case 2), stat err=%v", err)
	}
}
