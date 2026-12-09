package codex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + payload + ".test-sig"
}

func makeCodexAuthJSON(email, acctID, userID, plan, accessTok, refreshTok string, exp time.Time) []byte {
	idTok := makeTestJWT(map[string]any{
		"email": email,
		"name":  "Test User",
		"sub":   "auth0|" + userID,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": acctID,
			"chatgpt_user_id":    userID,
			"chatgpt_plan_type":  plan,
			"organizations": []map[string]any{
				{"id": "org-1", "title": "Personal", "role": "owner", "is_default": true},
			},
		},
	})
	if accessTok == "" {
		accessTok = makeTestJWT(map[string]any{
			"exp":       exp.Unix(),
			"sub":       "auth0|" + userID,
			"client_id": DefaultOAuthClientID,
			"https://api.openai.com/auth": map[string]any{
				"chatgpt_account_id": acctID,
				"chatgpt_user_id":    userID,
				"chatgpt_plan_type":  plan,
			},
			"https://api.openai.com/profile": map[string]any{
				"email": email,
			},
		})
	}
	doc := map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]any{
			"id_token":       idTok,
			"access_token":   accessTok,
			"refresh_token":  refreshTok,
			"account_id":     acctID,
			"login_owner_id": "owner-" + userID,
			"oauth_provenance": map[string]any{
				"issuer":    "https://auth.openai.com",
				"client_id": DefaultOAuthClientID,
			},
		},
		"last_refresh": "2026-06-01T00:00:00Z",
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n')
}

func makeAPIKeyAuthJSON(apiKey string) []byte {
	doc := map[string]any{
		"auth_mode":      "apikey",
		"OPENAI_API_KEY": apiKey,
		"tokens":         nil,
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n')
}

type fakeKeyring struct {
	mu          sync.Mutex
	available   bool
	items       map[string][]byte
	getErr      error
	setErr      error
	deleteErr   error
	setCalls    int
	deleteCalls int
}

func newFakeKeyring(avail bool) *fakeKeyring {
	return &fakeKeyring{
		available: avail,
		items:     make(map[string][]byte),
	}
}

func (f *fakeKeyring) key(service, account string) string { return service + "\x00" + account }
func (f *fakeKeyring) Available() bool                    { return f.available }

func (f *fakeKeyring) Get(_ context.Context, service, account string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return nil, f.getErr
	}
	v, ok := f.items[f.key(service, account)]
	if !ok {
		return nil, ErrKeyringNotFound
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeKeyring) Set(_ context.Context, service, account string, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}
	f.items[f.key(service, account)] = append([]byte(nil), payload...)
	return nil
}

func (f *fakeKeyring) Delete(_ context.Context, service, account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls++
	if f.deleteErr != nil {
		return f.deleteErr
	}
	k := f.key(service, account)
	if _, ok := f.items[k]; !ok {
		return ErrKeyringNotFound
	}
	delete(f.items, k)
	return nil
}

func newTestCodexProvider(t *testing.T) (*Provider, config.Paths, *store.Vault, string) {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	codexHome := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	p := New(paths, vault, settings)
	p.keyring = newFakeKeyring(false)
	p.envLookup = func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return codexHome, true
		}
		return "", false
	}
	p.envList = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
	}
	p.SetVersion("0.3.0")
	return p, paths, vault, codexHome
}

func TestResolveCodexPathsAndStorageMode(t *testing.T) {
	tmp := t.TempDir()
	customHome := filepath.Join(tmp, "custom-codex")
	if err := os.MkdirAll(customHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "# comment\ncli_auth_credentials_store = \"keyring\" # inline\n[features]\ncli_auth_credentials_store = \"file\"\n"
	if err := os.WriteFile(filepath.Join(customHome, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cp := ResolveCodexPaths(tmp, func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return customHome, true
		}
		return "", false
	})
	if cp.CodexHome != customHome {
		t.Fatalf("CodexHome = %q, want %q", cp.CodexHome, customHome)
	}
	if cp.StorageMode != storageModeKeyring {
		t.Fatalf("StorageMode = %q, want keyring", cp.StorageMode)
	}
	if cp.KeyringService != KeyringService {
		t.Fatalf("KeyringService = %q, want %q", cp.KeyringService, KeyringService)
	}
	if !strings.HasPrefix(cp.KeyringAccount, "cli|") || len(cp.KeyringAccount) != 20 {
		t.Fatalf("unexpected KeyringAccount %q", cp.KeyringAccount)
	}

	// Default ~/.codex fallback and tilde expansion.
	cpDefault := ResolveCodexPaths(tmp, func(string) (string, bool) { return "", false })
	if cpDefault.CodexHome != filepath.Join(tmp, ".codex") {
		t.Fatalf("default CodexHome = %q", cpDefault.CodexHome)
	}
	if cpDefault.StorageMode != storageModeFile {
		t.Fatalf("default StorageMode = %q, want file", cpDefault.StorageMode)
	}
	cpTilde := ResolveCodexPaths(tmp, func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return "~/alt-codex", true
		}
		return "", false
	})
	if cpTilde.CodexHome != filepath.Join(tmp, "alt-codex") {
		t.Fatalf("tilde CodexHome = %q", cpTilde.CodexHome)
	}
}

func TestParseAuthJSONAndPreserveUnknownFields(t *testing.T) {
	exp := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	raw := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-alice-1", exp)

	parsed, err := ParseAuthJSON(raw)
	if err != nil {
		t.Fatalf("ParseAuthJSON: %v", err)
	}
	if parsed.Email != "alice@example.com" || parsed.ChatGPTAccountID != "acct-alice" ||
		parsed.EffectiveSubject() != "user-alice" || parsed.EffectivePlan() != "pro" ||
		parsed.EffectiveAuthMethod() != AuthMethodChatGPT || parsed.IsAPIKeyMode() || parsed.IsWiped() {
		t.Fatalf("unexpected parsed auth: %+v", parsed)
	}
	if parsed.AccessExpiresAt == nil || parsed.AccessExpiresAt.Unix() != exp.Unix() {
		t.Fatalf("AccessExpiresAt = %v, want %v", parsed.AccessExpiresAt, exp)
	}

	// MergeAuthPayload preserves unknown top-level non-auth keys while isolating OAuth vs API key.
	liveWithExtra := []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"sk-live-secret-1234567890","custom_setting":{"keep":true}}`)
	merged, err := MergeAuthPayload(liveWithExtra, raw)
	if err != nil {
		t.Fatalf("MergeAuthPayload: %v", err)
	}
	var mergedMap map[string]any
	if err := json.Unmarshal(merged, &mergedMap); err != nil {
		t.Fatal(err)
	}
	if mergedMap["OPENAI_API_KEY"] != nil {
		t.Fatalf("expected OPENAI_API_KEY cleared when switching to ChatGPT OAuth, got %v", mergedMap["OPENAI_API_KEY"])
	}
	if _, ok := mergedMap["custom_setting"]; !ok {
		t.Fatalf("expected unknown non-auth top-level key custom_setting to be preserved")
	}

	// ApplyRefreshedTokens preserves nested unknown fields inside tokens.
	refreshed, err := ApplyRefreshedTokens(raw, "new-at", "new-rt", "", time.Date(2026, 7, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ApplyRefreshedTokens: %v", err)
	}
	var refMap map[string]any
	if err := json.Unmarshal(refreshed, &refMap); err != nil {
		t.Fatal(err)
	}
	toks := refMap["tokens"].(map[string]any)
	if toks["access_token"] != "new-at" || toks["refresh_token"] != "new-rt" {
		t.Fatalf("tokens not updated: %+v", toks)
	}
	if toks["login_owner_id"] != "owner-user-alice" || toks["oauth_provenance"] == nil {
		t.Fatalf("nested unknown fields inside tokens were lost: %+v", toks)
	}

	// API-key mode parsing.
	apiRaw := makeAPIKeyAuthJSON("sk-proj-testkey1234567890abcdef")
	apiParsed, err := ParseAuthJSON(apiRaw)
	if err != nil {
		t.Fatalf("ParseAuthJSON api key: %v", err)
	}
	if !apiParsed.IsAPIKeyMode() || apiParsed.IsWiped() || apiParsed.EffectiveAuthMethod() != AuthMethodAPIKey || apiParsed.EffectivePlan() != "api-key" {
		t.Fatalf("unexpected api key parsed auth: %+v", apiParsed)
	}
	fp := CredentialFingerprint(apiParsed, apiRaw)
	if strings.Contains(fp, "sk-proj-") {
		t.Fatalf("fingerprint must never contain raw API key")
	}
}

func TestCaptureSwitchRollbackAndRollForward(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	authFile := filepath.Join(codexHome, "auth.json")
	aliceAuth := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-alice-1", now.Add(time.Hour))
	bobAuth := makeAPIKeyAuthJSON("sk-proj-bobkey1234567890abcdef")

	// Capture Alice (ChatGPT OAuth).
	if err := os.WriteFile(authFile, aliceAuth, 0o600); err != nil {
		t.Fatal(err)
	}
	aliceRec, err := p.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatalf("CaptureLive alice: %v", err)
	}
	if aliceRec.Email != "alice@example.com" || aliceRec.OrgID != "acct-alice" || aliceRec.Plan != "pro" {
		t.Fatalf("unexpected alice record: %+v", aliceRec)
	}

	// Capture Bob (API-key mode).
	if err := os.WriteFile(authFile, bobAuth, 0o600); err != nil {
		t.Fatal(err)
	}
	bobRec, err := p.CaptureLive(ctx, "bob-api")
	if err != nil {
		t.Fatalf("CaptureLive bob: %v", err)
	}
	if bobRec.AuthMethod != AuthMethodAPIKey || bobRec.Plan != "api-key" {
		t.Fatalf("unexpected bob record: %+v", bobRec)
	}

	// InspectLive matches Bob without leaking raw API key.
	reg, _ := vault.LoadRegistry()
	liveID, err := p.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if !liveID.Found || liveID.MatchedID != bobRec.ID || liveID.AuthMethod != AuthMethodAPIKey {
		t.Fatalf("unexpected LiveIdentity: %+v", liveID)
	}

	// Dry-run switch Bob -> Alice does not mutate auth.json.
	dryRes, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{DryRun: true})
	if err != nil || !dryRes.Switched {
		t.Fatalf("dry-run switch: res=%+v err=%v", dryRes, err)
	}
	afterDry, _ := os.ReadFile(authFile)
	if !bytes.Equal(bytes.TrimSpace(afterDry), bytes.TrimSpace(bobAuth)) {
		t.Fatalf("dry-run mutated auth.json")
	}

	// Real switch Bob (API key) -> Alice (OAuth).
	swRes, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{})
	if err != nil || !swRes.Switched || swRes.FromID != bobRec.ID || swRes.ToID != aliceRec.ID {
		t.Fatalf("Switch bob->alice: res=%+v err=%v", swRes, err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(authFile)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("auth.json perms = %v, want 0600", fi.Mode().Perm())
		}
	}
	liveAfter, _ := os.ReadFile(authFile)
	parsedAfter, err := ParseAuthJSON(liveAfter)
	if err != nil || parsedAfter.Email != "alice@example.com" || parsedAfter.IsAPIKeyMode() {
		t.Fatalf("expected Alice OAuth active after switch, got %+v (err=%v)", parsedAfter, err)
	}

	// Idempotent no-op when Alice is already live.
	noopRes, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{})
	if err != nil || noopRes.Switched {
		t.Fatalf("expected idempotent no-op, got res=%+v err=%v", noopRes, err)
	}

	// Simulate native Codex rotating Alice's refresh token before switching back to Bob.
	aliceRotated := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-alice-2", now.Add(2*time.Hour))
	if err := os.WriteFile(authFile, aliceRotated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Switch(ctx, bobRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch alice(rotated)->bob: %v", err)
	}
	aliceSnap, err := p.readSnapshot(aliceRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	aliceSnapAuth, _ := aliceSnap.ParseAuth()
	if aliceSnapAuth.RefreshToken != "rt-alice-2" || aliceSnap.Generation < 2 {
		t.Fatalf("expected rotated outgoing token captured into vault, got rt=%q gen=%d", aliceSnapAuth.RefreshToken, aliceSnap.Generation)
	}

	// Rollback on write failure leaves Bob intact and commits journal.
	failFirst := true
	p.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		if failFirst {
			failFirst = false
			return errors.New("simulated disk full")
		}
		return store.WriteFileAtomic(path, data, perm)
	}
	if _, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected switch error on simulated write failure")
	}
	p.writeFileAtomic = store.WriteFileAtomic
	if pending, _ := vault.PendingJournalFor(ProviderName); pending != nil {
		t.Fatalf("expected journal cleared after successful rollback, got %+v", pending)
	}

	// Test RecoverJournal rollback when interrupted mid-mutation before SaveRegistry.
	bakPath, err := vault.SaveBackup("active", ProviderName, bobAuth)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt live file to simulate partial write.
	_ = os.WriteFile(authFile, aliceRotated, 0o600)
	journal := store.JournalEntry{
		Provider:   ProviderName,
		TargetID:   aliceRec.ID,
		OutgoingID: bobRec.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{{
			Surface:                  surfaceAuthFile,
			Path:                     authFile,
			Existed:                  true,
			BackupPath:               bakPath,
			BeforeFingerprint:        bobRec.Fingerprint,
			ExpectedAfterFingerprint: aliceSnap.Fingerprint(),
		}},
	}
	if err := vault.BeginJournal(journal); err != nil {
		t.Fatal(err)
	}
	if err := p.RecoverJournal(ctx, journal); err != nil {
		t.Fatalf("RecoverJournal rollback: %v", err)
	}
	restoredBytes, _ := os.ReadFile(authFile)
	restoredParsed, _ := ParseAuthJSON(restoredBytes)
	if !restoredParsed.IsAPIKeyMode() {
		t.Fatalf("expected rollback to restore Bob API key, got %+v", restoredParsed)
	}

	// Test RecoverJournal post-SaveRegistry roll-forward: registry already committed Alice
	// and live auth.json already holds Alice's expected fingerprint.
	reg, _ = vault.LoadRegistry()
	reg.Activate(ProviderName, aliceRec.ID)
	_ = vault.SaveRegistry(reg)
	_ = os.WriteFile(authFile, aliceRotated, 0o600)
	if err := vault.BeginJournal(journal); err != nil {
		t.Fatal(err)
	}
	if err := p.RecoverJournal(ctx, journal); err != nil {
		t.Fatalf("RecoverJournal roll-forward: %v", err)
	}
	rolledForwardBytes, _ := os.ReadFile(authFile)
	rfParsed, _ := ParseAuthJSON(rolledForwardBytes)
	if rfParsed.Email != "alice@example.com" {
		t.Fatalf("expected post-SaveRegistry roll-forward to keep Alice live, got %+v", rfParsed)
	}
	if pending, _ := vault.PendingJournalFor(ProviderName); pending != nil {
		t.Fatalf("expected journal cleared after roll-forward")
	}

	// RebuildAccountFromSnapshot round-trip.
	rawSnap, err := vault.ReadSnapshot(ProviderName, aliceRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := p.RebuildAccountFromSnapshot(aliceRec.ID, rawSnap)
	if err != nil || rebuilt.Email != "alice@example.com" || rebuilt.OrgID != "acct-alice" {
		t.Fatalf("RebuildAccountFromSnapshot: rec=%+v err=%v", rebuilt, err)
	}
}

func TestKeyringFallbackAndDrift(t *testing.T) {
	p, _, _, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	// Configure keyring mode + fake keyring.
	_ = os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte("cli_auth_credentials_store = \"auto\"\n"), 0o600)
	kr := newFakeKeyring(true)
	p.keyring = kr

	cp := p.codexPaths()
	aliceAuth := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-a", now.Add(time.Hour))
	bobAuth := makeCodexAuthJSON("bob@example.com", "acct-bob", "user-bob", "plus", "", "rt-b", now.Add(time.Hour))

	// Put Alice in keyring and Bob in auth.json -> detects KeyringFileDrift.
	_ = kr.Set(ctx, cp.KeyringService, cp.KeyringAccount, aliceAuth)
	_ = os.WriteFile(cp.AuthFile, bobAuth, 0o600)
	live, err := p.InspectLive(ctx, nil)
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if !live.Found || live.Source != "both" || !live.KeyringFileDrift || live.Email != "alice@example.com" {
		t.Fatalf("expected drift with source=both, got %+v", live)
	}

	// Capture Alice from keyring, then simulate unavailable keyring during switch (auto mode falls back to file).
	aliceRec, err := p.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = kr.Delete(ctx, cp.KeyringService, cp.KeyringAccount)
	bobRec, err := p.CaptureLive(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	kr.setErr = ErrKeyringUnavailable
	kr.getErr = ErrKeyringUnavailable
	sw, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{Force: true})
	if err != nil || !sw.Switched || sw.ToID != aliceRec.ID {
		t.Fatalf("expected fallback switch to file on ErrKeyringUnavailable, got res=%+v err=%v", sw, err)
	}
	_ = bobRec
}

func TestQuotaFetchCache429AndPreSendRefreshGuard(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	p.now = func() time.Time { return now }

	var usageHits atomic.Int32
	var refreshHits atomic.Int32
	var gotUA atomic.Value
	var gotAcctHdr atomic.Value
	usageStatus := atomic.Int32{}
	usageStatus.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wham/usage":
			usageHits.Add(1)
			gotUA.Store(r.Header.Get("User-Agent"))
			gotAcctHdr.Store(r.Header.Get("ChatGPT-Account-Id"))
			st := int(usageStatus.Load())
			if st == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"plan_type": "pro",
				"rate_limit": {
					"primary_window": {
						"used_percent": 20,
						"limit_window_seconds": 18000,
						"reset_at": 1781100000
					},
					"secondary_window": {
						"used_percent": 35,
						"limit_window_seconds": 604800,
						"reset_at": 1781600000
					}
				},
				"additional_rate_limits": [{
					"limit_name": "extra-model",
					"rate_limit": {
						"primary_window": {"used_percent": 100, "limit_window_seconds": 604800}
					}
				}]
			}`))
		case "/oauth/token":
			refreshHits.Add(1)
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			newAT := makeTestJWT(map[string]any{
				"exp": now.Add(2 * time.Hour).Unix(),
				"https://api.openai.com/auth": map[string]any{
					"chatgpt_account_id": "acct-alice",
					"chatgpt_user_id":    "user-alice",
					"chatgpt_plan_type":  "pro",
				},
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  newAT,
				"refresh_token": "rt-alice-rotated",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p.usageURL = srv.URL + "/wham/usage"
	p.tokenURL = srv.URL + "/oauth/token"

	// Capture Alice with expired access token to trigger proactive refresh.
	aliceExpired := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-alice-0", now.Add(-10*time.Minute))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), aliceExpired, 0o600)
	aliceRec, err := p.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}

	snap, err := p.FetchQuota(ctx, aliceRec, true)
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if refreshHits.Load() != 1 {
		t.Fatalf("expected 1 proactive refresh, got %d", refreshHits.Load())
	}
	if usageHits.Load() != 1 {
		t.Fatalf("expected 1 usage hit, got %d", usageHits.Load())
	}
	if ua, _ := gotUA.Load().(string); ua != "subhop/0.3.0" {
		t.Fatalf("User-Agent = %q, want subhop/0.3.0", ua)
	}
	if hdr, _ := gotAcctHdr.Load().(string); hdr != "acct-alice" {
		t.Fatalf("ChatGPT-Account-Id = %q, want acct-alice", hdr)
	}
	if len(snap.Buckets) != 2 {
		t.Fatalf("expected 2 main buckets (ignoring additional_rate_limits), got %+v", snap.Buckets)
	}
	if snap.Buckets[0].RemainingPct != 80 || snap.Buckets[1].RemainingPct != 65 {
		t.Fatalf("unexpected bucket remaining pcts: %+v", snap.Buckets)
	}
	if snap.BindingRemPct == nil || *snap.BindingRemPct != 65 {
		t.Fatalf("unexpected binding rem pct: %v", snap.BindingRemPct)
	}

	// Second call within 180s floor MUST serve from cache (zero new HTTP hits).
	cachedSnap, err := p.FetchQuota(ctx, aliceRec, true)
	if err != nil || cachedSnap.Source != "cache" || usageHits.Load() != 1 {
		t.Fatalf("expected cache hit: source=%q hits=%d err=%v", cachedSnap.Source, usageHits.Load(), err)
	}

	// Force refresh hits 429 -> records strict 429 backoff; subsequent force=true MUST NOT hit server!
	usageStatus.Store(http.StatusTooManyRequests)
	_, err = p.FetchQuotaWithForce(ctx, aliceRec, true, true)
	if err == nil {
		t.Fatalf("expected 429 error")
	}
	hitsAfter429 := usageHits.Load()
	blockedSnap, err := p.FetchQuotaWithForce(ctx, aliceRec, true, true)
	if err != nil {
		t.Fatalf("expected cached stale snapshot during 429 backoff, got err=%v", err)
	}
	if usageHits.Load() != hitsAfter429 || blockedSnap.BackoffUntil == nil {
		t.Fatalf("429 backoff was bypassed or missing BackoffUntil: hits=%d snap=%+v", usageHits.Load(), blockedSnap)
	}

	// Pre-send httptrace guard: offline/refused port must clear RefreshIntent and NEVER quarantine.
	bobExpired := makeCodexAuthJSON("bob@example.com", "acct-bob", "user-bob", "plus", "", "rt-bob-0", now.Add(-10*time.Minute))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), bobExpired, 0o600)
	bobRec, err := p.CaptureLive(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	p.tokenURL = "http://127.0.0.1:1/oauth/token"
	if _, err := p.RefreshAccount(ctx, bobRec.ID, false); err == nil {
		t.Fatalf("expected pre-send dial error")
	}
	reg, _ := vault.LoadRegistry()
	bobAfter, _ := reg.FindAccount(ProviderName, bobRec.ID)
	if bobAfter.Quarantined {
		t.Fatalf("pre-send transport failure must NOT quarantine slot")
	}
	if intent, _ := vault.ReadRefreshIntent(ProviderName, bobRec.ID); intent != nil {
		t.Fatalf("pre-send transport failure must clear RefreshIntent")
	}

	// Live-token reconciliation before refresh: live auth.json already rotated by Codex CLI.
	bobFresh := makeCodexAuthJSON("bob@example.com", "acct-bob", "user-bob", "plus", "", "rt-bob-live-fresh", now.Add(2*time.Hour))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), bobFresh, 0o600)
	reconciled, err := p.RefreshAccount(ctx, bobRec.ID, true)
	if err != nil {
		t.Fatalf("expected live-token reconciliation to succeed without network, got %v", err)
	}
	recAuth, _ := reconciled.ParseAuth()
	if recAuth.RefreshToken != "rt-bob-live-fresh" {
		t.Fatalf("expected reconciled refresh token, got %q", recAuth.RefreshToken)
	}

	// API-key account FetchQuota returns clean non-failing snapshot with zero HTTP calls.
	apiAuth := makeAPIKeyAuthJSON("sk-proj-apiquota1234567890abcdef")
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), apiAuth, 0o600)
	apiRec, err := p.CaptureLive(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	beforeHits := usageHits.Load()
	apiQ, err := p.FetchQuota(ctx, apiRec, true)
	if err != nil || usageHits.Load() != beforeHits || apiQ.Plan != "api-key" {
		t.Fatalf("expected API-key quota to skip HTTP cleanly, got snap=%+v err=%v", apiQ, err)
	}
}

func TestRefreshTerminal401AndInterruptedIntent(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"refresh_token_reused","message":"already used"}}`))
	}))
	defer srv.Close()
	p.tokenURL = srv.URL

	raw := makeCodexAuthJSON("carol@example.com", "acct-carol", "user-carol", "plus", "", "rt-carol-old", now.Add(-time.Hour))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), raw, 0o600)
	rec, err := p.CaptureLive(ctx, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.RefreshAccount(ctx, rec.ID, false); err == nil {
		t.Fatalf("expected terminal refresh_token_reused error")
	}
	reg, _ := vault.LoadRegistry()
	after, _ := reg.FindAccount(ProviderName, rec.ID)
	if !after.Quarantined {
		t.Fatalf("expected terminal refresh_token_reused to quarantine account")
	}

	// Simulate crash immediately after POST via afterRefreshPOST hook -> leaves RefreshIntent -> blocks Switch.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  makeTestJWT(map[string]any{"exp": now.Add(time.Hour).Unix()}),
			"refresh_token": "rt-dave-new",
		})
	}))
	defer okSrv.Close()
	p.tokenURL = okSrv.URL
	p.afterRefreshPOST = func() error { return errors.New("simulated crash after POST") }

	daveRaw := makeCodexAuthJSON("dave@example.com", "acct-dave", "user-dave", "plus", "", "rt-dave-0", now.Add(-time.Hour))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), daveRaw, 0o600)
	daveRec, err := p.CaptureLive(ctx, "dave")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.RefreshAccount(ctx, daveRec.ID, false); err == nil {
		t.Fatalf("expected crash hook error")
	}
	if _, err := p.Switch(ctx, daveRec.ID, provider.SwitchOptions{}); err == nil || !strings.Contains(err.Error(), "refresh intent") {
		t.Fatalf("expected Switch blocked by pending refresh intent, got %v", err)
	}
}

func TestIsolatedNativeLoginAndRunIsolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script fake codex binary")
	}
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	// Active account stays untouched during IsolatedNativeLogin.
	activeAuth := makeCodexAuthJSON("active@example.com", "acct-active", "user-active", "pro", "", "rt-active", now.Add(time.Hour))
	_ = os.WriteFile(filepath.Join(codexHome, "auth.json"), activeAuth, 0o600)
	_ = os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte("model = \"gpt-5.4\"\ncli_auth_credentials_store = \"keyring\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(codexHome, "AGENTS.md"), []byte("# instructions\n"), 0o600)
	activeRec, err := p.CaptureLive(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}

	newAuth := makeCodexAuthJSON("newacct@example.com", "acct-new", "user-new", "plus", "", "rt-new-1", now.Add(time.Hour))
	rotatedAuth := makeCodexAuthJSON("newacct@example.com", "acct-new", "user-new", "plus", "", "rt-new-2", now.Add(2*time.Hour))
	fixtureDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(fixtureDir, "login_auth.json"), newAuth, 0o600)
	_ = os.WriteFile(filepath.Join(fixtureDir, "rotated_auth.json"), rotatedAuth, 0o600)

	// Fake codex CLI binary handling both `login` and interactive `run`.
	fakeBin := filepath.Join(fixtureDir, "codex")
	script := fmt.Sprintf(`#!/bin/sh
set -e
if [ "$1" = "login" ]; then
  grep -q 'cli_auth_credentials_store = "file"' "$CODEX_HOME/config.toml"
  cp %q "$CODEX_HOME/auth.json"
  echo "login-args:$*"
  exit 0
fi
# Verify isolated CODEX_HOME and stripped OPENAI_API_KEY
if [ -n "$OPENAI_API_KEY" ]; then
  echo "unexpected OPENAI_API_KEY" >&2
  exit 9
fi
grep -q 'cli_auth_credentials_store = "file"' "$CODEX_HOME/config.toml"
test -L "$CODEX_HOME/AGENTS.md"
cp %q "$CODEX_HOME/auth.json"
echo "run-ok:$*"
exit 0
`, filepath.Join(fixtureDir, "login_auth.json"), filepath.Join(fixtureDir, "rotated_auth.json"))
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p.codexBin = fakeBin
	p.envList = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "OPENAI_API_KEY=sk-should-be-stripped"}
	}
	var outBuf bytes.Buffer
	p.stdout = &outBuf
	p.stderr = &outBuf

	// 1. IsolatedNativeLogin with --no-browser passes --device-auth and never touches live auth.json.
	newRec, err := p.Login(ctx, provider.LoginOptions{Alias: "secondary", NoBrowser: true})
	if err != nil {
		t.Fatalf("Login: %v (output=%s)", err, outBuf.String())
	}
	if newRec.Email != "newacct@example.com" || newRec.Alias != "secondary" {
		t.Fatalf("unexpected Login record: %+v", newRec)
	}
	if !strings.Contains(outBuf.String(), "--device-auth") {
		t.Fatalf("expected --device-auth in login args, got %q", outBuf.String())
	}
	stillActive, _ := os.ReadFile(filepath.Join(codexHome, "auth.json"))
	if !bytes.Equal(bytes.TrimSpace(stillActive), bytes.TrimSpace(activeAuth)) {
		t.Fatalf("IsolatedNativeLogin modified active auth.json!")
	}

	// 2. RunIsolated on non-active account seeds CODEX_HOME, strips OPENAI_API_KEY, and syncs rotated tokens back.
	outBuf.Reset()
	code, err := p.RunIsolated(ctx, newRec, []string{"--model", "gpt-5.4"}, false)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated: code=%d err=%v out=%s", code, err, outBuf.String())
	}
	if !strings.Contains(outBuf.String(), "run-ok:--model gpt-5.4") {
		t.Fatalf("unexpected RunIsolated output: %q", outBuf.String())
	}
	snapAfter, err := p.readSnapshot(newRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	authAfter, _ := snapAfter.ParseAuth()
	if authAfter.RefreshToken != "rt-new-2" || snapAfter.Generation < 2 {
		t.Fatalf("expected rotated session token synced back, got rt=%q gen=%d", authAfter.RefreshToken, snapAfter.Generation)
	}
	_ = activeRec
	_ = vault
}

func TestDoctorDiagnostics(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	// Seed two distinct accounts, then simulate duplicate refresh lineage in vault + a third account for active drift.
	authFile := filepath.Join(codexHome, "auth.json")
	dupA := makeCodexAuthJSON("a@example.com", "acct-a", "user-a", "pro", "", "rt-shared", now.Add(time.Hour))
	origB := makeCodexAuthJSON("b@example.com", "acct-b", "user-b", "plus", "", "rt-b-orig", now.Add(time.Hour))
	dupB := makeCodexAuthJSON("b@example.com", "acct-b", "user-b", "plus", "", "rt-shared", now.Add(time.Hour))
	acctC := makeCodexAuthJSON("c@example.com", "acct-c", "user-c", "plus", "", "rt-distinct-c", now.Add(time.Hour))
	_ = os.WriteFile(authFile, dupA, 0o600)
	recA, err := p.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(authFile, origB, 0o600)
	recB, err := p.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	// Inject shared refresh token into recB's vault snapshot (e.g. from cross-machine import).
	snapB, err := p.readSnapshot(recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	snapB.AuthJSON = dupB
	if err := p.writeSnapshot(snapB); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(authFile, acctC, 0o600)
	if _, err := p.CaptureLive(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	// Make registry expect A while live holds C -> active drift.
	reg, _ := vault.LoadRegistry()
	reg.SetActive(ProviderName, recA.ID)
	_ = vault.SaveRegistry(reg)

	// Permissive mode 0644 on auth.json.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(authFile, 0o644)
	}
	// Pending journal.
	_ = vault.BeginJournal(store.JournalEntry{
		Provider: ProviderName,
		TargetID: recB.ID,
		Phase:    "mutating",
	})

	checks := p.Doctor(ctx, reg)
	byName := make(map[string]provider.DoctorCheck, len(checks))
	for _, c := range checks {
		byName[c.Name] = c
	}
	if byName["codex.journal"].Status != "warn" {
		t.Fatalf("expected codex.journal warn, got %+v", byName["codex.journal"])
	}
	if byName["codex.live"].Status != "warn" || !strings.Contains(byName["codex.live"].Detail, "active drift") {
		t.Fatalf("expected active drift warn, got %+v", byName["codex.live"])
	}
	if byName["codex.duplicate_lineage"].Status != "warn" {
		t.Fatalf("expected duplicate_lineage warn, got %+v", byName["codex.duplicate_lineage"])
	}
	if runtime.GOOS != "windows" && byName["codex.permissions"].Status != "warn" {
		t.Fatalf("expected permissive mode warn, got %+v", byName["codex.permissions"])
	}

	// Symlink guard on auth.json -> fail.
	if runtime.GOOS != "windows" {
		target := filepath.Join(codexHome, "real-auth.json")
		_ = os.Rename(authFile, target)
		_ = os.Symlink(target, authFile)
		symChecks := p.Doctor(ctx, reg)
		foundFail := false
		for _, c := range symChecks {
			if c.Name == "codex.paths" && c.Status == "fail" {
				foundFail = true
			}
		}
		if !foundFail {
			t.Fatalf("expected codex.paths fail for symlink auth.json, got %+v", symChecks)
		}
	}
}
