package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/cliswap/internal/lock"
	"github.com/atbe/cliswap/internal/provider"
	"github.com/atbe/cliswap/internal/store"
)

func TestProviderBasicsAndHelpers(t *testing.T) {
	te := newTestEnv(t)
	if te.prov.Name() != "claude" {
		t.Fatalf("Name() = %q", te.prov.Name())
	}
	if !te.prov.SupportsRun() {
		t.Fatal("SupportsRun() must be true")
	}

	// Verify platform keychain fallback on non-darwin.
	kc := newPlatformKeychain()
	if !kc.Available() {
		if _, found, err := kc.Read(context.Background(), "s", "a"); err != nil || found {
			t.Fatalf("noop Read: %v %v", found, err)
		}
		if err := kc.Write(context.Background(), "s", "a", []byte("x")); err != nil {
			t.Fatalf("noop Write: %v", err)
		}
		if err := kc.Delete(context.Background(), "s", "a"); err != nil {
			t.Fatalf("noop Delete: %v", err)
		}
	}

	// DeriveAccountID fallback branches.
	idSub := DeriveAccountID("sub-only", "", "")
	idEmail := DeriveAccountID("", "", "user@example.com")
	idRand := DeriveAccountID("", "", "")
	for _, id := range []string{idSub, idEmail, idRand} {
		if !strings.HasPrefix(id, "acct_") || te.vault.ValidateID(id) != nil {
			t.Fatalf("invalid derived ID: %q", id)
		}
	}

	// EffectivePlan fallbacks & epochMillisToTime seconds vs ms.
	if p := EffectivePlan(OAuthCredential{RateLimitTier: "tier4"}, OAuthAccount{}); p != "tier4" {
		t.Fatalf("EffectivePlan tier = %q", p)
	}
	if p := EffectivePlan(OAuthCredential{}, OAuthAccount{BillingType: "enterprise"}); p != "enterprise" {
		t.Fatalf("EffectivePlan billing = %q", p)
	}
	if ts := epochMillisToTime(1_700_000_000); ts == nil || ts.Unix() != 1_700_000_000 {
		t.Fatalf("epochMillisToTime seconds = %v", ts)
	}
	if ts := epochMillisToTime(0); ts != nil {
		t.Fatalf("expected nil for 0 epoch, got %v", ts)
	}

	// RecordSpentAncestor deduplication & cap at 8 hashes (never raw tokens).
	snap := &Snapshot{}
	for i := 0; i < 15; i++ {
		snap.RecordSpentAncestor("fp-" + string(rune('a'+i)))
	}
	snap.RecordSpentAncestor("fp-o")
	if len(snap.SpentAncestorHashes) != maxSpentAncestors {
		t.Fatalf("expected spent ancestor ring capped at %d, got %d", maxSpentAncestors, len(snap.SpentAncestorHashes))
	}
	if !snap.IsSpentAncestor("fp-o") || snap.IsSpentAncestor("fp-a") {
		t.Fatalf("unexpected ring contents: %v", snap.SpentAncestorHashes)
	}

	// extractNonAuthCredentials preserves mcpOAuth and removes claudeAiOauth.
	nonAuth := extractNonAuthCredentials([]byte(`{"claudeAiOauth":{"accessToken":"secret"},"mcpOAuth":{"s1":"v1"}}`))
	if !strings.Contains(string(nonAuth), "mcpOAuth") || strings.Contains(string(nonAuth), "secret") {
		t.Fatalf("unexpected nonAuth: %s", nonAuth)
	}

	// parseRetryAfter with HTTP-date and invalid input.
	now := time.Now().UTC().Truncate(time.Second)
	futureDate := now.Add(90 * time.Second).Format(http.TimeFormat)
	if d := parseRetryAfter(futureDate, now); d < 85*time.Second || d > 95*time.Second {
		t.Fatalf("parseRetryAfter HTTP-date = %v", d)
	}
	if d := parseRetryAfter("not-a-date", now); d != 0 {
		t.Fatalf("parseRetryAfter invalid = %v", d)
	}

	// parseCLIAuthStatus plain text variants.
	if st, ok := parseCLIAuthStatus([]byte("Logged in as alice@example.com\n")); !ok || !st.LoggedIn {
		t.Fatalf("parseCLIAuthStatus logged in: %+v %v", st, ok)
	}
	if st, ok := parseCLIAuthStatus([]byte("Not logged in\n")); !ok || st.LoggedIn {
		t.Fatalf("parseCLIAuthStatus logged out: %+v %v", st, ok)
	}
}

func TestClassifyOutgoingMatrix(t *testing.T) {
	acctA := store.AccountRecord{
		ID:          "acct_a",
		Email:       "a@example.com",
		Subject:     "sub-a",
		OrgID:       "org-a",
		Fingerprint: "fp-a",
	}
	acctB := store.AccountRecord{
		ID:          "acct_b",
		Email:       "b@example.com",
		Subject:     "sub-b",
		OrgID:       "org-b",
		Fingerprint: "fp-b",
	}
	snapA := &Snapshot{AccountID: "acct_a", LineageHashes: []string{"fp-a-old"}}
	all := []store.AccountRecord{acctA, acctB}

	cases := []struct {
		name     string
		live     *LiveCredentials
		outgoing *store.AccountRecord
		proof    *ProfileProof
		want     OutgoingClass
	}{
		{
			name:     "absent",
			live:     &LiveCredentials{Found: false},
			outgoing: &acctA,
			want:     ClassAbsent,
		},
		{
			name:     "corrupt",
			live:     &LiveCredentials{Found: true, Corrupt: true},
			outgoing: &acctA,
			want:     ClassCorrupt,
		},
		{
			name:     "wiped",
			live:     &LiveCredentials{Found: true, OAuth: OAuthCredential{}},
			outgoing: &acctA,
			want:     ClassWiped,
		},
		{
			name:     "own-bytes",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-a", OAuth: OAuthCredential{AccessToken: "at"}},
			outgoing: &acctA,
			want:     ClassOwnBytes,
		},
		{
			name:     "stale-spent-ancestor-rejected-even-with-same-uuid",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-a-old", OAuth: OAuthCredential{AccessToken: "at", AccountUUID: "sub-a", OrganizationUUID: "org-a"}},
			outgoing: &acctA,
			want:     ClassStaleAncestor,
		},
		{
			name:     "embedded-org-mismatch",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-x", OAuth: OAuthCredential{AccessToken: "at", AccountUUID: "sub-a", OrganizationUUID: "org-other"}},
			outgoing: &acctA,
			want:     ClassForeign,
		},
		{
			name:     "profile-proof-email-match",
			live:     &LiveCredentials{Found: true, RawCredHash: "h1", Fingerprint: "fp-rot", OAuth: OAuthCredential{AccessToken: "at"}},
			outgoing: &store.AccountRecord{ID: "acct_a", Email: "a@example.com", Fingerprint: "fp-a"},
			proof:    &ProfileProof{RawCredHash: "h1", Email: "a@example.com"},
			want:     ClassOwnRotated,
		},
		{
			name:     "profile-proof-uuid-mismatch",
			live:     &LiveCredentials{Found: true, RawCredHash: "h1", Fingerprint: "fp-rot", OAuth: OAuthCredential{AccessToken: "at"}},
			outgoing: &acctA,
			proof:    &ProfileProof{RawCredHash: "h1", AccountUUID: "sub-stranger"},
			want:     ClassForeign,
		},
		{
			name:     "embedded-email-match",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-rot", OAuth: OAuthCredential{AccessToken: "at", EmailAddress: "a@example.com"}},
			outgoing: &acctA,
			want:     ClassOwnFamily,
		},
		{
			name:     "embedded-email-mismatch",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-rot", OAuth: OAuthCredential{AccessToken: "at", EmailAddress: "stranger@example.com"}},
			outgoing: &acctA,
			want:     ClassForeign,
		},
		{
			name:     "nil-outgoing-matches-known",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-b", OAuth: OAuthCredential{AccessToken: "at"}},
			outgoing: nil,
			want:     ClassForeign,
		},
		{
			name:     "nil-outgoing-unknown",
			live:     &LiveCredentials{Found: true, Fingerprint: "fp-z", OAuth: OAuthCredential{AccessToken: "at"}},
			outgoing: nil,
			want:     ClassUnverified,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyOutgoing(tc.live, tc.outgoing, snapA, all, tc.proof)
			if got.Class != tc.want {
				t.Fatalf("got %q (%s), want %q", got.Class, got.Reason, tc.want)
			}
		})
	}
}

func TestRefreshErrorModesAndUsage401Retry(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	var mode atomic.Int32 // 1=400 invalid_grant, 2=500, 3=429, 4=200 ok
	var usageCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			switch mode.Load() {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			case 2:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"server_error"}`))
			case 3:
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
			case 4:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "sk-ant-oat01-REFRESHED_FOR_USAGE",
					"refresh_token": "sk-ant-ort01-REFRESHED_FOR_USAGE",
					"expires_in":    3600,
				})
			}
		case "/api/oauth/usage":
			if usageCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"five_hour": map[string]any{"utilization": 10.0, "resets_at": te.now.Add(5 * time.Hour).Format(time.RFC3339)},
			})
		}
	}))
	defer srv.Close()
	te.prov.tokenURL = srv.URL + "/v1/oauth/token"
	te.prov.usageURL = srv.URL + "/api/oauth/usage"

	expiredMs := te.now.Add(-5 * time.Minute).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-EXPIRED_A", "sk-ant-ort01-REF_A", "uuid-r", "org-r", "r@example.com", "max", expiredMs, 0, []string{"user:profile"}),
	})
	rec, err := te.prov.CaptureLive(ctx, "r")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Active fresh Claude native .oauth_refresh.lock refuses active refresh.
	oauthLock := lock.ClaudeOAuthRefreshLockDir(te.prov.claudePaths().ConfigHome)
	_ = os.MkdirAll(oauthLock, 0o700)
	if _, err := te.prov.RefreshAccount(ctx, rec.ID, true); err == nil || !strings.Contains(err.Error(), "oauth refresh lock") {
		t.Fatalf("expected active native lock guard, got %v", err)
	}
	_ = os.Remove(oauthLock)

	// 2. HTTP 429 clears intent without quarantining slot.
	mode.Store(3)
	if _, err := te.prov.RefreshAccount(ctx, rec.ID, false); err == nil {
		t.Fatal("expected 429 error")
	}
	if intent, _ := te.vault.ReadRefreshIntent(ProviderName, rec.ID); intent != nil {
		t.Fatal("expected intent cleared after HTTP 429")
	}
	reg, _ := te.vault.LoadRegistry()
	if rCheck, _ := reg.FindAccount(ProviderName, rec.ID); rCheck.Quarantined {
		t.Fatal("429 should not quarantine slot")
	}

	// 3. HTTP 500 leaves intent on disk AND quarantines slot.
	mode.Store(2)
	if _, err := te.prov.RefreshAccount(ctx, rec.ID, false); err == nil {
		t.Fatal("expected 500 error")
	}
	if intent, _ := te.vault.ReadRefreshIntent(ProviderName, rec.ID); intent == nil {
		t.Fatal("expected intent preserved after uncertain HTTP 500")
	}
	_ = te.vault.ClearRefreshIntent(ProviderName, rec.ID)

	// 4. HTTP 400 invalid_grant quarantines slot and clears intent.
	mode.Store(1)
	if _, err := te.prov.RefreshAccount(ctx, rec.ID, false); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("expected invalid_grant error, got %v", err)
	}
	if intent, _ := te.vault.ReadRefreshIntent(ProviderName, rec.ID); intent != nil {
		t.Fatal("expected intent cleared after explicit invalid_grant")
	}

	// 5. Usage API HTTP 401 -> automatic one-shot refresh & retry succeeds!
	// Un-quarantine with non-expired access token that server rejects with 401.
	futureMs := te.now.Add(1 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-STALE_401", "sk-ant-ort01-GOOD_REF", "uuid-r", "org-r", "r@example.com", "max", futureMs, 0, []string{"user:profile"}),
	})
	rec, err = te.prov.CaptureLive(ctx, "r")
	if err != nil {
		t.Fatal(err)
	}
	mode.Store(4)
	qSnap, err := te.prov.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("FetchQuota 401 auto-refresh failed: %v", err)
	}
	if qSnap.BindingRemPct == nil || *qSnap.BindingRemPct != 90.0 {
		t.Fatalf("expected 90%% remaining after 401 refresh retry, got %+v", qSnap)
	}
	// Already-fresh token skips POST when RefreshAccount is called again.
	if _, err := te.prov.RefreshAccount(ctx, rec.ID, true); err != nil {
		t.Fatalf("expected fresh RefreshAccount no-op, got %v", err)
	}
}

func TestKeychainRollbackCorruptForceAndRotatedSelfSwitch(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	te.keychain.available = true

	cp := te.prov.claudePaths()
	exp := te.now.Add(2 * time.Hour).UnixMilli()

	docA, _ := json.Marshal(map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-KA", "sk-ant-ort01-KA_REF", "uuid-ka", "org-1", "ka@example.com", "max", exp, 0, nil),
		"mcpOAuth":      map[string]any{"m": "keep"},
	})
	docB, _ := json.Marshal(map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-KB", "sk-ant-ort01-KB_REF", "uuid-kb", "org-2", "kb@example.com", "pro", exp, 0, nil),
	})

	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, docA)
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-ka", "emailAddress": "ka@example.com"},
		"projects":     map[string]any{"/p": 1},
	})
	recA, err := te.prov.CaptureLive(ctx, "ka")
	if err != nil {
		t.Fatal(err)
	}

	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, docB)
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-kb", "emailAddress": "kb@example.com"},
		"projects":     map[string]any{"/p": 1},
	})
	recB, err := te.prov.CaptureLive(ctx, "kb")
	if err != nil {
		t.Fatal(err)
	}

	// Inject GlobalConfig failure during switch B -> A so rollbackKeychainSurface restores B!
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("config write failed")
		}
		return store.WriteFileAtomic(path, data, perm)
	}
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected config write failure")
	}
	te.prov.writeFileAtomic = store.WriteFileAtomic

	kcRestored, ok, _ := te.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
	if !ok {
		t.Fatal("keychain item missing after rollback")
	}
	oauthRestored, _, _ := extractClaudeAiOAuth(kcRestored)
	if oauthRestored.RefreshToken != "sk-ant-ort01-KB_REF" {
		t.Fatalf("keychain rollback failed: got %+v", oauthRestored)
	}

	// Switch to same account B when live B rotated its token -> captures rotated token and returns Switched=false!
	docBRot, _ := json.Marshal(map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-KB_ROT", "sk-ant-ort01-KB_ROT_REF", "uuid-kb", "org-2", "kb@example.com", "pro", exp, 0, nil),
	})
	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, docBRot)
	selfRes, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || selfRes.Switched {
		t.Fatalf("expected rotated self-switch capture no-op, got %+v %v", selfRes, err)
	}
	snapB, _ := te.prov.readSnapshot(recB.ID)
	oB, _ := snapB.ParseOAuth()
	if oB.RefreshToken != "sk-ant-ort01-KB_ROT_REF" {
		t.Fatalf("rotated self-switch did not persist newer token: %+v", oB)
	}

	// Corrupt live credentials: fail without --force, succeed with --force (and quarantine corrupt bytes).
	_ = te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, []byte(`{corrupt json`))
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected corrupt live creds to fail without Force")
	}
	forceRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{Force: true})
	if err != nil || !forceRes.Switched {
		t.Fatalf("expected Force switch over corrupt live creds to succeed, got %+v %v", forceRes, err)
	}

	// Doctor checks on clean state + expired refresh token.
	reg, _ := te.vault.LoadRegistry()
	snapA, _ := te.prov.readSnapshot(recA.ID)
	expiredRef := te.now.Add(-24 * time.Hour).UnixMilli()
	snapA.ClaudeAiOAuth = json.RawMessage(mustJSON(t, makeOAuthMap("sk-ant-oat01-KA", "sk-ant-ort01-KA_REF", "uuid-ka", "org-1", "ka@example.com", "max", exp, expiredRef, nil)))
	_ = te.prov.writeSnapshot(snapA)

	checks := te.prov.Doctor(ctx, reg)
	foundExpiredWarn := false
	for _, c := range checks {
		if c.Name == "claude.token_expiry" && c.Status == "warn" && strings.Contains(c.Detail, "expired") {
			foundExpiredWarn = true
		}
	}
	if !foundExpiredWarn {
		t.Fatalf("expected expired refresh token warning in Doctor, got %+v", checks)
	}

	// Verify CLISWAP_CLAUDE_HEADER_PROBE env toggle.
	te.envMap["CLISWAP_CLAUDE_HEADER_PROBE"] = "true"
	if !te.prov.headerProbeEnabled() {
		t.Fatal("expected CLISWAP_CLAUDE_HEADER_PROBE=true to enable header probe")
	}

	// Verify RecoverJournal rejects wrong provider and cleans up prepared journal cleanly.
	if err := te.prov.RecoverJournal(ctx, store.JournalEntry{Provider: "agy"}); err == nil {
		t.Fatal("expected RecoverJournal to reject non-claude provider")
	}
	prep := store.JournalEntry{Provider: ProviderName, Phase: "prepared", TargetID: recA.ID}
	_ = te.vault.BeginJournal(prep)
	if err := te.prov.RecoverJournal(ctx, prep); err != nil {
		t.Fatalf("RecoverJournal prepared: %v", err)
	}
	if p, _ := te.vault.PendingJournal(); p != nil {
		t.Fatal("expected prepared journal committed/cleared")
	}

	// Verify empty legacy .config.json fallback when .claude.json is absent.
	emptyHome := filepath.Join(t.TempDir(), "empty-home")
	_ = os.MkdirAll(filepath.Join(emptyHome, ".claude"), 0o700)
	emptyLegacy := filepath.Join(emptyHome, ".claude", ".config.json")
	_ = os.WriteFile(emptyLegacy, nil, 0o600)
	cpEmpty := ResolveClaudePaths(emptyHome, func(string) (string, bool) { return "", false })
	if cpEmpty.GlobalConfig != emptyLegacy {
		t.Fatalf("expected empty legacy .config.json when .claude.json absent, got %q", cpEmpty.GlobalConfig)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestP1RefreshSwitchRaceAndSpentAncestorGuard(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	exp := te.now.Add(2 * time.Hour).UnixMilli()
	expiredMs := te.now.Add(-5 * time.Minute).UnixMilli()

	// Seed and capture Account A and Account B (with expired access token for B).
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A_LIVE", "sk-ant-ort01-A_GEN1", "uuid-a", "org-a", "a@example.com", "max", exp, 0, []string{"user:profile"}),
		"mcpOAuth":      map[string]any{"srv": "keep-mcp"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-a", "emailAddress": "a@example.com"},
	})
	recA, err := te.prov.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}

	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_OLD", "sk-ant-ort01-B_SPENT", "uuid-b", "org-b", "b@example.com", "pro", expiredMs, 0, []string{"user:profile"}),
		"mcpOAuth":      map[string]any{"srv": "keep-mcp"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{"accountUuid": "uuid-b", "emailAddress": "b@example.com"},
	})
	recB, err := te.prov.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}

	// Switch live back to A.
	if _, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatal(err)
	}

	// 1. Block activating B while .refresh-intent-<B>.json exists!
	if err := te.vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         recB.ID,
		StartedAt:         te.now,
		BeforeFingerprint: recB.Fingerprint,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil || !strings.Contains(err.Error(), "refresh intent") {
		t.Fatalf("expected Switch blocked by pending refresh intent, got %v", err)
	}
	// Live must still be A.
	cp := te.prov.claudePaths()
	if cur := te.readJSONMap(t, cp.CredentialsFile); cur["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-A_GEN1" {
		t.Fatalf("live credentials mutated despite pending refresh intent: %v", cur)
	}
	_ = te.vault.ClearRefreshIntent(ProviderName, recB.ID)

	// 2. RefreshAccount called with isActive=false, while B becomes active mid-POST:
	//    must re-check live under Claude lock triad and update live with successor!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Simulate B becoming active live while POST is in flight!
		te.writeLiveCreds(t, map[string]any{
			"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_OLD", "sk-ant-ort01-B_SPENT", "uuid-b", "org-b", "b@example.com", "pro", expiredMs, 0, []string{"user:profile"}),
			"mcpOAuth":      map[string]any{"srv": "keep-mcp"},
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "sk-ant-oat01-B_FRESH_GEN2",
			"refresh_token": "sk-ant-ort01-B_FRESH_GEN2",
			"expires_in":    3600,
		})
	}))
	defer srv.Close()
	te.prov.tokenURL = srv.URL

	snapB2, err := te.prov.RefreshAccount(ctx, recB.ID, false)
	if err != nil {
		t.Fatalf("RefreshAccount (isActive=false -> active mid-POST): %v", err)
	}
	// Live MUST now hold B's fresh successor (NOT the spent grant) and preserve mcpOAuth!
	liveAfterRefresh := te.readJSONMap(t, cp.CredentialsFile)
	if liveAfterRefresh["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-B_FRESH_GEN2" {
		t.Fatalf("live credentials left holding spent token after mid-POST activation: %v", liveAfterRefresh)
	}
	if liveAfterRefresh["mcpOAuth"].(map[string]any)["srv"] != "keep-mcp" {
		t.Fatal("mcpOAuth lost during refresh live sync")
	}
	// Verify spent ancestor hash (SHA-256, never raw token) is recorded on B's snapshot.
	if !snapB2.IsSpentAncestor(recB.Fingerprint) {
		t.Fatalf("expected spent ancestor hash recorded on snapshot: %+v", snapB2.SpentAncestorHashes)
	}
	for _, h := range snapB2.SpentAncestorHashes {
		if strings.Contains(h, "B_SPENT") {
			t.Fatalf("raw token stored in SpentAncestorHashes: %q", h)
		}
	}

	// 3. Re-install B's known spent ancestor token into live (with matching uuid-b!),
	//    then switch B -> A: outgoing classification MUST reject the spent ancestor,
	//    quarantine it, and NEVER overwrite B's newer Gen2 vault successor!
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_OLD", "sk-ant-ort01-B_SPENT", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, []string{"user:profile"}),
		"mcpOAuth":      map[string]any{"srv": "keep-mcp"},
	})
	swRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch from stale-ancestor live B -> A: %v", err)
	}
	if !strings.Contains(strings.Join(swRes.Warnings, " "), "spent ancestor") {
		t.Fatalf("expected spent ancestor warning, got %v", swRes.Warnings)
	}
	snapBCheck, err := te.prov.readSnapshot(recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	oauthBCheck, _ := snapBCheck.ParseOAuth()
	if oauthBCheck.RefreshToken != "sk-ant-ort01-B_FRESH_GEN2" {
		t.Fatalf("vault successor was overwritten by spent ancestor token: %+v", oauthBCheck)
	}

	// Self-switch to B when live holds B's spent ancestor must heal live to Gen2!
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_OLD", "sk-ant-ort01-B_SPENT", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, []string{"user:profile"}),
	})
	healRes, err := te.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || !healRes.Switched {
		t.Fatalf("expected self-switch to heal stale ancestor live token, got %+v %v", healRes, err)
	}
	healed := te.readJSONMap(t, cp.CredentialsFile)
	if healed["claudeAiOauth"].(map[string]any)["refreshToken"] != "sk-ant-ort01-B_FRESH_GEN2" {
		t.Fatalf("live not healed to newer successor: %v", healed)
	}

	// 4. RecoverJournal re-reads under ToolLock (no-op when already cleared) and
	//    preserves pending journal when restore fails.
	stalePassedEntry := store.JournalEntry{
		Provider: ProviderName,
		Phase:    "mutating",
		TargetID: recA.ID,
		Surfaces: []store.SurfaceJournal{
			{Surface: surfaceCreds, Path: cp.CredentialsFile, Existed: true, BackupPath: "backups/does-not-exist.enc"},
		},
	}
	// On-disk journal is absent -> RecoverJournal re-reads under ToolLock and returns nil (no TOCTOU).
	if err := te.prov.RecoverJournal(ctx, stalePassedEntry); err != nil {
		t.Fatalf("expected RecoverJournal to be no-op when journal already cleared, got %v", err)
	}

	// On-disk journal points to missing backup -> restore fails AND journal stays pending on disk!
	if err := te.vault.BeginJournal(stalePassedEntry); err != nil {
		t.Fatal(err)
	}
	if err := te.prov.RecoverJournal(ctx, stalePassedEntry); err == nil {
		t.Fatal("expected RecoverJournal error for missing backup")
	}
	pendingAfterFail, _, pErr := te.prov.pendingClaudeJournal()
	if pErr != nil || pendingAfterFail == nil {
		t.Fatalf("expected pending journal preserved when restore fails, got %+v %v", pendingAfterFail, pErr)
	}
	_ = te.prov.commitClaudeJournal()
}
