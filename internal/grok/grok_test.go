package grok

import (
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, _ := json.Marshal(claims)
	return hdr + "." + base64.RawURLEncoding.EncodeToString(body) + ".sig"
}

func makeCombinedAuthJSON(email, xaiUserID, teamID, xaiKey, xaiRT, cursorUserID, cursorKey, cursorRT string, xaiExp time.Time) []byte {
	xaiScope := "https://auth.x.ai::b1a00492-073a-47ea-816f-4c329264a828"
	if xaiKey == "" {
		xaiKey = makeTestJWT(map[string]any{
			"sub":   xaiUserID,
			"email": email,
			"exp":   xaiExp.Unix(),
		})
	}
	if cursorKey == "" {
		cursorKey = makeTestJWT(map[string]any{
			"sub": cursorUserID,
			"exp": xaiExp.Add(30 * 24 * time.Hour).Unix(),
		})
	}
	doc := map[string]any{
		xaiScope: map[string]any{
			"key":            xaiKey,
			"refresh_token":  xaiRT,
			"expires_at":     xaiExp.UTC().Format(time.RFC3339),
			"email":          email,
			"user_id":        xaiUserID,
			"principal_id":   "princ-" + xaiUserID,
			"team_id":        teamID,
			"oidc_issuer":    "https://auth.x.ai",
			"oidc_client_id": "b1a00492-073a-47ea-816f-4c329264a828",
		},
		"cursor::session": map[string]any{
			"key":           cursorKey,
			"refresh_token": cursorRT,
			"user_id":       cursorUserID,
			"email":         nil,
			"expires_at":    xaiExp.Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"api_origin":    "https://api2.cursor.sh",
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n')
}

func newTestGrokProvider(t *testing.T) (*Provider, GrokPaths, config.Paths, *store.Vault) {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	grokHome := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokHome, 0o700); err != nil {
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
	p.envLookup = func(key string) (string, bool) {
		if key == "GROK_HOME" {
			return grokHome, true
		}
		return "", false
	}
	p.envList = func() []string {
		return []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GROK_HOME=" + grokHome}
	}
	return p, p.grokPaths(), paths, vault
}

func TestResolveGrokPaths(t *testing.T) {
	gp := ResolveGrokPaths("/Users/tester", func(string) (string, bool) { return "", false })
	if gp.GrokHome != "/Users/tester/.grok" {
		t.Fatalf("default GrokHome = %q", gp.GrokHome)
	}
	if gp.AuthFile != "/Users/tester/.grok/auth.json" {
		t.Fatalf("default AuthFile = %q", gp.AuthFile)
	}
	if gp.AuthLockFile != "/Users/tester/.grok/auth.json.lock" {
		t.Fatalf("default AuthLockFile = %q", gp.AuthLockFile)
	}

	gpEnv := ResolveGrokPaths("/Users/tester", func(k string) (string, bool) {
		if k == "GROK_HOME" {
			return "~/custom-grok", true
		}
		return "", false
	})
	if gpEnv.GrokHome != "/Users/tester/custom-grok" {
		t.Fatalf("tilde GrokHome = %q", gpEnv.GrokHome)
	}
}

func TestParseAuthJSONVariants(t *testing.T) {
	now := time.Now().UTC()
	combined := makeCombinedAuthJSON("alice@example.com", "user-1", "team-1", "", "xai-rt-1", "github|111", "", "cur-rt-1", now.Add(time.Hour))
	parsed, err := ParseAuthJSON(combined)
	if err != nil {
		t.Fatalf("ParseAuthJSON combined: %v", err)
	}
	if parsed.IsWiped() || parsed.IsAPIKeyMode() {
		t.Fatalf("expected active subscription mode, got %+v", parsed)
	}
	if parsed.EffectiveEmail() != "alice@example.com" {
		t.Fatalf("email = %q", parsed.EffectiveEmail())
	}
	if parsed.EffectiveSubject() != "user-1" {
		t.Fatalf("subject = %q", parsed.EffectiveSubject())
	}
	if parsed.EffectiveOrgID() != "team-1" {
		t.Fatalf("orgID = %q", parsed.EffectiveOrgID())
	}
	if parsed.EffectiveAuthMethod() != AuthMethodSubscription {
		t.Fatalf("auth method = %q", parsed.EffectiveAuthMethod())
	}

	// API-key mode.
	apiRaw, err := BuildAPIKeyAuthJSON("xai-test-api-key-1234567890", now)
	if err != nil {
		t.Fatalf("BuildAPIKeyAuthJSON: %v", err)
	}
	apiParsed, err := ParseAuthJSON(apiRaw)
	if err != nil {
		t.Fatalf("ParseAuthJSON api key: %v", err)
	}
	if !apiParsed.IsAPIKeyMode() || apiParsed.IsWiped() {
		t.Fatalf("expected API key mode, got %+v", apiParsed)
	}
	if apiParsed.EffectiveAuthMethod() != AuthMethodAPIKey {
		t.Fatalf("api auth method = %q", apiParsed.EffectiveAuthMethod())
	}

	// Wiped empty object.
	wiped, err := ParseAuthJSON([]byte(`{}`))
	if err != nil {
		t.Fatalf("ParseAuthJSON empty: %v", err)
	}
	if !wiped.IsWiped() {
		t.Fatalf("expected empty {} to be wiped")
	}

	// Corrupt JSON.
	if _, err := ParseAuthJSON([]byte(`{not json`)); err == nil {
		t.Fatalf("expected error on corrupt JSON")
	}
}

func TestCaptureSwitchAndRecoveryLifecycle(t *testing.T) {
	p, gp, _, vault := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	// Mock GetMe to enrich plan metadata.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/GetMe"):
			_, _ = w.Write([]byte(`{"email":"alice@example.com","membershipType":"supergrok","authId":"github|111"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+dashboardUsagePath, srv.URL+dashboardGetMePath)
	p.SetHTTPClient(srv.Client())

	// Seed live account A and capture.
	authA := makeCombinedAuthJSON("alice@example.com", "user-a", "team-a", "", "xai-rt-a", "github|111", "", "cur-rt-a", now.Add(time.Hour))
	if err := os.WriteFile(gp.AuthFile, authA, 0o600); err != nil {
		t.Fatal(err)
	}
	// Write companion SuperGrok cache files to verify Switch clears them.
	_ = os.WriteFile(gp.SubTokenFile, []byte(`{"token":"stale-a"}`), 0o600)
	_ = os.WriteFile(gp.SubRouteFile, []byte(`{"route":"stale-a"}`), 0o600)

	recA, err := p.CaptureLive(ctx, "main")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}
	if recA.Email != "alice@example.com" || recA.Plan != "supergrok" || recA.Alias != "main" {
		t.Fatalf("unexpected recA: %+v", recA)
	}

	// InspectLive matches A.
	reg, err := vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	live, err := p.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if !live.Found || live.MatchedID != recA.ID {
		t.Fatalf("expected live match %s, got %+v", recA.ID, live)
	}

	// Seed live account B and capture.
	authB := makeCombinedAuthJSON("bob@example.com", "user-b", "team-b", "", "xai-rt-b", "github|222", "", "cur-rt-b", now.Add(time.Hour))
	if err := os.WriteFile(gp.AuthFile, authB, 0o600); err != nil {
		t.Fatal(err)
	}
	recB, err := p.CaptureLive(ctx, "work")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	// Idempotent no-op switch to already-active B.
	noopRes, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("idempotent switch: %v", err)
	}
	if noopRes.Switched {
		t.Fatalf("expected idempotent no-op switch, got %+v", noopRes)
	}

	// Simulate outgoing token rotation on B before switching to A.
	authBRotated := makeCombinedAuthJSON("bob@example.com", "user-b", "team-b", "", "xai-rt-b-rotated", "github|222", "", "cur-rt-b-rotated", now.Add(2*time.Hour))
	if err := os.WriteFile(gp.AuthFile, authBRotated, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(gp.SubTokenFile, []byte(`{"token":"stale-b"}`), 0o600)
	_ = os.WriteFile(gp.SubRouteFile, []byte(`{"route":"stale-b"}`), 0o600)

	// Switch from B -> A.
	swRes, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch B -> A: %v", err)
	}
	if !swRes.Switched || swRes.FromID != recB.ID || swRes.ToID != recA.ID {
		t.Fatalf("unexpected switch result: %+v", swRes)
	}
	// Companion route/subscription caches must be removed on switch.
	if _, err := os.Stat(gp.SubTokenFile); !os.IsNotExist(err) {
		t.Fatalf("expected subscription token cache to be cleared on switch")
	}
	if _, err := os.Stat(gp.SubRouteFile); !os.IsNotExist(err) {
		t.Fatalf("expected subscription route cache to be cleared on switch")
	}
	// Verify outgoing rotated token for B was preserved in B's vault snapshot.
	snapB, err := p.readSnapshot(recB.ID)
	if err != nil {
		t.Fatalf("readSnapshot B: %v", err)
	}
	if !strings.Contains(string(snapB.AuthJSON), "xai-rt-b-rotated") {
		t.Fatalf("expected rotated refresh token to be captured into B snapshot")
	}

	// Corrupt live auth.json blocks switch without --force, succeeds with --force and quarantines.
	if err := os.WriteFile(gp.AuthFile, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected switch to refuse corrupt live auth.json without --force")
	}
	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{Force: true}); err != nil {
		t.Fatalf("expected --force switch over corrupt auth.json to succeed: %v", err)
	}

	// Write failure rollback restores previous live file.
	origLive, err := os.ReadFile(gp.AuthFile)
	if err != nil {
		t.Fatal(err)
	}
	p.writeFileAtomic = func(path string, _ []byte, _ os.FileMode) error {
		if path == gp.AuthFile {
			return errors.New("simulated disk full")
		}
		return store.WriteFileAtomic(path, origLive, 0o600)
	}
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected switch write error")
	}
	p.writeFileAtomic = store.WriteFileAtomic
	afterFail, err := os.ReadFile(gp.AuthFile)
	if err != nil || string(afterFail) != string(origLive) {
		t.Fatalf("expected live auth.json to remain intact after write failure")
	}

	// RecoverJournal roll-forward when live already matches target.
	jEntry := store.JournalEntry{
		Provider:   ProviderName,
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
	}
	if err := vault.BeginJournal(jEntry); err != nil {
		t.Fatal(err)
	}
	if err := p.RecoverJournal(ctx, jEntry); err != nil {
		t.Fatalf("RecoverJournal: %v", err)
	}
	if pending, err := vault.PendingJournalFor(ProviderName); err != nil || pending != nil {
		t.Fatalf("expected pending journal cleared after recovery, got %+v err=%v", pending, err)
	}
}

func TestFetchQuotaDashboardAndCLIFallbackAndRateLimit(t *testing.T) {
	p, gp, _, _ := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }
	p.usageCache.SetClock(func() time.Time { return now })

	var mode atomic.Int32 // 0=200, 1=429, 2=404(fallback to CLI), 3=401
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/GetMe") {
			_, _ = w.Write([]byte(`{"email":"quota@example.com","membershipType":"pro"}`))
			return
		}
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{
				"billingCycleStart": "1798761600000",
				"billingCycleEnd": "1801440000000",
				"planUsage": {"totalPercentUsed": 27.5, "autoPercentUsed": 20.0, "apiPercentUsed": 7.5}
			}`))
		case 1:
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
		case 2:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case 3:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token secret-cursor-tok-999"}`))
		}
	}))
	defer srv.Close()
	p.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+dashboardUsagePath, srv.URL+dashboardGetMePath)
	p.SetHTTPClient(srv.Client())

	authRaw := makeCombinedAuthJSON("quota@example.com", "user-q", "team-q", "", "xai-rt-q", "github|333", "secret-cursor-tok-999", "cur-rt-q", now.Add(time.Hour))
	if err := os.WriteFile(gp.AuthFile, authRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := p.CaptureLive(ctx, "q")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// 1. Direct Connect-RPC 200 OK.
	snap, err := p.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("FetchQuota 200: %v", err)
	}
	if snap.BindingRemPct == nil || *snap.BindingRemPct != 72.5 {
		t.Fatalf("expected 72.5%% remaining, got %+v", snap)
	}
	if len(snap.Buckets) != 1 || snap.Buckets[0].Group != "grok" {
		t.Fatalf("unexpected buckets: %+v", snap.Buckets)
	}

	// 2. Cache hit without force.
	cached, err := p.FetchQuotaWithForce(ctx, rec, true, false)
	if err != nil || cached.Source != "cache" {
		t.Fatalf("expected cache hit, got source=%q err=%v", cached.Source, err)
	}

	// 3. 404 fallback to fake `grok usage --json` binary.
	if runtime.GOOS != "windows" {
		fakeBin := filepath.Join(t.TempDir(), "grok")
		script := "#!/bin/sh\necho '{\"planName\":\"SuperGrok\",\"usedPercent\":40,\"resetsAt\":\"2027-02-01T00:00:00Z\"}'\n"
		if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		p.SetGrokBin(fakeBin)
		mode.Store(2)
		now = now.Add(10 * time.Minute)
		cliSnap, err := p.FetchQuotaWithForce(ctx, rec, true, true)
		if err != nil {
			t.Fatalf("FetchQuota CLI fallback: %v", err)
		}
		if cliSnap.BindingRemPct == nil || *cliSnap.BindingRemPct != 60 {
			t.Fatalf("expected 60%% remaining from CLI fallback, got %+v", cliSnap)
		}
	}

	// 4. 401 redacts bearer secret.
	mode.Store(3)
	now = now.Add(10 * time.Minute)
	_, err = p.FetchQuotaWithForce(ctx, rec, true, true)
	if err == nil {
		t.Fatalf("expected 401 error")
	}
	if strings.Contains(err.Error(), "secret-cursor-tok-999") {
		t.Fatalf("secret leaked in error message: %v", err)
	}

	// 5. 429 records Retry-After backoff and serves stale cached value.
	mode.Store(1)
	now = now.Add(10 * time.Minute)
	staleSnap, err := p.FetchQuotaWithForce(ctx, rec, true, true)
	if err == nil || !staleSnap.Stale || staleSnap.BackoffUntil == nil {
		t.Fatalf("expected stale snapshot with backoff on 429, got snap=%+v err=%v", staleSnap, err)
	}
}

func TestRefreshXAIAccountAndAPIKeyAndDoctor(t *testing.T) {
	p, gp, _, vault := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/token"):
			_, _ = w.Write([]byte(`{"access_token":"new-xai-access-jwt","refresh_token":"new-xai-refresh-tok","expires_in":3600}`))
		case strings.HasSuffix(r.URL.Path, "/GetMe"):
			_, _ = w.Write([]byte(`{"email":"ref@example.com","membershipType":"free"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+dashboardUsagePath, srv.URL+dashboardGetMePath)
	p.SetHTTPClient(srv.Client())

	authRaw := makeCombinedAuthJSON("ref@example.com", "user-r", "team-r", "", "old-xai-rt", "github|444", "", "cur-rt-keep", now.Add(2*time.Minute))
	if err := os.WriteFile(gp.AuthFile, authRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := p.CaptureLive(ctx, "ref")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// Refresh xAI OIDC token while preserving cursor::session.
	refreshed, err := p.RefreshXAIAccount(ctx, rec.ID, true)
	if err != nil {
		t.Fatalf("RefreshXAIAccount: %v", err)
	}
	parsedRef, err := refreshed.ParseAuth()
	if err != nil {
		t.Fatalf("ParseAuth refreshed: %v", err)
	}
	if parsedRef.XAIAccessToken != "new-xai-access-jwt" || parsedRef.XAIRefreshToken != "new-xai-refresh-tok" {
		t.Fatalf("xAI tokens not updated: %+v", parsedRef)
	}
	if parsedRef.CursorRefreshToken != "cur-rt-keep" {
		t.Fatalf("cursor::session was clobbered during xAI refresh: %+v", parsedRef)
	}
	// Live auth.json should also be updated because isActive=true.
	liveBytes, err := os.ReadFile(gp.AuthFile)
	if err != nil || !strings.Contains(string(liveBytes), "new-xai-refresh-tok") {
		t.Fatalf("expected refreshed token synced to live auth.json")
	}

	// AddAPIKey + pay-as-you-go quota.
	apiRec, err := p.AddAPIKey(ctx, "xai-paygo-secret-key-999999", "paygo")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}
	apiQ, err := p.FetchQuotaWithForce(ctx, apiRec, false, false)
	if err != nil || apiQ.Plan != "api-key" {
		t.Fatalf("expected api-key quota, got %+v err=%v", apiQ, err)
	}

	// RebuildAccountFromSnapshot.
	snapBytes, err := json.Marshal(refreshed)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := p.RebuildAccountFromSnapshot(rec.ID, snapBytes)
	if err != nil || rebuilt.Email != "ref@example.com" {
		t.Fatalf("RebuildAccountFromSnapshot: rec=%+v err=%v", rebuilt, err)
	}

	// Doctor checks and permission targets.
	reg, err := vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	checks := p.Doctor(ctx, reg)
	if len(checks) == 0 {
		t.Fatalf("expected non-empty doctor checks")
	}
	if len(p.DoctorPermissionTargets()) == 0 {
		t.Fatalf("expected doctor permission targets")
	}
}

func TestIsolatedLoginAndRunIsolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake grok binary is unix-only")
	}
	p, gp, _, _ := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"email":"login@example.com","membershipType":"pro"}`))
	}))
	defer srv.Close()
	p.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+dashboardUsagePath, srv.URL+dashboardGetMePath)
	p.SetHTTPClient(srv.Client())

	loginAuth := makeCombinedAuthJSON("login@example.com", "user-login", "team-l", "", "xai-rt-login", "github|555", "", "cur-rt-login", now.Add(time.Hour))
	rotAuth := makeCombinedAuthJSON("login@example.com", "user-login", "team-l", "", "xai-rt-login-rot", "github|555", "", "cur-rt-login-rot", now.Add(2*time.Hour))

	fakeDir := t.TempDir()
	authSeedFile := filepath.Join(fakeDir, "login-auth.json")
	rotSeedFile := filepath.Join(fakeDir, "rot-auth.json")
	_ = os.WriteFile(authSeedFile, loginAuth, 0o600)
	_ = os.WriteFile(rotSeedFile, rotAuth, 0o600)

	fakeBin := filepath.Join(fakeDir, "grok")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "login" ]; then
  mkdir -p "$GROK_HOME"
  cp %q "$GROK_HOME/auth.json"
  exit 0
fi
if [ "$1" = "--rotate-test" ]; then
  cp %q "$GROK_HOME/auth.json"
  exit 0
fi
exit 0
`, authSeedFile, rotSeedFile)
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p.SetGrokBin(fakeBin)

	// Isolated Login does NOT touch live ~/.grok/auth.json.
	rec, err := p.Login(ctx, provider.LoginOptions{Alias: "iso"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if rec.Email != "login@example.com" || rec.Alias != "iso" {
		t.Fatalf("unexpected login rec: %+v", rec)
	}
	if _, err := os.Stat(gp.AuthFile); !os.IsNotExist(err) {
		t.Fatalf("isolated login must not touch live auth.json")
	}

	// RunIsolated executes with isolated GROK_HOME and syncs rotated tokens back into vault.
	code, err := p.RunIsolated(ctx, rec, []string{"--rotate-test"}, true)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated: code=%d err=%v", code, err)
	}
	snap, err := p.readSnapshot(rec.ID)
	if err != nil {
		t.Fatalf("readSnapshot after RunIsolated: %v", err)
	}
	if !strings.Contains(string(snap.AuthJSON), "xai-rt-login-rot") {
		t.Fatalf("expected RunIsolated to sync rotated auth.json back into vault snapshot")
	}
}

func TestClassifyOutgoingAndUtilities(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	rawA := makeCombinedAuthJSON("a@example.com", "sub-a", "team-a", "", "rt-a", "github|1", "", "crt-a", now.Add(time.Hour))
	parsedA, _ := ParseAuthJSON(rawA)
	fpA := CredentialFingerprint(parsedA, rawA)
	snapA := &Snapshot{SchemaVersion: 1, AccountID: "acct-a", AuthJSON: rawA}
	snapA.RecordSpentAncestor("spent-fp-1")
	recA := store.AccountRecord{ID: "acct-a", Provider: ProviderName, Subject: "sub-a", OrgID: "team-a", Email: "a@example.com", Fingerprint: fpA}

	if c := ClassifyOutgoing(nil, &recA, snapA, nil); c.Class != ClassAbsent {
		t.Fatalf("nil live = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Corrupt: true}, &recA, snapA, nil); c.Class != ClassCorrupt {
		t.Fatalf("corrupt live = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: ParsedAuth{}}, &recA, snapA, nil); c.Class != ClassWiped {
		t.Fatalf("wiped live = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedA, Fingerprint: fpA}, &recA, snapA, nil); c.Class != ClassOwnBytes || !c.SafeToCapture() {
		t.Fatalf("unchanged live = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedA, Fingerprint: "spent-fp-1"}, &recA, snapA, nil); c.Class != ClassStaleAncestor {
		t.Fatalf("stale ancestor = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedA, Fingerprint: "rotated-fp-2"}, &recA, snapA, nil); c.Class != ClassOwnRotated || !c.SafeToCapture() {
		t.Fatalf("rotated same = %+v", c)
	}
	rawOther := makeCombinedAuthJSON("other@example.com", "sub-other", "team-other", "", "rt-o", "github|9", "", "crt-o", now.Add(time.Hour))
	parsedOther, _ := ParseAuthJSON(rawOther)
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedOther, Fingerprint: "other-fp"}, &recA, snapA, nil); c.Class != ClassForeign {
		t.Fatalf("foreign live = %+v", c)
	}
	otherAcct := store.AccountRecord{ID: "acct-b", Provider: ProviderName, Subject: "sub-other", Email: "other@example.com"}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedOther, Fingerprint: "other-fp"}, &recA, snapA, []store.AccountRecord{recA, otherAcct}); c.Class != ClassForeign {
		t.Fatalf("other known = %+v", c)
	}

	// parseEpochMillisAny and parseRetryAfter.
	if ts := parseEpochMillisAny("1801440000000"); ts == nil || ts.Unix() != 1801440000 {
		t.Fatalf("parseEpochMillisAny string failed: %v", ts)
	}
	if ts := parseEpochMillisAny(float64(1801440000000)); ts == nil || ts.Unix() != 1801440000 {
		t.Fatalf("parseEpochMillisAny float failed: %v", ts)
	}
	if d := parseRetryAfter("90", now); d != 90*time.Second {
		t.Fatalf("parseRetryAfter seconds = %v", d)
	}
	if d := parseRetryAfter(now.Add(2*time.Minute).Format(http.TimeFormat), now); d != 2*time.Minute {
		t.Fatalf("parseRetryAfter http date = %v", d)
	}
	if !isTerminalOAuthFailure(400, `{"error":"invalid_grant"}`) {
		t.Fatalf("expected invalid_grant to be terminal")
	}
	if isTerminalOAuthFailure(500, `server error`) {
		t.Fatalf("expected 500 not to be terminal")
	}
}

func TestRefreshErrorsQuarantineAndReconcile(t *testing.T) {
	p, gp, _, vault := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/GetMe") {
			_, _ = w.Write([]byte(`{"email":"q@example.com","membershipType":"pro"}`))
			return
		}
		code := int(status.Load())
		if code == 429 {
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too many requests"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	defer srv.Close()
	p.SetEndpoints(srv.URL+"/oauth2/token", srv.URL+dashboardUsagePath, srv.URL+dashboardGetMePath)
	p.SetHTTPClient(srv.Client())

	authRaw := makeCombinedAuthJSON("q@example.com", "user-err", "team-err", "", "rt-err", "github|777", "", "crt-err", now.Add(time.Minute))
	_ = os.WriteFile(gp.AuthFile, authRaw, 0o600)
	rec, err := p.CaptureLive(ctx, "errtest")
	if err != nil {
		t.Fatal(err)
	}

	// 429 returns RateLimitError without quarantining.
	status.Store(429)
	if _, err := p.RefreshXAIAccount(ctx, rec.ID, false); err == nil {
		t.Fatalf("expected 429 error")
	}
	reg, _ := vault.LoadRegistry()
	rRec, _ := reg.FindAccount(ProviderName, rec.ID)
	if rRec.Quarantined {
		t.Fatalf("429 must not quarantine account")
	}

	// 400 invalid_grant quarantines the account.
	status.Store(400)
	if _, err := p.RefreshXAIAccount(ctx, rec.ID, false); err == nil {
		t.Fatalf("expected invalid_grant error")
	}
	reg, _ = vault.LoadRegistry()
	rRec, _ = reg.FindAccount(ProviderName, rec.ID)
	if !rRec.Quarantined {
		t.Fatalf("invalid_grant must quarantine account")
	}

	// Simulate newer healthy live token written by grok CLI, then ReconcileQuarantinedLive clears quarantine.
	freshRaw := makeCombinedAuthJSON("q@example.com", "user-err", "team-err", "", "rt-fresh-new", "github|777", "", "crt-fresh-new", now.Add(2*time.Hour))
	_ = os.WriteFile(gp.AuthFile, freshRaw, 0o600)
	reconciled, err := p.ReconcileQuarantinedLive(ctx, rec.ID)
	if err != nil || !reconciled {
		t.Fatalf("ReconcileQuarantinedLive: reconciled=%v err=%v", reconciled, err)
	}
	reg, _ = vault.LoadRegistry()
	rRec, _ = reg.FindAccount(ProviderName, rec.ID)
	if rRec.Quarantined {
		t.Fatalf("expected quarantine cleared after ReconcileQuarantinedLive")
	}

	// Doctor checks with loose perms + refresh intent.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(gp.AuthFile, 0o644)
	}
	_ = vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         rec.ID,
		BeforeFingerprint: "old-fp",
		StartedAt:         now,
	})
	checks := p.Doctor(ctx, reg)
	foundIntentWarn := false
	for _, c := range checks {
		if strings.Contains(c.Name, "refresh") && c.Status != "ok" {
			foundIntentWarn = true
		}
	}
	if !foundIntentWarn {
		t.Fatalf("expected refresh intent warning in Doctor checks: %+v", checks)
	}
	_ = vault.ClearRefreshIntent(ProviderName, rec.ID)
}

func TestRecoverJournalRollbackAndCASGuards(t *testing.T) {
	p, gp, _, vault := newTestGrokProvider(t)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	authA := makeCombinedAuthJSON("a@example.com", "ua", "ta", "", "rta", "github|1", "", "crta", now.Add(time.Hour))
	authB := makeCombinedAuthJSON("b@example.com", "ub", "tb", "", "rtb", "github|2", "", "crtb", now.Add(time.Hour))

	_ = os.WriteFile(gp.AuthFile, authA, 0o600)
	recA, err := p.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(gp.AuthFile, authB, 0o600)
	recB, err := p.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}

	// CAS guard ExpectVaultActiveID mismatch skips cleanly without mutating live file.
	casRes, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{ExpectVaultActiveID: "wrong-id"})
	if err != nil || casRes.Switched {
		t.Fatalf("expected CAS guard skip, got res=%+v err=%v", casRes, err)
	}
	// DryRun switch previews switch without mutating live file.
	dryRes, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{DryRun: true})
	if err != nil || !dryRes.Switched {
		t.Fatalf("expected dry-run preview result, got res=%+v err=%v", dryRes, err)
	}
	stillB, _ := os.ReadFile(gp.AuthFile)
	if string(stillB) != string(authB) {
		t.Fatalf("dry-run switch must not mutate live auth.json")
	}

	// Rollback recovery when live does NOT match target restores backup file.
	bakPath, err := vault.SaveBackup("active", ProviderName, authA)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(gp.AuthFile, []byte(`{"partial":true}`), 0o600)
	jEntry := store.JournalEntry{
		Provider:   ProviderName,
		OutgoingID: recA.ID,
		TargetID:   recB.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{{
			Surface:                  surfaceAuthFile,
			Path:                     gp.AuthFile,
			Existed:                  true,
			BackupPath:               bakPath,
			ExpectedAfterFingerprint: "never-matches",
		}},
	}
	if err := vault.BeginJournal(jEntry); err != nil {
		t.Fatal(err)
	}
	if err := p.RecoverJournal(ctx, jEntry); err != nil {
		t.Fatalf("RecoverJournal rollback: %v", err)
	}
	restored, err := os.ReadFile(gp.AuthFile)
	if err != nil || string(restored) != string(authA) {
		t.Fatalf("expected rollback to restore authA")
	}
}

func TestGrokAdversarialRegressions(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	// 1. Coexisting cursor::api_key + OIDC subscription must stay subscription mode.
	coexistDoc := map[string]any{
		"cursor::api_key": map[string]any{
			"key":       "xai-coexisting-key-1234567890",
			"auth_mode": "api_key",
		},
		"https://auth.x.ai::client-1": map[string]any{
			"key":           makeTestJWT(map[string]any{"sub": "u-sub", "email": "sub@example.com", "exp": now.Add(time.Hour).Unix()}),
			"refresh_token": "xai-rt-sub",
			"user_id":       "u-sub",
			"team_id":       "team-1",
		},
	}
	coexistRaw, _ := json.Marshal(coexistDoc)
	parsedCoexist, err := ParseAuthJSON(coexistRaw)
	if err != nil {
		t.Fatalf("ParseAuthJSON coexist: %v", err)
	}
	if parsedCoexist.IsAPIKeyMode() || parsedCoexist.EffectiveAuthMethod() != AuthMethodSubscription {
		t.Fatalf("expected coexisting OIDC+apikey doc to remain subscription mode, got %+v", parsedCoexist)
	}

	// 2. Multiple x.ai scopes keep XAIKey synced to the scope supplying tokens.
	multiScopeDoc := map[string]any{
		"https://auth.x.ai::a-empty": map[string]any{
			"oidc_issuer": "https://auth.x.ai",
		},
		"https://auth.x.ai::z-active": map[string]any{
			"key":           makeTestJWT(map[string]any{"sub": "u-z", "email": "z@example.com", "exp": now.Add(time.Hour).Unix()}),
			"refresh_token": "xai-rt-z",
			"user_id":       "u-z",
			"oidc_issuer":   "https://auth.x.ai",
		},
	}
	multiRaw, _ := json.Marshal(multiScopeDoc)
	parsedMulti, err := ParseAuthJSON(multiRaw)
	if err != nil {
		t.Fatalf("ParseAuthJSON multi-scope: %v", err)
	}
	if parsedMulti.XAIKey != "https://auth.x.ai::z-active" || parsedMulti.XAIRefreshToken != "xai-rt-z" {
		t.Fatalf("XAIKey desynced from active scope: key=%q rt=%q", parsedMulti.XAIKey, parsedMulti.XAIRefreshToken)
	}

	// 3. ClassifyOutgoing rejects TeamID/OrgID mismatch, AuthMethod mismatch, and different API key.
	rawTeamA := makeCombinedAuthJSON("u@example.com", "same-sub", "team-a", "", "rt-a", "github|1", "", "crt-a", now.Add(time.Hour))
	parsedTeamA, _ := ParseAuthJSON(rawTeamA)
	fpTeamA := CredentialFingerprint(parsedTeamA, rawTeamA)
	snapTeamA := &Snapshot{SchemaVersion: 1, AccountID: "acct-ta", Subject: "same-sub", TeamID: "team-a", AuthMethod: AuthMethodSubscription, AuthJSON: rawTeamA}
	recTeamA := store.AccountRecord{ID: "acct-ta", Provider: ProviderName, Subject: "same-sub", OrgID: "team-a", Email: "u@example.com", AuthMethod: AuthMethodSubscription, Fingerprint: fpTeamA}

	rawTeamB := makeCombinedAuthJSON("u@example.com", "same-sub", "team-b", "", "rt-b", "github|1", "", "crt-b", now.Add(time.Hour))
	parsedTeamB, _ := ParseAuthJSON(rawTeamB)
	fpTeamB := CredentialFingerprint(parsedTeamB, rawTeamB)
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: parsedTeamB, Fingerprint: fpTeamB}, &recTeamA, snapTeamA, nil); c.Class != ClassForeign {
		t.Fatalf("different team_id must classify as ClassForeign, got %+v", c)
	}

	apiRaw1, _ := BuildAPIKeyAuthJSON("xai-key-one-1234567890", now)
	apiRaw2, _ := BuildAPIKeyAuthJSON("xai-key-two-1234567890", now)
	apiParsed1, _ := ParseAuthJSON(apiRaw1)
	apiParsed2, _ := ParseAuthJSON(apiRaw2)
	apiFP1 := CredentialFingerprint(apiParsed1, apiRaw1)
	apiFP2 := CredentialFingerprint(apiParsed2, apiRaw2)
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: apiParsed1, Fingerprint: apiFP1}, &recTeamA, snapTeamA, nil); c.Class != ClassForeign {
		t.Fatalf("auth_method mismatch must classify as ClassForeign, got %+v", c)
	}
	apiSnap1 := &Snapshot{SchemaVersion: 1, AccountID: "acct-k1", AuthMethod: AuthMethodAPIKey, AuthJSON: apiRaw1}
	apiRec1 := store.AccountRecord{ID: "acct-k1", Provider: ProviderName, AuthMethod: AuthMethodAPIKey, Fingerprint: apiFP1}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: apiParsed2, Fingerprint: apiFP2}, &apiRec1, apiSnap1, nil); c.Class != ClassForeign {
		t.Fatalf("different API key must classify as ClassForeign, got %+v", c)
	}

	// 4. syncIsolatedSessionAuthBack refuses foreign user auth and preserves original snapshot.
	p, gp, _, vault := newTestGrokProvider(t)
	ctx := context.Background()
	p.now = func() time.Time { return now }
	_ = os.WriteFile(gp.AuthFile, rawTeamA, 0o600)
	recA, err := p.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(t.TempDir(), "auth.json")
	foreignRaw := makeCombinedAuthJSON("evil@example.com", "sub-evil", "team-evil", "", "rt-evil", "github|999", "", "crt-evil", now.Add(time.Hour))
	_ = os.WriteFile(foreignPath, foreignRaw, 0o600)
	p.syncIsolatedSessionAuthBack(ctx, recA.ID, foreignPath, recA.Fingerprint)
	snapAfter, err := p.readSnapshot(recA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(snapAfter.AuthJSON), "rt-evil") {
		t.Fatalf("foreign auth must never overwrite account snapshot during isolated session sync")
	}

	// 5. Run with FollowActive=true and CrossAccountResume=false does NOT pass --resume to the second account.
	if runtime.GOOS != "windows" {
		_ = os.WriteFile(gp.AuthFile, rawTeamB, 0o600)
		recB, err := p.CaptureLive(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		// Activate recA, then run fake grok that switches active account to recB on first invocation and logs args.
		_, err = p.Switch(ctx, recA.ID, provider.SwitchOptions{})
		if err != nil {
			t.Fatal(err)
		}
		argsLog := filepath.Join(t.TempDir(), "args.log")
		fakeBin := filepath.Join(t.TempDir(), "grok")
		trigger := filepath.Join(t.TempDir(), "switch.now")
		ready := filepath.Join(t.TempDir(), "switch.done")
		script := fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\nif [ ! -f %q ]; then\n  touch %q\n  while [ ! -f %q ]; do sleep 0.01; done\nfi\nexit 0\n", argsLog, trigger, trigger, ready)
		if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		p.SetGrokBin(fakeBin)
		doneFlip := make(chan struct{})
		go func() {
			defer close(doneFlip)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(trigger); err == nil {
					reg, _ := vault.LoadRegistry()
					reg.Activate(ProviderName, recB.ID)
					_ = vault.SaveRegistry(reg)
					_ = os.WriteFile(ready, []byte("ok"), 0o600)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		code, err := p.Run(ctx, recA, provider.RunOptions{
			Args:               []string{"--model", "grok-4"},
			FollowActive:       true,
			CrossAccountResume: false,
			ResumeID:           "123e4567-e89b-12d3-a456-426614174000",
		})
		<-doneFlip
		if err != nil || code != 0 {
			t.Fatalf("Run follow-active: code=%d err=%v", code, err)
		}
		logged, _ := os.ReadFile(argsLog)
		logLines := strings.Split(strings.TrimSpace(string(logged)), "\n")
		if len(logLines) != 2 {
			t.Fatalf("expected 2 grok invocations on handoff, got %d: %q", len(logLines), string(logged))
		}
		if !strings.Contains(logLines[0], "--resume 123e4567-e89b-12d3-a456-426614174000") {
			t.Fatalf("expected first invocation to include --resume, got %q", logLines[0])
		}
		if strings.Contains(logLines[1], "--resume") {
			t.Fatalf("CrossAccountResume=false must NOT pass --resume on handoff, got %q", logLines[1])
		}
	}
}
