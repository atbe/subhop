package claude

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClaudeHonestUserAgentRefreshScope429AndHaikuProbe(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	te.prov.SetVersion("v0.2.3")

	var (
		mu             sync.Mutex
		seenUA         = map[string]string{}
		seenRefreshReq tokenRefreshRequest
		seenHaikuBody  map[string]any
		refresh429     atomic.Bool
		usageCalls     atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUA[r.URL.Path] = r.Header.Get("User-Agent")
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/oauth/profile":
			_, _ = w.Write([]byte(`{"account":{"uuid":"uuid-ua","email":"ua@example.com"},"organization":{"uuid":"org-ua","name":"Test"}}`))
		case "/v1/oauth/token":
			body, _ := io.ReadAll(r.Body)
			var req tokenRefreshRequest
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			seenRefreshReq = req
			mu.Unlock()
			if refresh429.Load() {
				w.Header().Set("Retry-After", "90")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limit_error"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"sk-ant-oat01-NEW","refresh_token":"sk-ant-ort01-NEW","expires_in":3600,"scope":"user:profile user:inference"}`))
		case "/api/oauth/usage":
			usageCalls.Add(1)
			_, _ = w.Write([]byte(`{"five_hour":{"utilization":25.0}}`))
		case "/v1/messages":
			body, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			mu.Lock()
			seenHaikuBody = m
			mu.Unlock()
			w.Header().Set("anthropic-ratelimit-unified-5h-utilization", "0.3")
			_, _ = w.Write([]byte(`{"id":"msg_1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	te.prov.profileURL = srv.URL + "/api/oauth/profile"
	te.prov.tokenURL = srv.URL + "/v1/oauth/token"
	te.prov.usageURL = srv.URL + "/api/oauth/usage"
	te.prov.messagesURL = srv.URL + "/v1/messages"
	te.prov.httpClient = srv.Client()

	// 1. FetchProfile sends honest subhop/0.2.3 UA.
	if _, err := te.prov.FetchProfile(ctx, "sk-ant-oat01-LIVE", "hash-1"); err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}

	// 2. Refresh with empty scopes falls back to DefaultClaudeOAuthScopes + handles HTTP 429 cleanly without quarantining.
	pastExp := te.now.Add(-5 * time.Minute).UnixMilli()
	refExp := te.now.Add(30 * 24 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-EXP", "sk-ant-ort01-RT1", "uuid-ua", "org-ua", "ua@example.com", "max", pastExp, refExp, nil),
	})
	rec, err := te.prov.CaptureLive(ctx, "ua-acct")
	if err != nil {
		t.Fatal(err)
	}

	refresh429.Store(true)
	_, err = te.prov.RefreshAccount(ctx, rec.ID, false)
	var rle *RateLimitError
	if !errors.As(err, &rle) || rle.RetryAfter != 90*time.Second {
		t.Fatalf("expected RateLimitError with RetryAfter=90s, got %v", err)
	}
	reg, _ := te.vault.LoadRegistry()
	gotRec, _ := reg.FindAccount(ProviderName, rec.ID)
	if gotRec.Quarantined {
		t.Fatal("HTTP 429 on refresh must NOT quarantine account")
	}
	if intent, _ := te.vault.ReadRefreshIntent(ProviderName, rec.ID); intent != nil {
		t.Fatal("HTTP 429 on refresh must clear RefreshIntent")
	}
	mu.Lock()
	if seenRefreshReq.Scope != DefaultClaudeOAuthScopes {
		t.Fatalf("expected fallback refresh scopes %q, got %q", DefaultClaudeOAuthScopes, seenRefreshReq.Scope)
	}
	mu.Unlock()

	// 3. Refresh via FetchQuotaWithForce on 429 records 429 backoff in UsageCache so subsequent force=true is blocked.
	snap429, err := te.prov.FetchQuotaWithForce(ctx, rec, false, true)
	if err == nil || snap429.BackoffUntil == nil {
		t.Fatalf("expected 429 error + BackoffUntil from FetchQuotaWithForce, got snap=%+v err=%v", snap429, err)
	}
	refresh429.Store(false)
	// Still inside 90s+15s 429 backoff: even force=true MUST return cached backoff without hitting usage or token endpoints.
	callsBefore := usageCalls.Load()
	snapBlocked, err := te.prov.FetchQuotaWithForce(ctx, rec, false, true)
	if err != nil {
		t.Fatalf("expected cached backoff response without error, got %v", err)
	}
	if snapBlocked.Source != "cache" || snapBlocked.BackoffUntil == nil || usageCalls.Load() != callsBefore {
		t.Fatalf("force=true must honor active 429 backoff, got snap=%+v", snapBlocked)
	}

	// 4. Fresh account refresh succeeds with explicit scopes and fetches usage with honest UA.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-EXP2", "sk-ant-ort01-RT2", "uuid-ua2", "org-ua2", "ua2@example.com", "max", pastExp, refExp, []string{"user:profile", "user:inference"}),
	})
	rec2, err := te.prov.CaptureLive(ctx, "ua-acct-2")
	if err != nil {
		t.Fatal(err)
	}
	snapOK, err := te.prov.FetchQuotaWithForce(ctx, rec2, false, true)
	if err != nil || snapOK.Source != "api" {
		t.Fatalf("expected fresh api quota on refresh+usage, got snap=%+v err=%v", snapOK, err)
	}
	mu.Lock()
	if seenRefreshReq.Scope != "user:profile user:inference" {
		t.Fatalf("expected explicit scopes 'user:profile user:inference', got %q", seenRefreshReq.Scope)
	}
	mu.Unlock()

	// 5. Opt-in Haiku header probe sends honest UA, undated model, and Claude Code system prompt.
	futureExp := te.now.Add(2 * time.Hour).UnixMilli()
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-SETUP", "", "uuid-setup-2", "org-s2", "s2@example.com", "pro", futureExp, 0, []string{"user:inference"}),
	})
	recSetup, err := te.prov.CaptureLive(ctx, "setup-v023")
	if err != nil {
		t.Fatal(err)
	}
	te.prov.enableHeaderProbe = true
	if _, err := te.prov.FetchQuotaWithForce(ctx, recSetup, false, true); err != nil {
		t.Fatalf("haiku probe failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/api/oauth/profile", "/v1/oauth/token", "/api/oauth/usage", "/v1/messages"} {
		if got := seenUA[path]; got != "subhop/0.2.3" {
			t.Fatalf("expected honest UA subhop/0.2.3 on %s, got %q", path, got)
		}
		if strings.Contains(seenUA[path], "claude-code") {
			t.Fatalf("must not spoof claude-code UA on %s: %q", path, seenUA[path])
		}
	}
	if seenHaikuBody["model"] != DefaultHaikuProbeModel || DefaultHaikuProbeModel != "claude-haiku-4-5" {
		t.Fatalf("expected undated haiku model claude-haiku-4-5, got %v", seenHaikuBody["model"])
	}
	if seenHaikuBody["system"] != HaikuProbeSystemPrompt {
		t.Fatalf("expected haiku system prompt %q, got %v", HaikuProbeSystemPrompt, seenHaikuBody["system"])
	}
}

func TestClaudeDoctorDuplicateLineageAndOAuthTokenEnv(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	exp := te.now.Add(2 * time.Hour).UnixMilli()
	refExp := te.now.Add(30 * 24 * time.Hour).UnixMilli()

	// Capture two distinct accounts, then simulate a duplicated single-use refresh token
	// (e.g. from copying or importing the same Claude credential into two slots).
	sharedRT := "sk-ant-ort01-DUPLICATE_LINEAGE_SECRET"
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A", sharedRT, "uuid-dup-a", "org-a", "a@example.com", "max", exp, refExp, []string{"user:profile"}),
	})
	if _, err := te.prov.CaptureLive(ctx, "acct-a"); err != nil {
		t.Fatal(err)
	}
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B", "sk-ant-ort01-DISTINCT_B", "uuid-dup-b", "org-b", "b@example.com", "max", exp, refExp, []string{"user:profile"}),
	})
	recB, err := te.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := te.prov.readSnapshot(recB.ID)
	if err != nil {
		t.Fatal(err)
	}
	patchedB, err := patchOAuthJSON(snapB.ClaudeAiOAuth, func(m map[string]any) {
		m["refreshToken"] = sharedRT
	})
	if err != nil {
		t.Fatal(err)
	}
	snapB.ClaudeAiOAuth = patchedB
	if err := te.prov.writeSnapshot(snapB); err != nil {
		t.Fatal(err)
	}

	reg, err := te.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	checks := te.prov.Doctor(ctx, reg)
	var dupCheck *struct {
		Status string
		Detail string
	}
	for _, c := range checks {
		if c.Name == "claude.duplicate_lineage" {
			dupCheck = &struct {
				Status string
				Detail string
			}{Status: c.Status, Detail: c.Detail}
		}
	}
	if dupCheck == nil {
		t.Fatal("missing claude.duplicate_lineage doctor check")
	}
	if dupCheck.Status != "warn" {
		t.Fatalf("expected warn on duplicate refresh token lineage, got %+v", dupCheck)
	}
	if strings.Contains(dupCheck.Detail, sharedRT) {
		t.Fatalf("doctor check leaked refresh token: %q", dupCheck.Detail)
	}
	if !strings.Contains(dupCheck.Detail, "acct-a") || !strings.Contains(dupCheck.Detail, "acct-b") {
		t.Fatalf("expected both account labels in duplicate lineage warning, got %q", dupCheck.Detail)
	}

	// Separate env check: CLAUDE_CODE_OAUTH_TOKEN triggers warn even with distinct tokens.
	te2 := newTestEnv(t)
	te2.prov.envLookup = func(k string) (string, bool) {
		if k == "CLAUDE_CODE_OAUTH_TOKEN" {
			return "sk-ant-oat01-ENV_SHARED", true
		}
		return "", false
	}
	checks2 := te2.prov.Doctor(ctx, nil)
	foundEnvWarn := false
	for _, c := range checks2 {
		if c.Name == "claude.duplicate_lineage" && c.Status == "warn" && strings.Contains(c.Detail, "CLAUDE_CODE_OAUTH_TOKEN") {
			foundEnvWarn = true
		}
	}
	if !foundEnvWarn {
		t.Fatalf("expected claude.duplicate_lineage warn when CLAUDE_CODE_OAUTH_TOKEN is set, got %+v", checks2)
	}
}
