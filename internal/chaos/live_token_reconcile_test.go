package chaos

import (
	"context"
	"errors"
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

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/provider"
)

// TestChaosLiveTokenReconcileNativeRotationMidSession replays LiveTokenReconcile.tla's
// NativeCLIRefresh -> SubhopBeginRefresh trace across both Claude and Antigravity:
//   - Native CLI rotates live tokens on disk mid-session while vault holds older/expired gen-1.
//   - FetchQuotaWithForce MUST reconcile live gen-2 into vault, make 0 token-refresh POSTs
//     with the spent gen-1 token, and query quota with the fresh live access token.
//
// Invariant checked: NoSpentTokenPostedWhenLiveFresh, NoFalseQuarantineOfHealthyLive.
func TestChaosLiveTokenReconcileNativeRotationMidSession(t *testing.T) {
	ctx := context.Background()

	// Part 1: Claude native rotation (omitting accountUuid inside claudeAiOauth,
	// matching real ~/.claude/.credentials.json).
	cEnv := newClaudeChaosEnv(t)
	var (
		claudeRefreshPosts atomic.Int32
		mu                 sync.Mutex
		claudeUsageAuth    string
	)
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			claudeRefreshPosts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		case "/usage":
			mu.Lock()
			claudeUsageAuth = r.Header.Get("Authorization")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"five_hour":{"utilization":15.0,"resets_at":"2026-06-01T17:00:00Z"}}`))
		case "/profile":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":{"uuid":"uuid-rec","email":"rec@example.com"},"organization":{"uuid":"org-rec","name":"OrgRec"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cSrv.Close()
	cEnv.prov.SetEndpoints(cSrv.URL+"/token", cSrv.URL+"/usage", cSrv.URL+"/profile", "")
	cEnv.prov.SetHTTPClient(cSrv.Client())

	cEnv.writeLive(t,
		claude.OAuthCredential{
			AccessToken:      "sk-ant-oat01-rec-expired-gen1",
			RefreshToken:     "sk-ant-ort01-rec-spent-gen1",
			ExpiresAt:        cEnv.clock.Now().Add(-10 * time.Minute).UnixMilli(),
			SubscriptionType: "max",
		},
		claude.OAuthAccount{
			AccountUUID:      "uuid-rec",
			EmailAddress:     "rec@example.com",
			OrganizationUUID: "org-rec",
			OrganizationName: "OrgRec",
		},
		nil, nil,
	)
	cRec, err := cEnv.prov.CaptureLive(ctx, "rec-claude")
	if err != nil {
		t.Fatalf("Claude CaptureLive: %v", err)
	}

	// Native Claude silently rotates live credentials to gen-2 (without accountUuid inside claudeAiOauth).
	cEnv.writeLive(t,
		claude.OAuthCredential{
			AccessToken:      "sk-ant-oat01-rec-fresh-gen2",
			RefreshToken:     "sk-ant-ort01-rec-fresh-gen2",
			ExpiresAt:        cEnv.clock.Now().Add(55 * time.Minute).UnixMilli(),
			SubscriptionType: "max",
		},
		claude.OAuthAccount{
			AccountUUID:      "uuid-rec",
			EmailAddress:     "rec@example.com",
			OrganizationUUID: "org-rec",
			OrganizationName: "OrgRec",
		},
		nil, nil,
	)

	qSnap, err := cEnv.prov.FetchQuotaWithForce(ctx, cRec, true, true)
	if err != nil {
		t.Fatalf("Claude FetchQuotaWithForce: %v", err)
	}
	if claudeRefreshPosts.Load() != 0 {
		t.Fatalf("NoSpentTokenPostedWhenLiveFresh violated: got %d refresh POSTs", claudeRefreshPosts.Load())
	}
	mu.Lock()
	gotAuth := claudeUsageAuth
	mu.Unlock()
	if gotAuth != "Bearer sk-ant-oat01-rec-fresh-gen2" {
		t.Fatalf("expected reconciled gen-2 access token, got %q", gotAuth)
	}
	if qSnap.BindingRemPct == nil || *qSnap.BindingRemPct != 85.0 {
		t.Fatalf("unexpected Claude quota snapshot: %+v", qSnap)
	}
	reg, err := cEnv.vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	updatedRec, _ := reg.FindAccount(claude.ProviderName, cRec.ID)
	if updatedRec.Quarantined || updatedRec.Generation < 2 {
		t.Fatalf("expected healthy reconciled gen>=2 in vault, got %+v", updatedRec)
	}

	// Part 2: Antigravity native rotation mid-session.
	if runtime.GOOS != "windows" {
		aEnv := newAgyChaosEnv(t, "file")
		fakeAgy := filepath.Join(t.TempDir(), "agy")
		if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\nexit 2\n"), 0o700); err != nil {
			t.Fatalf("write fake agy: %v", err)
		}
		aEnv.prov.SetAgyBin(fakeAgy)

		var agyAuth string
		aSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			agyAuth = r.Header.Get("Authorization")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if strings.HasSuffix(r.URL.Path, ":loadCodeAssist") {
				_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-chaos","currentTier":{"id":"g1-pro-tier"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"groups":[{"name":"Gemini","buckets":[{"id":"gemini-5h","window":"5h","remainingFraction":0.60}]}]}`))
		}))
		defer aSrv.Close()
		aEnv.prov.SetQuotaEndpoint(aSrv.URL+"/v1internal", aSrv.Client())

		ap := aEnv.prov.AgyPaths()
		tfOld := makeAgyTokenFile("sub-agy-rec", "agyrec@example.com", "ya29.agy-gen1", "1//agy-rt1", aEnv.clock.Now().Add(30*time.Minute))
		rawOld, _ := agy.MarshalTokenFile(tfOld)
		if err := os.WriteFile(ap.CLITokenFile, rawOld, 0o600); err != nil {
			t.Fatalf("write agy gen1: %v", err)
		}
		aRec, err := aEnv.prov.CaptureLive(ctx, "rec-agy")
		if err != nil {
			t.Fatalf("Agy CaptureLive: %v", err)
		}

		tfFresh := makeAgyTokenFile("sub-agy-rec", "agyrec@example.com", "ya29.agy-gen2", "1//agy-rt2", aEnv.clock.Now().Add(55*time.Minute))
		rawFresh, _ := agy.MarshalTokenFile(tfFresh)
		if err := os.WriteFile(ap.CLITokenFile, rawFresh, 0o600); err != nil {
			t.Fatalf("write agy gen2: %v", err)
		}

		aSnap, err := aEnv.prov.FetchQuotaWithForce(ctx, aRec, true, true)
		if err != nil {
			t.Fatalf("Agy FetchQuotaWithForce: %v", err)
		}
		mu.Lock()
		gotAgyAuth := agyAuth
		mu.Unlock()
		if gotAgyAuth != "Bearer ya29.agy-gen2" {
			t.Fatalf("expected reconciled agy gen-2 token, got %q", gotAgyAuth)
		}
		if aSnap.BindingRemPct == nil || *aSnap.BindingRemPct != 60.0 {
			t.Fatalf("unexpected agy quota snapshot: %+v", aSnap)
		}
	}
}

// TestChaosLiveTokenReconcileContextCanceledPreVsPostWrite replays
// LiveTokenReconcile.tla's LocalPreSendCancel vs post-commit SendRefreshPOST
// and crash-after-POST recovery:
//   - Pre-send context.Canceled: clears intent, never quarantines.
//   - Caller cancels ctx AFTER POST reaches server: context.WithoutCancel keeps
//     single-use rotation alive, persists gen-2 to vault & live, clears intent.
//   - Crash AFTER server returns 200 BEFORE persisting (afterRefreshPOST hook):
//     leaves .refresh-intent on disk so next RefreshAccount quarantines instead
//     of double-spending gen-1.
func TestChaosLiveTokenReconcileContextCanceledPreVsPostWrite(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)

	postEntered := make(chan struct{})
	callerCanceled := make(chan struct{})
	var serverPosts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := serverPosts.Add(1)
		if n == 1 {
			close(postEntered)
			<-callerCanceled
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "sk-ant-oat01-postcancel-gen2",
			"refresh_token": "sk-ant-ort01-postcancel-gen2",
			"expires_in": 3600
		}`))
	}))
	defer srv.Close()
	env.prov.SetEndpoints(srv.URL+"/token", "", "", "")
	env.prov.SetHTTPClient(srv.Client())

	pastExp := env.clock.Now().Add(-5 * time.Minute).UnixMilli()
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-postcancel-gen1",
			RefreshToken: "sk-ant-ort01-postcancel-gen1",
			ExpiresAt:    pastExp,
			AccountUUID:  "uuid-ctx",
			EmailAddress: "ctx@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-ctx", EmailAddress: "ctx@example.com"},
		nil, nil,
	)
	rec, err := env.prov.CaptureLive(ctx, "ctx-acct")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// 1. Pre-send context.Canceled: must NOT send POST, must NOT quarantine, must NOT leave intent.
	preCanceled, cancelPre := context.WithCancel(ctx)
	cancelPre()
	if _, err := env.prov.RefreshAccount(preCanceled, rec.ID, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled ctx, got %v", err)
	}
	if serverPosts.Load() != 0 {
		t.Fatalf("pre-canceled context must not send HTTP POST, got %d", serverPosts.Load())
	}
	reg, _ := env.vault.LoadRegistry()
	gotRec, _ := reg.FindAccount(claude.ProviderName, rec.ID)
	if gotRec.Quarantined {
		t.Fatalf("NoFalseQuarantineOfHealthyLive violated on pre-send cancel: %+v", gotRec)
	}
	if intent, err := env.vault.ReadRefreshIntent(claude.ProviderName, rec.ID); err != nil || intent != nil {
		t.Fatalf("expected no refresh intent after pre-send cancel, got %+v err=%v", intent, err)
	}

	// 2. Post-write caller cancellation: caller cancels ctx while server is mid-POST.
	//    context.WithoutCancel(ctx) ensures the already-sent single-use rotation still
	//    persists gen-2 to vault AND live, clears .refresh-intent, and does not quarantine!
	midCtx, cancelMid := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		_, rerr := env.prov.RefreshAccount(midCtx, rec.ID, true)
		doneCh <- rerr
	}()
	<-postEntered
	cancelMid()
	close(callerCanceled)

	if rerr := <-doneCh; rerr != nil {
		t.Fatalf("RefreshAccount must complete single-use persistence after caller cancel: %v", rerr)
	}
	gotOAuth, _ := env.readLiveTokens(t)
	if gotOAuth.RefreshToken != "sk-ant-ort01-postcancel-gen2" {
		t.Fatalf("expected gen-2 persisted to live after caller cancel, got %q", gotOAuth.RefreshToken)
	}
	if intent, err := env.vault.ReadRefreshIntent(claude.ProviderName, rec.ID); err != nil || intent != nil {
		t.Fatalf("expected refresh intent cleared after post-cancel persist, got %+v err=%v", intent, err)
	}

	// 3. Crash post-POST pre-persist: simulate abrupt termination via SetAfterRefreshPOST.
	//    Advance clock past gen-2 expiry so RefreshAccount posts again, then crash before persist.
	env.clock.Advance(2 * time.Hour)
	env.prov.SetAfterRefreshPOST(func() error {
		return errors.New("simulated SIGKILL immediately after OAuth POST")
	})
	if _, err := env.prov.RefreshAccount(ctx, rec.ID, false); err == nil {
		t.Fatal("expected simulated crash error from afterRefreshPOST")
	}
	env.prov.SetAfterRefreshPOST(nil)

	// Unresolved RefreshIntent must remain on disk.
	if intent, err := env.vault.ReadRefreshIntent(claude.ProviderName, rec.ID); err != nil || intent == nil {
		t.Fatalf("expected unresolved RefreshIntent left after post-POST crash, got %+v err=%v", intent, err)
	}
	// Next RefreshAccount must quarantine the slot instead of retrying the spent token.
	postsBefore := serverPosts.Load()
	if _, err := env.prov.RefreshAccount(ctx, rec.ID, false); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("expected unresolved intent to quarantine slot, got %v", err)
	}
	if serverPosts.Load() != postsBefore {
		t.Fatalf("unresolved RefreshIntent must NOT retry spent token on server")
	}
}

// TestChaosLiveTokenReconcileFalseQuarantineSelfHeal verifies that a falsely
// quarantined active slot self-heals via Doctor, Switch, and FetchQuotaWithForce
// once live credentials hold a newer verified token rotated by native Claude Code.
func TestChaosLiveTokenReconcileFalseQuarantineSelfHeal(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/usage":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"five_hour":{"utilization":30.0}}`))
		case "/profile":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":{"uuid":"uuid-heal","email":"heal@example.com"},"organization":{"uuid":"org-heal","name":"OrgHeal"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	env.prov.SetEndpoints(srv.URL+"/token", srv.URL+"/usage", srv.URL+"/profile", "")
	env.prov.SetHTTPClient(srv.Client())

	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-heal-gen1",
			RefreshToken: "sk-ant-ort01-heal-gen1",
			ExpiresAt:    env.clock.Now().Add(time.Hour).UnixMilli(),
		},
		claude.OAuthAccount{
			AccountUUID:      "uuid-heal",
			EmailAddress:     "heal@example.com",
			OrganizationUUID: "org-heal",
		},
		nil, nil,
	)
	rec, err := env.prov.CaptureLive(ctx, "heal-acct")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	markQuarantined := func() {
		reg, _ := env.vault.LoadRegistry()
		r, _ := reg.FindAccount(claude.ProviderName, rec.ID)
		r.Quarantined = true
		r.QuarantineMsg = "stale invalid_grant"
		reg.UpsertAccount(r)
		if err := env.vault.SaveRegistry(reg); err != nil {
			t.Fatalf("SaveRegistry quarantine: %v", err)
		}
	}

	// Self-heal path 1: Doctor heals false quarantine when native CLI rotated to gen-2.
	markQuarantined()
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-heal-gen2",
			RefreshToken: "sk-ant-ort01-heal-gen2",
			ExpiresAt:    env.clock.Now().Add(time.Hour).UnixMilli(),
		},
		claude.OAuthAccount{
			AccountUUID:      "uuid-heal",
			EmailAddress:     "heal@example.com",
			OrganizationUUID: "org-heal",
		},
		nil, nil,
	)
	regBefore, _ := env.vault.LoadRegistry()
	for _, chk := range env.prov.Doctor(ctx, regBefore) {
		if chk.Name == "claude.refresh_intents" && chk.Status != "ok" {
			t.Fatalf("Doctor failed to auto-heal false quarantine: %+v", chk)
		}
	}
	regAfter, _ := env.vault.LoadRegistry()
	if healed, _ := regAfter.FindAccount(claude.ProviderName, rec.ID); healed.Quarantined {
		t.Fatalf("expected quarantine cleared by Doctor, got %+v", healed)
	}

	// Self-heal path 2: Switch heals false quarantine when native CLI rotated to gen-3.
	markQuarantined()
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-heal-gen3",
			RefreshToken: "sk-ant-ort01-heal-gen3",
			ExpiresAt:    env.clock.Now().Add(time.Hour).UnixMilli(),
		},
		claude.OAuthAccount{
			AccountUUID:      "uuid-heal",
			EmailAddress:     "heal@example.com",
			OrganizationUUID: "org-heal",
		},
		nil, nil,
	)
	if _, err := env.prov.Switch(ctx, rec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch failed to self-heal false quarantine: %v", err)
	}
	regAfter2, _ := env.vault.LoadRegistry()
	if healed, _ := regAfter2.FindAccount(claude.ProviderName, rec.ID); healed.Quarantined {
		t.Fatalf("expected quarantine cleared by Switch, got %+v", healed)
	}
}

// TestChaosLiveTokenReconcileStrict429BackoffUnderForce verifies strict HTTP 429
// Retry-After backoff enforcement across both /api/oauth/usage and /v1/oauth/token:
//   - HTTP 429 never quarantines the slot.
//   - Active 429 backoff blocks even force=true (0 upstream requests).
//   - Non-429 transient errors remain bypassable with force=true.
//   - Post-429 success enforces the 6-minute Post429MinInterval AIMD floor.
func TestChaosLiveTokenReconcileStrict429BackoffUnderForce(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)

	var (
		usageMode  atomic.Int32 // 0=200, 1=429, 2=500
		token429   atomic.Bool
		usageHits  atomic.Int32
		tokenHits  atomic.Int32
		retryAfter = "120"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/usage":
			usageHits.Add(1)
			switch usageMode.Load() {
			case 1:
				w.Header().Set("Retry-After", retryAfter)
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limit_error"}`))
			case 2:
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"bad_gateway"}`))
			default:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"five_hour":{"utilization":40.0}}`))
			}
		case "/token":
			tokenHits.Add(1)
			if token429.Load() {
				w.Header().Set("Retry-After", "90")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limit_error"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"sk-ant-oat01-429-refreshed","refresh_token":"sk-ant-ort01-429-refreshed","expires_in":3600}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	env.prov.SetEndpoints(srv.URL+"/token", srv.URL+"/usage", "", "")
	env.prov.SetHTTPClient(srv.Client())

	// Seed Account 1 (fresh token -> hits /usage) and Account 2 (expired token -> hits /token).
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-429-u1",
			RefreshToken: "sk-ant-ort01-429-u1",
			ExpiresAt:    env.clock.Now().Add(2 * time.Hour).UnixMilli(),
			AccountUUID:  "uuid-429-1",
			EmailAddress: "u429@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-429-1", EmailAddress: "u429@example.com"},
		nil, nil,
	)
	recUsage, err := env.prov.CaptureLive(ctx, "acct-usage-429")
	if err != nil {
		t.Fatalf("CaptureLive recUsage: %v", err)
	}

	// Warm LastGood first so stale-on-error preserves cached quota.
	snapWarm, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, true)
	if err != nil || snapWarm.BindingRemPct == nil || *snapWarm.BindingRemPct != 60.0 {
		t.Fatalf("warm FetchQuotaWithForce: snap=%+v err=%v", snapWarm, err)
	}

	// Trigger HTTP 429 on /usage with Retry-After: 120s.
	env.clock.Advance(4 * time.Minute)
	usageMode.Store(1)
	snap429, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, true)
	if err == nil || snap429.BackoffUntil == nil {
		t.Fatalf("expected 429 error and BackoffUntil, got snap=%+v err=%v", snap429, err)
	}

	// Even with force=true while inside 120s+15s backoff window, MUST make 0 upstream calls!
	env.clock.Advance(60 * time.Second)
	usageMode.Store(0)
	hitsBefore := usageHits.Load()
	snapBlocked, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, true)
	if err != nil {
		t.Fatalf("force=true inside 429 backoff should return cached snapshot cleanly, got err=%v", err)
	}
	if snapBlocked.Source != "cache" || snapBlocked.BackoffUntil == nil || usageHits.Load() != hitsBefore {
		t.Fatalf("strict 429 backoff violated under force=true: snap=%+v hitsBefore=%d hitsAfter=%d", snapBlocked, hitsBefore, usageHits.Load())
	}
	if nf, err := env.prov.UsageCache().NeedsFetch(ctx, []string{provider.CacheKey(claude.ProviderName, recUsage.ID)}, provider.DefaultClaudeFreshness, true); err != nil || nf {
		t.Fatalf("NeedsFetch(force=true) during 429 must be false, got nf=%v err=%v", nf, err)
	}

	// After 429 window expires, next success enforces Post429MinInterval (6m / 360s).
	env.clock.Advance(3 * time.Minute)
	snapRecovered, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, false)
	if err != nil || snapRecovered.Source != "api" {
		t.Fatalf("expected recovery after 429 expiry, got snap=%+v err=%v", snapRecovered, err)
	}
	entry, ok, err := env.prov.UsageCache().Peek(ctx, provider.CacheKey(claude.ProviderName, recUsage.ID))
	if err != nil || !ok || entry.PollIntervalSec < provider.Post429MinInterval.Seconds() {
		t.Fatalf("expected post-429 poll interval >= 360s, got %+v err=%v", entry, err)
	}

	// Non-429 502 error IS bypassable by force=true.
	env.clock.Advance(10 * time.Minute)
	usageMode.Store(2)
	if _, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, false); err == nil {
		t.Fatal("expected 502 error")
	}
	usageMode.Store(0)
	snapBypass, err := env.prov.FetchQuotaWithForce(ctx, recUsage, false, true)
	if err != nil || snapBypass.Source != "api" {
		t.Fatalf("non-429 error backoff must remain bypassable by force=true, got snap=%+v err=%v", snapBypass, err)
	}

	// HTTP 429 on /v1/oauth/token records 429 backoff without quarantining, and blocks force=true!
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-429-t2",
			RefreshToken: "sk-ant-ort01-429-t2",
			ExpiresAt:    env.clock.Now().Add(-5 * time.Minute).UnixMilli(),
			AccountUUID:  "uuid-429-2",
			EmailAddress: "t429@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-429-2", EmailAddress: "t429@example.com"},
		nil, nil,
	)
	recToken, err := env.prov.CaptureLive(ctx, "acct-token-429")
	if err != nil {
		t.Fatalf("CaptureLive recToken: %v", err)
	}
	token429.Store(true)
	if _, err := env.prov.FetchQuotaWithForce(ctx, recToken, false, true); err == nil {
		t.Fatal("expected 429 error on token refresh")
	}
	reg, _ := env.vault.LoadRegistry()
	if gotTokRec, _ := reg.FindAccount(claude.ProviderName, recToken.ID); gotTokRec.Quarantined {
		t.Fatalf("HTTP 429 on /v1/oauth/token must NEVER quarantine slot: %+v", gotTokRec)
	}
	tokHitsBefore := tokenHits.Load()
	token429.Store(false)
	snapTokBlocked, err := env.prov.FetchQuotaWithForce(ctx, recToken, false, true)
	if err != nil {
		t.Fatalf("force=true during token-refresh 429 backoff returned err: %v", err)
	}
	if snapTokBlocked.BackoffUntil == nil || tokenHits.Load() != tokHitsBefore {
		t.Fatalf("token-refresh 429 backoff violated under force=true: snap=%+v hitsBefore=%d hitsAfter=%d", snapTokBlocked, tokHitsBefore, tokenHits.Load())
	}
}
