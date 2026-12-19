package agy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgyFetchQuotaBoundedCLIFallbackAndCancelLeaseRelease(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	now := time.Now().UTC()

	// Seed an active consumer account.
	tf := TokenFile{
		AuthMethod: AuthMethodConsumer,
		Token: OAuthToken{
			AccessToken:  "ya29.active-tok",
			RefreshToken: "1//active-ref",
			Expiry:       now.Add(2 * time.Hour).Format(time.RFC3339),
		},
		IDToken:      makeJWT("sub-active", "active@example.com"),
		IDTokenEmail: "active@example.com",
	}
	raw, err := MarshalTokenFile(tf)
	if err != nil {
		t.Fatalf("MarshalTokenFile: %v", err)
	}
	if err := kr.Set(context.Background(), raw); err != nil {
		t.Fatalf("kr.Set: %v", err)
	}
	if err := os.WriteFile(p.agyPaths.CLITokenFile, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec, err := p.CaptureLive(context.Background(), "active")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// Stub a hanging `agy` binary so FetchActiveUsageCLI would otherwise exhaust the parent deadline.
	slowBin := filepath.Join(t.TempDir(), "slow-agy")
	if err := os.WriteFile(slowBin, []byte("#!/bin/sh\nsleep 30\n"), 0o700); err != nil {
		t.Fatalf("write slow agy stub: %v", err)
	}
	p.agyBin = slowBin

	var remoteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "loadCodeAssist"):
			remoteCalls.Add(1)
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-fast","paidTier":{"id":"g1-ultra-tier"}}`))
		case strings.Contains(r.URL.Path, "retrieveUserQuotaSummary"):
			_, _ = w.Write([]byte(`{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remainingFraction":0.75,"resetTime":"2026-12-22T04:00:00Z"}]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.baseClient = srv.Client()

	// 1. Tight 2.4s parent deadline: CLI fast path must be bounded to <= half (~1.2s)
	// so the remote fallback succeeds on the remaining parent deadline.
	tCtx, tCancel := context.WithTimeout(context.Background(), 2400*time.Millisecond)
	defer tCancel()
	snap, err := p.FetchQuotaWithForce(tCtx, rec, true, true)
	if err != nil {
		t.Fatalf("expected bounded CLI timeout to fall back cleanly to remote API, got err=%v", err)
	}
	if remoteCalls.Load() == 0 {
		t.Fatal("expected remote API fallback to be invoked after bounded CLI timeout")
	}
	if snap.BindingRemPct == nil || *snap.BindingRemPct != 75 {
		t.Fatalf("expected remote fallback quota 75%%, got %+v", snap)
	}

	// 2. Parent cancellation must release the usage-cache lease without recording failure backoff,
	// so an immediate retry succeeds without being suppressed by error backoff.
	p.agyBin = ""
	blockCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var blockOnce atomic.Bool
	blockOnce.Store(true)
	cancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "loadCodeAssist") {
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-fast","paidTier":{"id":"g1-ultra-tier"}}`))
			return
		}
		if strings.Contains(r.URL.Path, "retrieveUserQuotaSummary") {
			if blockOnce.Swap(false) {
				close(blockCh)
				select {
				case <-r.Context().Done():
				case <-releaseCh:
				}
				return
			}
			_, _ = w.Write([]byte(`{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remainingFraction":0.82,"resetTime":"2026-12-22T04:00:00Z"}]}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer cancelSrv.Close()
	defer close(releaseCh)
	p.quota.dailyBase = cancelSrv.URL + "/v1internal"
	p.quota.baseClient = cancelSrv.Client()

	cCtx, cCancel := context.WithCancel(context.Background())
	go func() {
		<-blockCh
		cCancel()
	}()
	_, err = p.FetchQuotaWithForce(cCtx, rec, false, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Verify cache entry has zero error backoff and lease was released cleanly.
	entry, ok, loadErr := p.cache.Peek(context.Background(), "agy:"+rec.ID)
	if loadErr != nil {
		t.Fatalf("cache.Peek: %v", loadErr)
	}
	if ok {
		if entry.ConsecutiveErrors != 0 {
			t.Fatalf("canceled fetch must not increment ConsecutiveErrors, got %+v", entry)
		}
		if entry.ClaimOwner != "" || entry.ClaimUntil != nil {
			t.Fatalf("canceled fetch must release cache lease, got %+v", entry)
		}
		if entry.BackoffUntil != nil {
			t.Fatalf("canceled fetch must not set BackoffUntil, got %+v", entry)
		}
	}

	// Immediate follow-up fetch must succeed cleanly.
	snap2, err := p.FetchQuotaWithForce(context.Background(), rec, false, true)
	if err != nil {
		t.Fatalf("follow-up fetch after cancel failed: %v", err)
	}
	if snap2.BindingRemPct == nil || *snap2.BindingRemPct != 82 {
		t.Fatalf("expected 82%% after cancel lease release, got %+v", snap2)
	}
}
