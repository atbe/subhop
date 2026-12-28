package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

func TestAgy161UnifiedConsumerAccountTrackHeaderAndCacheSelfHeal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)

	var loadHits, summaryHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		track := r.Header.Get("X-Aicode-Account-Track")
		userProj := r.Header.Get("X-Goog-User-Project")
		ua := r.Header.Get("User-Agent")
		if !strings.HasPrefix(ua, "antigravity/cli/1.6.1 ") {
			t.Errorf("unexpected User-Agent: %q", ua)
		}
		if userProj != "" {
			t.Errorf("consumer request must not send X-Goog-User-Project, got %q", userProj)
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, ":loadCodeAssist"):
			loadHits.Add(1)
			if track != AuthMethodConsumer {
				// Simulate Google's real agy 1.6.1 behavior when X-Aicode-Account-Track is omitted.
				_, _ = w.Write([]byte(`{"ineligibleTiers":[{"reasonCode":"GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"cloudaicompanionProject": "aicode-consumers",
				"currentTier": {"id": "free-tier", "name": "Free"},
				"paidTier": {"id": "g1-ultra-tier", "name": "Google AI Ultra"}
			}`))
		case strings.HasSuffix(r.URL.Path, ":retrieveUserQuotaSummary"):
			summaryHits.Add(1)
			if track != AuthMethodConsumer {
				_, _ = w.Write([]byte(`{"groups":[{"name":"All Models","buckets":[{"id":"gemini-4-carbon-high","remainingFraction":1}]}]}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"groups": [
					{
						"name": "Gemini Models",
						"buckets": [
							{"id": "gemini-weekly", "window": "weekly", "remainingFraction": 1.0, "resetTime": "2027-01-04T00:00:00Z"},
							{"id": "gemini-5h", "window": "5h", "remainingFraction": 1.0, "resetTime": "2026-12-28T20:00:00Z"}
						]
					},
					{
						"name": "Claude and GPT models",
						"buckets": [
							{"id": "3p-weekly", "window": "weekly", "remainingFraction": 0.5, "resetTime": "2026-12-29T04:19:32Z"},
							{"id": "3p-5h", "window": "5h", "remainingFraction": 1.0, "resetTime": "2026-12-28T20:00:00Z"}
						]
					}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, _ := newTestProvider(t, &mockKeyring{available: false})
	p.SetClock(func() time.Time { return now })
	p.SetQuotaEndpoint(srv.URL+"/v1internal", srv.Client())

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	tf := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.unified-consumer",
			RefreshToken: "1//unified-consumer",
			TokenType:    "Bearer",
			Expiry:       now.Add(time.Hour).Format(time.RFC3339Nano),
		},
		AuthMethod:   AuthMethodConsumer,
		Unified:      true,
		IDToken:      makeJWT("sub-u161", "u161@example.com"),
		IDTokenEmail: "u161@example.com",
	}
	rec, err := p.storeTokenLocked(reg, tf, "u161", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	// Seed a fresh poisoned 32-bucket "All Models" cache entry like subhop v0.10.5 wrote.
	poisonedBuckets := make([]provider.Bucket, 0, 32)
	for i := 0; i < 32; i++ {
		poisonedBuckets = append(poisonedBuckets, provider.Bucket{
			ID:           fmt.Sprintf("model-%02d", i),
			Group:        "All Models",
			Window:       "other",
			RemainingPct: 100,
		})
	}
	key := provider.CacheKey("agy", rec.ID)
	toFetch, _, lease, err := p.cache.Reserve(ctx, []string{key}, provider.DefaultAgyFreshness, true)
	if err != nil || len(toFetch) != 1 {
		t.Fatalf("seed reserve: toFetch=%v err=%v", toFetch, err)
	}
	if err := p.cache.RecordSuccess(ctx, key, lease, provider.QuotaSnapshot{
		Provider:  "agy",
		AccountID: rec.ID,
		Source:    "api",
		Buckets:   poisonedBuckets,
		FetchedAt: now,
	}, provider.DefaultAgyFreshness); err != nil {
		t.Fatalf("seed RecordSuccess: %v", err)
	}

	// Non-forced fetch MUST self-heal by bypassing the fresh poisoned cache entry.
	snap, err := p.FetchQuotaWithForce(ctx, rec, false, false)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce self-heal: %v", err)
	}
	if loadHits.Load() != 1 || summaryHits.Load() != 1 {
		t.Fatalf("expected 1 loadCodeAssist + 1 summary call, got load=%d summary=%d", loadHits.Load(), summaryHits.Load())
	}
	if snap.Plan != "Ultra" {
		t.Fatalf("expected Plan=Ultra, got %q", snap.Plan)
	}
	if len(snap.Buckets) != 4 {
		t.Fatalf("expected 4 canonical buckets, got %d: %+v", len(snap.Buckets), snap.Buckets)
	}
	if snap.BindingRemPct == nil || *snap.BindingRemPct != 50 {
		t.Fatalf("expected BindingRemPct=50, got %+v", snap.BindingRemPct)
	}

	// Registry should persist the newly discovered Ultra plan.
	regAfter, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	updated, ok := regAfter.FindAccount("agy", rec.ID)
	if !ok || updated.Plan != "Ultra" {
		t.Fatalf("expected persisted Plan=Ultra, got %+v ok=%v", updated, ok)
	}

	// Immediate follow-up non-forced fetch MUST hit the healed cache with zero extra API calls.
	snap2, err := p.FetchQuotaWithForce(ctx, updated, false, false)
	if err != nil {
		t.Fatalf("cached FetchQuotaWithForce: %v", err)
	}
	if snap2.Source != "cache" || len(snap2.Buckets) != 4 {
		t.Fatalf("expected clean cache hit with 4 buckets, got source=%q buckets=%d", snap2.Source, len(snap2.Buckets))
	}
	if loadHits.Load() != 1 || summaryHits.Load() != 1 {
		t.Fatalf("expected zero extra API calls on healed cache hit, got load=%d summary=%d", loadHits.Load(), summaryHits.Load())
	}
}

func TestAgy161PoisonedConsumerCacheRespectsBackoffAndSanitizes(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "120")
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	p, _ := newTestProvider(t, &mockKeyring{available: false})
	p.SetClock(func() time.Time { return now })
	p.SetQuotaEndpoint(srv.URL+"/v1internal", srv.Client())

	reg, _ := p.vault.LoadRegistry()
	tf := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.bo", RefreshToken: "1//bo", Expiry: now.Add(time.Hour).Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		Unified:      true,
		IDToken:      makeJWT("sub-bo", "bo@example.com"),
		IDTokenEmail: "bo@example.com",
	}
	rec, err := p.storeTokenLocked(reg, tf, "bo", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	key := provider.CacheKey("agy", rec.ID)
	_, _, lease, _ := p.cache.Reserve(ctx, []string{key}, provider.DefaultAgyFreshness, true)
	poisoned := make([]provider.Bucket, 12)
	for i := range poisoned {
		poisoned[i] = provider.Bucket{ID: fmt.Sprintf("m%d", i), Group: "All Models", Window: "other", RemainingPct: 100}
	}
	_ = p.cache.RecordSuccess(ctx, key, lease, provider.QuotaSnapshot{
		Provider:  "agy",
		AccountID: rec.ID,
		Source:    "api",
		Buckets:   poisoned,
		FetchedAt: now,
	}, provider.DefaultAgyFreshness)

	// First self-heal attempt hits 429: must strip poisoned 12-bucket fallback so fake lines do not leak.
	snap1, err := p.FetchQuotaWithForce(ctx, rec, false, false)
	if err == nil {
		t.Fatal("expected 429 error on first self-heal attempt")
	}
	if len(snap1.Buckets) != 0 || !snap1.Stale {
		t.Fatalf("expected poisoned fallback buckets to be stripped on error, got buckets=%d stale=%v", len(snap1.Buckets), snap1.Stale)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 API hit, got %d", hits.Load())
	}

	// Second non-forced call during backoff must NOT hit API and must still sanitize poisoned cache.
	snap2, err := p.FetchQuotaWithForce(ctx, rec, false, false)
	if err != nil {
		t.Fatalf("expected deferred cache return during backoff, got err=%v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("backoff must suppress retry, got hits=%d", hits.Load())
	}
	if len(snap2.Buckets) != 0 || !snap2.Stale {
		t.Fatalf("expected sanitized stale cache during backoff, got buckets=%d stale=%v", len(snap2.Buckets), snap2.Stale)
	}
}

func TestAgy161GCPEnterpriseHeadersAndNewTierDisplayNames(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)

	if got := normalizeTier("gcp-ge-ultra-tier", ""); got != "Ultra" {
		t.Fatalf("normalizeTier(gcp-ge-ultra-tier) = %q, want Ultra", got)
	}
	if got := normalizeTier("gcp-standard-tier", ""); got != "Standard" {
		t.Fatalf("normalizeTier(gcp-standard-tier) = %q, want Standard", got)
	}

	var loadProj, summaryProj string
	var sawConsumerTrack atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aicode-Account-Track") != "" {
			sawConsumerTrack.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, ":loadCodeAssist"):
			loadProj = r.Header.Get("X-Goog-User-Project")
			_, _ = w.Write([]byte(`{
				"cloudaicompanionProject": "ent-billing-proj",
				"currentTier": {"id": "gcp-ge-ultra-tier"}
			}`))
		case strings.HasSuffix(r.URL.Path, ":retrieveUserQuotaSummary"):
			summaryProj = r.Header.Get("X-Goog-User-Project")
			_, _ = w.Write([]byte(`{
				"groups": [{"name": "Gemini Models", "buckets": [{"id": "gemini-5h", "window": "5h", "remainingFraction": 0.9}]}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, _ := newTestProvider(t, &mockKeyring{available: false})
	p.SetClock(func() time.Time { return now })
	p.SetQuotaEndpoint(srv.URL+"/v1internal", srv.Client())

	reg, _ := p.vault.LoadRegistry()
	tf := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.ent", RefreshToken: "1//ent", Expiry: now.Add(time.Hour).Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		ProjectID:    "ent-billing-proj",
		Region:       "global",
		IDTokenEmail: "ent@example.com",
	}
	rec, err := p.storeTokenLocked(reg, tf, "ent", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	snap, err := p.FetchQuotaWithForce(ctx, rec, false, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce GCP enterprise: %v", err)
	}
	if sawConsumerTrack.Load() {
		t.Fatal("GCP enterprise requests must not send X-Aicode-Account-Track")
	}
	if loadProj != "ent-billing-proj" || summaryProj != "ent-billing-proj" {
		t.Fatalf("expected X-Goog-User-Project=ent-billing-proj on both calls, got load=%q summary=%q", loadProj, summaryProj)
	}
	if snap.Plan != "Ultra" || len(snap.Buckets) != 1 {
		t.Fatalf("expected Plan=Ultra with 1 bucket, got plan=%q buckets=%d", snap.Plan, len(snap.Buckets))
	}
}

func TestAgy161SlottedKeyringSwitchCaptureDoctorAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)

	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	p.SetClock(func() time.Time { return now })
	p.SetStorageMode("auto")

	legacyTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.leg", RefreshToken: "1//leg", Expiry: now.Add(time.Hour).Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-leg", "legacy@example.com"),
		IDTokenEmail: "legacy@example.com",
	}
	unifiedTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.uni", RefreshToken: "1//uni", Expiry: now.Add(time.Hour).Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		Unified:      true,
		IDToken:      makeJWT("sub-uni", "unified@example.com"),
		IDTokenEmail: "unified@example.com",
	}

	rawLeg, _ := MarshalTokenFile(legacyTF)
	rawUni, _ := MarshalTokenFile(unifiedTF)

	// 1. Simulate agy 1.6.1 unified login when an older stale legacy account still sits in gemini/antigravity.
	if err := kr.SetUser(ctx, KeyringUser, rawLeg); err != nil {
		t.Fatal(err)
	}
	if err := kr.SetUser(ctx, KeyringUserUnified, rawUni); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawUni, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range p.agyPaths.UnifiedSessionFiles() {
		if err := os.WriteFile(m, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	live, err := p.InspectLive(ctx, nil)
	if err != nil {
		t.Fatalf("InspectLive slotted unified: %v", err)
	}
	if !live.Found || live.Email != "unified@example.com" || live.Source != "both" || live.KeyringFileDrift {
		t.Fatalf("expected unified account with source=both and no drift, got %+v", live)
	}

	recUni, err := p.CaptureLive(ctx, "uni")
	if err != nil {
		t.Fatalf("CaptureLive unified: %v", err)
	}

	// Store legacy account too.
	reg, _ := p.vault.LoadRegistry()
	recLeg, err := p.storeTokenLocked(reg, legacyTF, "leg", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// 2. Switch unified -> legacy: writes legacy slot and clears antigravity-unified slot.
	if _, err := p.Switch(ctx, recLeg.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch unified->legacy: %v", err)
	}
	if _, err := kr.GetUser(ctx, KeyringUser); err != nil {
		t.Fatalf("expected legacy keyring slot populated after switch: %v", err)
	}
	if _, err := kr.GetUser(ctx, KeyringUserUnified); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("expected unified keyring slot cleared after legacy switch, got err=%v", err)
	}

	// 3. Switch legacy -> unified: writes antigravity-unified slot and clears legacy slot.
	if _, err := p.Switch(ctx, recUni.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch legacy->unified: %v", err)
	}
	if gotRaw, err := kr.GetUser(ctx, KeyringUserUnified); err != nil {
		t.Fatalf("expected unified keyring slot populated: %v", err)
	} else {
		var parsed TokenFile
		if err := json.Unmarshal(gotRaw, &parsed); err != nil || parsed.IDTokenEmail != "unified@example.com" {
			t.Fatalf("unexpected unified keyring payload: %s err=%v", gotRaw, err)
		}
	}
	if _, err := kr.GetUser(ctx, KeyringUser); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("expected legacy keyring slot cleared after unified switch, got err=%v", err)
	}

	// 4. Rollback test: inject delete failure on the opposite (unified) slot while
	// switching unified -> legacy and verify both keyring slots restore cleanly.
	kr.failDeleteUser = KeyringUserUnified
	if _, err := p.Switch(ctx, recLeg.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to fail when clearing opposite keyring slot fails")
	}
	kr.failDeleteUser = ""
	if _, err := kr.GetUser(ctx, KeyringUserUnified); err != nil {
		t.Fatalf("rollback must preserve unified keyring slot, got err=%v", err)
	}
	if _, err := kr.GetUser(ctx, KeyringUser); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("rollback must remove newly written legacy keyring slot, got err=%v", err)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected clean journal after rollback, got pending=%+v err=%v", pending, err)
	}

	// 4b. Idempotent rollback when a write fails and the opposite slot was already absent:
	// rollback must NOT wedge by attempting to delete an already-absent opposite slot.
	kr.failSet = true
	kr.failDeleteUser = KeyringUser
	if _, err := p.Switch(ctx, recLeg.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to fail on injected keyring Set error")
	}
	kr.failSet = false
	kr.failDeleteUser = ""
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected idempotent rollback to clear journal without deleting absent slot, got pending=%+v err=%v", pending, err)
	}

	// 5. Upgrade repair & Doctor check: unified session whose token sits in legacy slot.
	_ = kr.DeleteUser(ctx, KeyringUserUnified)
	_ = kr.SetUser(ctx, KeyringUser, rawUni)
	reg, _ = p.vault.LoadRegistry()
	checks := p.Doctor(ctx, reg)
	foundWarn := false
	for _, c := range checks {
		if c.Name == "agy.unified_keyring" && c.Status == "warn" {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected Doctor agy.unified_keyring warning, got %+v", checks)
	}
	// Re-selecting the same unified account must repair keyring slots instead of no-oping.
	resRepair, err := p.Switch(ctx, recUni.ID, provider.SwitchOptions{})
	if err != nil || !resRepair.Switched {
		t.Fatalf("expected same-account Switch to repair misplaced keyring slot, got res=%+v err=%v", resRepair, err)
	}
	if _, err := kr.GetUser(ctx, KeyringUserUnified); err != nil {
		t.Fatalf("expected unified keyring slot populated after repair: %v", err)
	}
	if _, err := kr.GetUser(ctx, KeyringUser); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("expected legacy keyring slot cleared after repair, got err=%v", err)
	}

	// 6. Stale legacy keyring must NOT hijack unified file when antigravity-unified is absent.
	_ = kr.DeleteUser(ctx, KeyringUserUnified)
	_ = kr.SetUser(ctx, KeyringUser, rawLeg)
	liveIsolated, err := p.InspectLive(ctx, reg.AccountsForProvider("agy"))
	if err != nil {
		t.Fatalf("InspectLive stale legacy keyring: %v", err)
	}
	if liveIsolated.Email != "unified@example.com" || liveIsolated.Source != "file" {
		t.Fatalf("stale legacy keyring must not override unified file, got %+v", liveIsolated)
	}
}
