package provider

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUsageCacheForceRespectsActive429BackoffAndPost429Floor(t *testing.T) {
	tmp := t.TempDir()
	cache := NewUsageCache(filepath.Join(tmp, "usage-cache.json"), filepath.Join(tmp, ".usage.lock"))
	curTime := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	cache.now = func() time.Time { return curTime }

	ctx := context.Background()
	key := CacheKey("claude", "acct_429")

	// Seed a LastGood snapshot.
	toFetch, _, lease, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch) != 1 {
		t.Fatalf("Reserve initial: toFetch=%v err=%v", toFetch, err)
	}
	rem := 65.0
	if err := cache.RecordSuccess(ctx, key, lease, QuotaSnapshot{
		Provider:      "claude",
		AccountID:     "acct_429",
		Source:        "api",
		BindingRemPct: &rem,
		FetchedAt:     curTime,
	}, DefaultClaudeFreshness); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}

	// Verify positive jitter never drops below DefaultClaudeFreshness (180s) and stays <= 1.10x.
	entry, ok, err := cache.Peek(ctx, key)
	if err != nil || !ok {
		t.Fatalf("Peek after success: ok=%v err=%v", ok, err)
	}
	if entry.PollIntervalSec < DefaultClaudeFreshness.Seconds() || entry.PollIntervalSec > DefaultClaudeFreshness.Seconds()*1.101 {
		t.Fatalf("expected PollIntervalSec in [180, 198], got %.2f", entry.PollIntervalSec)
	}

	// Record an HTTP 429 with Retry-After: 120s.
	curTime = curTime.Add(5 * time.Minute)
	toFetch, _, lease429, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch) != 1 {
		t.Fatalf("Reserve before 429: toFetch=%v err=%v", toFetch, err)
	}
	if err := cache.RecordFailure(ctx, key, lease429, "usage API rate limited (HTTP 429)", true, 120*time.Second); err != nil {
		t.Fatalf("RecordFailure 429: %v", err)
	}

	// Even with force=true, Reserve and NeedsFetch MUST respect active 429 backoff!
	curTime = curTime.Add(30 * time.Second)
	toFetchForced, cachedForced, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, true)
	if err != nil {
		t.Fatalf("Reserve force during 429: %v", err)
	}
	if len(toFetchForced) != 0 {
		t.Fatalf("force=true MUST NOT bypass active 429 backoff, got toFetch=%v", toFetchForced)
	}
	if cachedForced[key].BackoffUntil == nil || cachedForced[key].BindingRemPct == nil || *cachedForced[key].BindingRemPct != 65.0 {
		t.Fatalf("expected cached LastGood + BackoffUntil during 429 force, got %+v", cachedForced[key])
	}
	nf, err := cache.NeedsFetch(ctx, []string{key}, DefaultClaudeFreshness, true)
	if err != nil || nf {
		t.Fatalf("NeedsFetch force=true during 429 must be false, got nf=%v err=%v", nf, err)
	}

	// Non-429 backoff IS still bypassable by force=true.
	keyOther := CacheKey("claude", "acct_neterr")
	toFetchNet, _, leaseNet, err := cache.Reserve(ctx, []string{keyOther}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetchNet) != 1 {
		t.Fatalf("Reserve neterr: %v %v", toFetchNet, err)
	}
	if err := cache.RecordFailure(ctx, keyOther, leaseNet, "connection reset", false, 0); err != nil {
		t.Fatalf("RecordFailure non-429: %v", err)
	}
	toFetchNetForce, _, _, err := cache.Reserve(ctx, []string{keyOther}, DefaultClaudeFreshness, true)
	if err != nil || len(toFetchNetForce) != 1 {
		t.Fatalf("force=true should still bypass non-429 error backoff, got toFetch=%v err=%v", toFetchNetForce, err)
	}

	// After 429 backoff expires, RecordSuccess enforces Post429MinInterval (6m / 360s) floor
	// even if baseInterval is smaller (e.g. 60s).
	keySmall := CacheKey("agy", "acct_post429_floor")
	_, _, leaseS1, err := cache.Reserve(ctx, []string{keySmall}, DefaultAgyFreshness, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.RecordFailure(ctx, keySmall, leaseS1, "http 429", true, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	// Reset PollIntervalSec to 60s to specifically prove the 6m floor in RecordSuccess.
	curTime = curTime.Add(2 * time.Minute)
	toFetchS2, _, leaseS2, err := cache.Reserve(ctx, []string{keySmall}, DefaultAgyFreshness, false)
	if err != nil || len(toFetchS2) != 1 {
		t.Fatalf("Reserve post-429 expiry: toFetch=%v err=%v", toFetchS2, err)
	}
	if err := cache.RecordSuccess(ctx, keySmall, leaseS2, QuotaSnapshot{
		Provider:  "agy",
		AccountID: "acct_post429_floor",
		Source:    "api",
		FetchedAt: curTime,
	}, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	entryS, ok, err := cache.Peek(ctx, keySmall)
	if err != nil || !ok {
		t.Fatalf("Peek post-429: ok=%v err=%v", ok, err)
	}
	if entryS.PollIntervalSec < Post429MinInterval.Seconds() {
		t.Fatalf("expected post-429 PollIntervalSec >= %v (6m), got %.2fs", Post429MinInterval, entryS.PollIntervalSec)
	}
}

func TestUsageCacheExpiredLastGoodUnderActiveLeaseMarkedStale(t *testing.T) {
	tmp := t.TempDir()
	cache := NewUsageCache(filepath.Join(tmp, "usage-cache.json"), filepath.Join(tmp, ".usage.lock"))
	curTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cache.now = func() time.Time { return curTime }

	ctx := context.Background()
	key := CacheKey("claude", "acct_lease_stale")

	toFetch, _, lease1, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch) != 1 {
		t.Fatalf("Reserve initial: toFetch=%v err=%v", toFetch, err)
	}
	rem := 90.0
	if err := cache.RecordSuccess(ctx, key, lease1, QuotaSnapshot{
		Provider:      "claude",
		AccountID:     "acct_lease_stale",
		Source:        "api",
		BindingRemPct: &rem,
		FetchedAt:     curTime,
	}, DefaultClaudeFreshness); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}

	// Advance well past freshness floor so collector A claims a fresh fetch lease.
	curTime = curTime.Add(15 * time.Minute)
	toFetchA, _, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetchA) != 1 {
		t.Fatalf("collector A Reserve: toFetch=%v err=%v", toFetchA, err)
	}

	// Collector B checks during collector A's active lease: LastGood is expired and NOT refreshed -> Stale must be true!
	toFetchB, cachedB, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil {
		t.Fatalf("collector B Reserve: %v", err)
	}
	if len(toFetchB) != 0 {
		t.Fatalf("collector B must honor active lease, got toFetch=%v", toFetchB)
	}
	if !cachedB[key].Stale {
		t.Fatalf("expired LastGood returned under another collector's lease must be marked Stale=true: %+v", cachedB[key])
	}
}
