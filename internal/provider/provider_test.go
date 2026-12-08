package provider

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/cliswap/internal/store"
)

func TestNormalizationAndRedactionAndNoSecretFieldInLiveIdentity(t *testing.T) {
	if got := NormalizeUsedToRemaining(25.5); got != 74.5 {
		t.Fatalf("NormalizeUsedToRemaining(25.5) = %v, want 74.5", got)
	}
	if got := NormalizeUsedToRemaining(150); got != 0 {
		t.Fatalf("NormalizeUsedToRemaining(150) = %v, want 0", got)
	}
	if got := NormalizeFractionToRemaining(0.7932); got != 79.32 {
		t.Fatalf("NormalizeFractionToRemaining(0.7932) = %v, want 79.32", got)
	}

	buckets := []Bucket{
		{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 11},
		{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 80},
		{ID: "3p-weekly", Group: "Claude and GPT models", Window: "weekly", RemainingPct: 99},
	}
	rem, grp := ComputeBinding(buckets)
	if rem == nil || *rem != 11 || grp != "Gemini Models" {
		t.Fatalf("ComputeBinding = (%v, %q), want (11, Gemini Models)", rem, grp)
	}

	// Verify LiveIdentity JSON never serializes raw tokens.
	id := LiveIdentity{Found: true, Source: "file", Email: "u@example.com", Fingerprint: "sha256:1234"}
	b, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "raw") || strings.Contains(strings.ToLower(string(b)), "token") {
		t.Fatalf("unexpected secret-like key in LiveIdentity JSON: %s", b)
	}

	canary := "sk-ant-oat01-SECRET-CANARY-VALUE"
	redactedErr := RedactError(errors.New("failed with bearer "+canary), canary)
	if strings.Contains(redactedErr.Error(), canary) || !strings.Contains(redactedErr.Error(), "[REDACTED]") {
		t.Fatalf("RedactError did not scrub canary: %v", redactedErr)
	}
}

func TestUsageCacheLeaseStaleOnErrorAndAIMD(t *testing.T) {
	tmp := t.TempDir()
	cache := NewUsageCache(filepath.Join(tmp, "usage-cache.json"), filepath.Join(tmp, ".usage.lock"))
	curTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cache.now = func() time.Time { return curTime }

	ctx := context.Background()
	key := CacheKey("claude", "acct_1")

	// First Reserve claims key.
	toFetch, cached, lease1, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch) != 1 || toFetch[0] != key || len(cached) != 0 {
		t.Fatalf("Reserve 1: toFetch=%v cached=%v err=%v", toFetch, cached, err)
	}

	// Second concurrent Reserve while lease is active MUST skip key (no stampede).
	toFetch2, _, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch2) != 0 {
		t.Fatalf("Reserve 2 during active lease: expected 0 toFetch, got %v err=%v", toFetch2, err)
	}

	// Record success.
	rem := 72.0
	snap := QuotaSnapshot{
		Provider:      "claude",
		AccountID:     "acct_1",
		Source:        "api",
		BindingRemPct: &rem,
		FetchedAt:     curTime,
	}
	if err := cache.RecordSuccess(ctx, key, lease1, snap, DefaultClaudeFreshness); err != nil {
		t.Fatalf("RecordSuccess: %v", err)
	}

	// Within freshness floor (60s < 180s), Reserve serves from cache with 0 fetches.
	curTime = curTime.Add(60 * time.Second)
	toFetch3, cached3, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch3) != 0 || cached3[key].BindingRemPct == nil || *cached3[key].BindingRemPct != 72 {
		t.Fatalf("Reserve 3 within floor: toFetch=%v cached=%+v err=%v", toFetch3, cached3, err)
	}

	// Past freshness floor, simulate HTTP 429 with Retry-After: 120s.
	curTime = curTime.Add(200 * time.Second)
	toFetch4, _, lease4, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch4) != 1 {
		t.Fatalf("Reserve 4 past floor: toFetch=%v err=%v", toFetch4, err)
	}
	if err := cache.RecordFailure(ctx, key, lease4, "http-429", true, 120*time.Second); err != nil {
		t.Fatalf("RecordFailure 429: %v", err)
	}

	// Stale-on-error: LastGood (72%) must still be preserved with Stale=true & BackoffUntil set.
	got, ok, err := cache.Get(ctx, key)
	if err != nil || !ok || !got.Stale || got.BindingRemPct == nil || *got.BindingRemPct != 72 || got.BackoffUntil == nil {
		t.Fatalf("Get after 429: got=%+v ok=%v err=%v", got, ok, err)
	}

	// Reserve during Retry-After backoff MUST skip.
	curTime = curTime.Add(60 * time.Second)
	toFetch5, _, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch5) != 0 {
		t.Fatalf("Reserve 5 during backoff: expected 0, got %v", toFetch5)
	}

	// After backoff + safety margin, Reserve allows fetch; subsequent success applies AIMD growth.
	curTime = curTime.Add(120 * time.Second)
	toFetch6, _, lease6, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch6) != 1 {
		t.Fatalf("Reserve 6 after backoff: expected 1, got %v", toFetch6)
	}
	snap.FetchedAt = curTime
	if err := cache.RecordSuccess(ctx, key, lease6, snap, DefaultClaudeFreshness); err != nil {
		t.Fatalf("RecordSuccess post-429: %v", err)
	}
	// AIMD grew interval from 300s (edge floor) * 1.5 = 450s, so 200s later must STILL serve from cache.
	curTime = curTime.Add(200 * time.Second)
	toFetch7, _, _, err := cache.Reserve(ctx, []string{key}, DefaultClaudeFreshness, false)
	if err != nil || len(toFetch7) != 0 {
		t.Fatalf("Reserve 7 during AIMD window: expected 0, got %v", toFetch7)
	}
}

func TestSelectRotationTarget(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	t1 := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)

	accounts := []store.AccountRecord{
		{ID: "a", Provider: "claude", Priority: 1},
		{ID: "b", Provider: "claude", Priority: 2, Quarantined: true},
		{ID: "c", Provider: "claude", Priority: 3, Disabled: true},
		{ID: "d", Provider: "claude", Priority: 2},
		{ID: "e", Provider: "claude", Priority: 1},
	}
	quotas := map[string]QuotaSnapshot{
		"a": {BindingRemPct: f(5)},
		"b": {BindingRemPct: f(99)},
		"c": {BindingRemPct: f(99)},
		"d": {BindingRemPct: f(80), Buckets: []Bucket{{RemainingPct: 80, ResetsAt: &t2}}},
		"e": {BindingRemPct: f(80), Buckets: []Bucket{{RemainingPct: 80, ResetsAt: &t1}}},
	}

	// Active at 5% <= 10% threshold: skips quarantined (b) and disabled (c), picks e over d by priority/reset.
	dec := SelectRotationTarget(accounts, quotas, "a", 10, 25, false)
	if !dec.ShouldSwitch || dec.TargetID != "e" {
		t.Fatalf("unexpected rotation decision: %+v", dec)
	}

	// Active healthy (50% > 10%): no switch unless forced.
	quotas["a"] = QuotaSnapshot{BindingRemPct: f(50)}
	dec2 := SelectRotationTarget(accounts, quotas, "a", 10, 25, false)
	if dec2.ShouldSwitch {
		t.Fatalf("should not switch healthy active account: %+v", dec2)
	}
	dec3 := SelectRotationTarget(accounts, quotas, "a", 10, 25, true)
	if !dec3.ShouldSwitch || dec3.TargetID != "e" {
		t.Fatalf("forced rotation failed: %+v", dec3)
	}
}
