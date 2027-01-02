package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/store"
)

const (
	UsageCacheSchema       = 1
	DefaultClaimTTL        = 90 * time.Second
	DefaultClaudeFreshness = 180 * time.Second
	DefaultCodexFreshness  = 180 * time.Second
	DefaultGrokFreshness   = 180 * time.Second
	DefaultAgyFreshness    = 60 * time.Second
	Edge429Backoff         = 5 * time.Minute
	Post429MinInterval     = 6 * time.Minute
	RetryAfterSafetyMargin = 15 * time.Second
	MaxRetryAfterClamp     = 60 * time.Minute
	Non429BackoffBase      = 30 * time.Second
	Non429BackoffCap       = 10 * time.Minute
	Recent429Window        = 60 * time.Minute
	AIMDBackoffMultiplier  = 1.5
	AIMDMaxInterval        = 30 * time.Minute
	pollJitterMaxFrac      = 0.10
	cacheLockTimeout       = 5 * time.Second
)

// CacheEntry stores last-known-good quota plus lease and AIMD backoff state.
type CacheEntry struct {
	LastGood          *QuotaSnapshot `json:"last_good,omitempty"`
	ClaimUntil        *time.Time     `json:"claim_until,omitempty"`
	ClaimOwner        string         `json:"claim_owner,omitempty"`
	BackoffUntil      *time.Time     `json:"backoff_until,omitempty"`
	BackoffIs429      bool           `json:"backoff_is_429,omitempty"`
	ConsecutiveErrors int            `json:"consecutive_errors,omitempty"`
	PollIntervalSec   float64        `json:"poll_interval_sec,omitempty"`
	Last429At         *time.Time     `json:"last_429_at,omitempty"`
	LastError         string         `json:"last_error,omitempty"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

type usageCacheDoc struct {
	SchemaVersion int                   `json:"schema_version"`
	Entries       map[string]CacheEntry `json:"entries"`
}

// UsageCache coordinates multi-surface quota caching with short-lived leases
// so concurrent callers never stampede provider quota endpoints.
// Locks are NEVER held across network I/O.
type UsageCache struct {
	cachePath string
	lockPath  string
	now       func() time.Time
}

// NewUsageCache constructs a UsageCache backed by cachePath and guarded by lockPath.
func NewUsageCache(cachePath, lockPath string) *UsageCache {
	return &UsageCache{
		cachePath: cachePath,
		lockPath:  lockPath,
		now:       time.Now,
	}
}

// SetClock overrides the clock used for freshness, lease, and backoff calculations.
func (c *UsageCache) SetClock(now func() time.Time) {
	if now == nil {
		c.now = time.Now
		return
	}
	c.now = now
}

func (c *UsageCache) clock() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

func (c *UsageCache) loadUnlocked() (*usageCacheDoc, error) {
	doc := &usageCacheDoc{
		SchemaVersion: UsageCacheSchema,
		Entries:       make(map[string]CacheEntry),
	}
	data, err := store.ReadFileNoFollow(c.cachePath, 8<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doc, nil
		}
		return nil, fmt.Errorf("read usage cache: %w", err)
	}
	if json.Unmarshal(data, doc) != nil {
		// Corrupted cache is non-authoritative: reset cleanly.
		doc = &usageCacheDoc{
			SchemaVersion: UsageCacheSchema,
			Entries:       make(map[string]CacheEntry),
		}
	}
	if doc.Entries == nil {
		doc.Entries = make(map[string]CacheEntry)
	}
	return doc, nil
}

func (c *UsageCache) saveUnlocked(doc *usageCacheDoc) error {
	doc.SchemaVersion = UsageCacheSchema
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode usage cache: %w", err)
	}
	encoded = append(encoded, '\n')
	return store.WriteFileAtomic(c.cachePath, encoded, 0o600)
}

func newLeaseToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// is429BackoffActive reports whether entry is currently inside a server HTTP 429
// backoff window. Even explicit force refreshes must respect active 429 backoffs
// so callers never hammer a rate-limited endpoint.
func is429BackoffActive(entry CacheEntry, now time.Time) bool {
	if entry.BackoffUntil == nil || !now.Before(*entry.BackoffUntil) {
		return false
	}
	if entry.BackoffIs429 {
		return true
	}
	return entry.Last429At != nil && !entry.UpdatedAt.After(entry.Last429At.Add(time.Second))
}

// applyPositiveJitter adds a small random [0%, +10%] jitter so multi-host pollers
// never stay in lockstep while strictly preserving the minimum floor.
func applyPositiveJitter(sec float64) float64 {
	if sec <= 0 {
		return sec
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return sec
	}
	u := float64(uint16(b[0])<<8|uint16(b[1])) / 65535.0
	return sec * (1.0 + u*pollJitterMaxFrac)
}

// Reserve acquires the short-lived cache lock, determines which keys are eligible
// to fetch (respecting freshness, active leases, and backoff windows), stamps a
// 90s claimUntil lease on those keys, and releases the lock before any network I/O.
func (c *UsageCache) Reserve(ctx context.Context, keys []string, freshnessFloor time.Duration, force bool) (toFetch []string, cached map[string]QuotaSnapshot, lease string, err error) {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return nil, nil, "", err
	}

	now := c.clock()
	lease = newLeaseToken()
	claimUntil := now.Add(DefaultClaimTTL)
	cached = make(map[string]QuotaSnapshot, len(keys))
	mutated := false

	for _, key := range keys {
		entry := doc.Entries[key]
		// Compute effective freshness floor before deciding whether cached LastGood is expired.
		effectiveFloor := freshnessFloor
		if entry.PollIntervalSec > effectiveFloor.Seconds() {
			effectiveFloor = time.Duration(entry.PollIntervalSec * float64(time.Second))
		}
		lastGoodExpired := entry.LastGood != nil && effectiveFloor > 0 && now.Sub(entry.LastGood.FetchedAt) >= effectiveFloor

		active429 := is429BackoffActive(entry, now)
		activeLease := !force && entry.ClaimUntil != nil && now.Before(*entry.ClaimUntil)
		activeBackoff := !force && entry.BackoffUntil != nil && now.Before(*entry.BackoffUntil)
		stillFresh := !force && entry.LastGood != nil && now.Sub(entry.LastGood.FetchedAt) < effectiveFloor

		if entry.LastGood != nil {
			snap := *entry.LastGood
			if entry.LastError != "" {
				snap.Stale = true
				snap.Error = entry.LastError
			} else if lastGoodExpired && (active429 || activeLease || activeBackoff) {
				// Expired sample returned without refreshing (another collector's lease or backoff):
				// mark Stale so failover policies never act on an arbitrarily old reading as fresh.
				snap.Stale = true
			}
			if entry.BackoffUntil != nil && now.Before(*entry.BackoffUntil) {
				snap.BackoffUntil = entry.BackoffUntil
			}
			cached[key] = snap
		}

		// Active server HTTP 429 backoff: NEVER bypass, even on explicit force refresh.
		if active429 {
			continue
		}
		// Active lease held by another collector: never double-fetch unless explicitly forced.
		if activeLease {
			continue
		}
		// Active non-429 backoff window: honor backoff unless explicitly forced.
		if activeBackoff {
			continue
		}
		// Freshness floor (and persisted AIMD interval if larger).
		if stillFresh {
			continue
		}

		entry.ClaimUntil = &claimUntil
		entry.ClaimOwner = lease
		entry.UpdatedAt = now
		doc.Entries[key] = entry
		toFetch = append(toFetch, key)
		mutated = true
	}

	if mutated {
		if err := c.saveUnlocked(doc); err != nil {
			return nil, nil, "", err
		}
	}
	return toFetch, cached, lease, nil
}

// RecordSuccess persists a fresh QuotaSnapshot, clears the claim lease and error
// counters, and updates AIMD poll cadence.
func (c *UsageCache) RecordSuccess(ctx context.Context, key, lease string, snap QuotaSnapshot, baseInterval time.Duration) error {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return err
	}
	now := c.clock()
	if snap.FetchedAt.IsZero() {
		snap.FetchedAt = now
	}
	snap.Stale = false
	snap.Error = ""
	snap.BackoffUntil = nil

	entry := doc.Entries[key]
	if entry.ClaimOwner == lease || entry.ClaimOwner == "" {
		entry.ClaimUntil = nil
		entry.ClaimOwner = ""
	}
	entry.LastGood = &snap
	entry.ConsecutiveErrors = 0
	entry.LastError = ""
	entry.BackoffUntil = nil
	entry.BackoffIs429 = false

	// AIMD cadence: if a 429 occurred within the trailing hour, grow interval
	// multiplicatively with a Post429MinInterval (6m) floor up to AIMDMaxInterval;
	// otherwise decay back to baseInterval with small positive jitter.
	curSec := entry.PollIntervalSec
	if curSec < baseInterval.Seconds() {
		curSec = baseInterval.Seconds()
	}
	if entry.Last429At != nil && now.Sub(*entry.Last429At) < Recent429Window {
		nextSec := curSec * AIMDBackoffMultiplier
		if nextSec < Post429MinInterval.Seconds() {
			nextSec = Post429MinInterval.Seconds()
		}
		nextSec = applyPositiveJitter(nextSec)
		if nextSec > AIMDMaxInterval.Seconds() {
			nextSec = AIMDMaxInterval.Seconds()
		}
		entry.PollIntervalSec = nextSec
	} else {
		entry.PollIntervalSec = applyPositiveJitter(baseInterval.Seconds())
	}
	entry.UpdatedAt = now
	doc.Entries[key] = entry
	return c.saveUnlocked(doc)
}

// RecordFailure records a fetch failure without erasing LastGood (stale-on-error).
// Honors clamped Retry-After on HTTP 429 and exponential backoff otherwise.
func (c *UsageCache) RecordFailure(ctx context.Context, key, lease, errMsg string, is429 bool, retryAfter time.Duration) error {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return err
	}
	now := c.clock()
	entry := doc.Entries[key]
	if entry.ClaimOwner == lease || entry.ClaimOwner == "" {
		entry.ClaimUntil = nil
		entry.ClaimOwner = ""
	}
	entry.ConsecutiveErrors++
	entry.LastError = errMsg

	var wait time.Duration
	if is429 {
		t429 := now
		entry.Last429At = &t429
		switch {
		case retryAfter > 0:
			wait = retryAfter + RetryAfterSafetyMargin
			if wait > MaxRetryAfterClamp {
				wait = MaxRetryAfterClamp
			}
		default:
			wait = Edge429Backoff
		}
		if entry.PollIntervalSec < Edge429Backoff.Seconds() {
			entry.PollIntervalSec = Edge429Backoff.Seconds()
		}
	} else {
		shift := entry.ConsecutiveErrors - 1
		if shift > 10 {
			shift = 10
		}
		mult := math.Pow(2, float64(shift))
		wait = time.Duration(float64(Non429BackoffBase) * mult)
		if wait > Non429BackoffCap {
			wait = Non429BackoffCap
		}
	}
	until := now.Add(wait)
	entry.BackoffUntil = &until
	entry.BackoffIs429 = is429
	entry.UpdatedAt = now
	doc.Entries[key] = entry
	return c.saveUnlocked(doc)
}

// ReleaseLease clears an active fetch claim owned by lease without recording an error
// or backoff (for example when the caller's context was cancelled before the request completed).
func (c *UsageCache) ReleaseLease(ctx context.Context, key, lease string) error {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return err
	}
	entry, ok := doc.Entries[key]
	if !ok {
		return nil
	}
	if entry.ClaimOwner != lease {
		return nil
	}
	entry.ClaimUntil = nil
	entry.ClaimOwner = ""
	doc.Entries[key] = entry
	return c.saveUnlocked(doc)
}

// Get returns the cached QuotaSnapshot for key without mutating leases.
func (c *UsageCache) Get(ctx context.Context, key string) (*QuotaSnapshot, bool, error) {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return nil, false, err
	}
	entry, ok := doc.Entries[key]
	if !ok || entry.LastGood == nil {
		return nil, false, nil
	}
	snap := *entry.LastGood
	if entry.LastError != "" {
		snap.Stale = true
		snap.Error = entry.LastError
	}
	now := c.clock()
	if entry.BackoffUntil != nil && now.Before(*entry.BackoffUntil) {
		snap.BackoffUntil = entry.BackoffUntil
	}
	return &snap, true, nil
}

// Peek returns the raw CacheEntry (including last error and backoff window) without mutating leases.
func (c *UsageCache) Peek(ctx context.Context, key string) (CacheEntry, bool, error) {
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return CacheEntry{}, false, err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return CacheEntry{}, false, err
	}
	entry, ok := doc.Entries[key]
	return entry, ok, nil
}

// NeedsFetch reports whether any key in keys is eligible for a live fetch without mutating leases.
func (c *UsageCache) NeedsFetch(ctx context.Context, keys []string, freshnessFloor time.Duration, force bool) (bool, error) {
	if len(keys) == 0 {
		return false, nil
	}
	h, err := lock.AcquireFile(ctx, c.lockPath, cacheLockTimeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = h.Unlock() }()

	doc, err := c.loadUnlocked()
	if err != nil {
		return false, err
	}
	now := c.clock()
	for _, key := range keys {
		entry := doc.Entries[key]
		if is429BackoffActive(entry, now) {
			continue
		}
		if !force && entry.ClaimUntil != nil && now.Before(*entry.ClaimUntil) {
			continue
		}
		if !force && entry.BackoffUntil != nil && now.Before(*entry.BackoffUntil) {
			continue
		}
		effectiveFloor := freshnessFloor
		if entry.PollIntervalSec > effectiveFloor.Seconds() {
			effectiveFloor = time.Duration(entry.PollIntervalSec * float64(time.Second))
		}
		if !force && entry.LastGood != nil && now.Sub(entry.LastGood.FetchedAt) < effectiveFloor {
			continue
		}
		return true, nil
	}
	return false, nil
}
