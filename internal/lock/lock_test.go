package lock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAcquireFileMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), ".tool.lock")
	ctx := context.Background()

	h1, err := AcquireFile(ctx, lockPath, time.Second)
	if err != nil {
		t.Fatalf("AcquireFile h1: %v", err)
	}

	if _, err := AcquireFile(ctx, lockPath, 150*time.Millisecond); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("expected ErrLockTimeout, got %v", err)
	}

	if err := h1.Unlock(); err != nil {
		t.Fatalf("Unlock h1: %v", err)
	}

	h2, err := AcquireFile(ctx, lockPath, time.Second)
	if err != nil {
		t.Fatalf("AcquireFile h2 after release: %v", err)
	}
	_ = h2.Unlock()
}

func TestProperLockMutualExclusionAndStaleTakeover(t *testing.T) {
	tmp := t.TempDir()
	lockDir := filepath.Join(tmp, ".oauth_refresh.lock")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Backdate directory mtime to simulate a crashed holder.
	old := time.Now().Add(-5 * time.Second)
	if err := os.Chtimes(lockDir, old, old); err != nil {
		t.Fatal(err)
	}

	opts := ProperLockOptions{
		StaleAfter:    500 * time.Millisecond,
		TouchInterval: 80 * time.Millisecond,
		Timeout:       3 * time.Second,
	}

	// Race 4 concurrent waiters against the same stale lock.
	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 4)

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := AcquireProperLock(context.Background(), lockDir, opts)
			if err != nil {
				errs <- err
				return
			}
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(120 * time.Millisecond)
			active.Add(-1)
			if err := h.Unlock(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent waiter error: %v", err)
	}
	if maxActive.Load() != 1 {
		t.Fatalf("mutual exclusion violated: maxActive = %d", maxActive.Load())
	}
}

func TestProperLockHeartbeatAndLostSignal(t *testing.T) {
	lockDir := filepath.Join(t.TempDir(), ".heartbeat.lock")
	opts := ProperLockOptions{
		StaleAfter:    250 * time.Millisecond,
		TouchInterval: 40 * time.Millisecond,
		Timeout:       time.Second,
	}
	h, err := AcquireProperLock(context.Background(), lockDir, opts)
	if err != nil {
		t.Fatalf("AcquireProperLock: %v", err)
	}
	// Verify lock survives past StaleAfter while heartbeat runs.
	time.Sleep(320 * time.Millisecond)
	select {
	case <-h.Lost():
		t.Fatal("lock unexpectedly marked lost while healthy")
	default:
	}

	// Externally remove lockDir to trigger Lost() notification.
	if err := os.Remove(lockDir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.Lost():
	case <-time.After(time.Second):
		t.Fatal("expected Lost() to close after external lock removal")
	}
	_ = h.Unlock()
}

func TestAcquireClaudeTriadAndReverseUnwind(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, ".claude")
	globalCfg := filepath.Join(tmp, ".claude.json")
	if err := os.MkdirAll(cfgHome, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pre-hold the 3rd lock so triad acquisition fails on step 3 and must unwind locks 1 & 2.
	thirdLock := ClaudeGlobalConfigLockDir(globalCfg)
	if err := os.Mkdir(thirdLock, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireClaudeTriad(context.Background(), cfgHome, globalCfg, 200*time.Millisecond); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("expected ErrLockTimeout on contended 3rd lock, got %v", err)
	}
	// Locks 1 and 2 must be unwound cleanly.
	if _, err := os.Stat(ClaudeOAuthRefreshLockDir(cfgHome)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("primary lock was not unwound: %v", err)
	}
	if _, err := os.Stat(ClaudeLegacyCredLockDir(cfgHome)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy lock was not unwound: %v", err)
	}

	// Remove contention and acquire full triad.
	if err := os.Remove(thirdLock); err != nil {
		t.Fatal(err)
	}
	h, err := AcquireClaudeTriad(context.Background(), cfgHome, globalCfg, time.Second)
	if err != nil {
		t.Fatalf("AcquireClaudeTriad: %v", err)
	}
	if h.Lost() == nil {
		t.Fatal("expected non-nil Lost channel on triad")
	}
	if err := h.Unlock(); err != nil {
		t.Fatalf("Unlock triad: %v", err)
	}

	// Also exercise AcquireClaudeCredLocks + partial unwind on 2nd lock.
	legacyLock := ClaudeLegacyCredLockDir(cfgHome)
	if err := os.Mkdir(legacyLock, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireClaudeCredLocks(context.Background(), cfgHome, 150*time.Millisecond); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("expected timeout on contended legacy lock, got %v", err)
	}
	if _, err := os.Stat(ClaudeOAuthRefreshLockDir(cfgHome)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("primary lock not unwound on cred-pair failure: %v", err)
	}
	_ = os.Remove(legacyLock)

	hc, err := AcquireClaudeCredLocks(context.Background(), cfgHome, time.Second)
	if err != nil {
		t.Fatalf("AcquireClaudeCredLocks: %v", err)
	}
	if err := hc.Unlock(); err != nil {
		t.Fatalf("Unlock cred locks: %v", err)
	}
}

func TestProperLockRejectsNonDirAndRespectsContextCancel(t *testing.T) {
	tmp := t.TempDir()
	filePath := filepath.Join(tmp, "notadir.lock")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireProperLock(context.Background(), filePath, ProperLockOptions{Timeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("expected error when lock path is a regular file")
	}

	ctx, cancel := context.WithCancel(context.Background())
	lockDir := filepath.Join(tmp, "cancel.lock")
	h, err := AcquireProperLock(context.Background(), lockDir, ProperLockOptions{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Unlock() }()
	cancel()
	if _, err := AcquireProperLock(ctx, lockDir, ProperLockOptions{Timeout: time.Second}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestStaleLockOwnerDoesNotTouchOrRemoveSuccessorsLock(t *testing.T) {
	lockDir := filepath.Join(t.TempDir(), ".takeover-safety.lock")
	opts := ProperLockOptions{
		StaleAfter:    200 * time.Millisecond,
		TouchInterval: 60 * time.Millisecond,
		Timeout:       2 * time.Second,
	}
	h1, err := AcquireProperLock(context.Background(), lockDir, opts)
	if err != nil {
		t.Fatalf("AcquireProperLock h1: %v", err)
	}

	// Simulate h1 stalling past staleness: replace lockDir with a fresh directory
	// representing successor h2 taking over the stale lock.
	if err := os.Remove(lockDir); err != nil {
		t.Fatal(err)
	}
	h2, err := AcquireProperLock(context.Background(), lockDir, opts)
	if err != nil {
		t.Fatalf("AcquireProperLock h2: %v", err)
	}
	h2Info, err := os.Lstat(lockDir)
	if err != nil {
		t.Fatal(err)
	}

	// h1's heartbeat MUST detect identity loss via os.SameFile and close Lost().
	select {
	case <-h1.Lost():
	case <-time.After(time.Second):
		t.Fatal("expected h1.Lost() to close after successor replaced lockDir")
	}

	// h1.Unlock() MUST return ErrLockLost and MUST NOT delete h2's lock directory!
	if err := h1.Unlock(); !errors.Is(err, ErrLockLost) {
		t.Fatalf("expected ErrLockLost from stale h1.Unlock(), got %v", err)
	}
	afterInfo, err := os.Lstat(lockDir)
	if err != nil || !os.SameFile(h2Info, afterInfo) {
		t.Fatalf("stale h1 deleted or altered h2's lockDir! err=%v", err)
	}
	if err := h2.Unlock(); err != nil {
		t.Fatalf("h2.Unlock() failed: %v", err)
	}
}
