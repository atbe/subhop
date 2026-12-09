package lock

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	takeoverSuffix   = ".takeover"
	declineBackoff   = 50 * time.Millisecond
	minRetrySleep    = 120 * time.Millisecond
	retrySleepJitter = 130 * time.Millisecond
)

type properHandle struct {
	lockDir      string
	acquiredInfo os.FileInfo
	dirPin       *os.File // pins directory inode on Unix so unlink+mkdir cannot reuse it while held
	stopCh       chan struct{}
	doneCh       chan struct{}
	lostCh       chan struct{}
	once         sync.Once
}

func (h *properHandle) Lost() <-chan struct{} {
	return h.lostCh
}

func (h *properHandle) stillOwned() bool {
	if h.acquiredInfo == nil {
		return false
	}
	cur, err := os.Lstat(h.lockDir)
	if err != nil || !cur.IsDir() {
		return false
	}
	return os.SameFile(h.acquiredInfo, cur)
}

func (h *properHandle) Unlock() error {
	var err error
	h.once.Do(func() {
		close(h.stopCh)
		<-h.doneCh
		owned := h.stillOwned()
		if h.dirPin != nil {
			_ = h.dirPin.Close()
		}
		if !owned {
			err = ErrLockLost
			return
		}
		removeErr := os.Remove(h.lockDir)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = fmt.Errorf("release proper lock %s: %w", h.lockDir, removeErr)
		}
	})
	return err
}

// AcquireProperLock acquires a proper-lockfile-compatible directory lock using
// atomic mkdir, maintains mtime via background touch, and serializes stale-lock
// cleanup across subhop waiters with a sibling .takeover directory.
func AcquireProperLock(ctx context.Context, lockDir string, opts ProperLockOptions) (Handle, error) {
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = ClaudeConfigStaleness
	}
	if opts.TouchInterval <= 0 {
		opts.TouchInterval = DefaultTouchInterval
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultLockTimeout
	}
	if err := os.MkdirAll(filepath.Dir(lockDir), 0o700); err != nil {
		return nil, fmt.Errorf("create lock parent dir: %w", err)
	}

	deadline := time.Now().Add(opts.Timeout)
	for {
		if err := os.Mkdir(lockDir, 0o700); err == nil {
			break
		} else if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("mkdir lock %s: %w", lockDir, err)
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: %s", ErrLockTimeout, filepath.Base(lockDir))
		}

		info, err := os.Lstat(lockDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if err := sleepRemaining(ctx, declineBackoff, deadline); err != nil {
					return nil, err
				}
				continue
			}
			return nil, fmt.Errorf("lstat lock %s: %w", lockDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("lock path %s is not a directory", lockDir)
		}

		if time.Since(info.ModTime()) > opts.StaleAfter {
			if !removeIfStillStale(lockDir, opts.StaleAfter) {
				if err := sleepRemaining(ctx, declineBackoff, deadline); err != nil {
					return nil, err
				}
			}
			continue
		}

		wait := minRetrySleep + time.Duration(rand.Int64N(int64(retrySleepJitter)))
		if err := sleepRemaining(ctx, wait, deadline); err != nil {
			return nil, err
		}
	}

	var dirPin *os.File
	var acquiredInfo os.FileInfo
	if runtime.GOOS != "windows" {
		// Pin the directory inode via an open FD so an unlink+mkdir takeover
		// cannot reuse the same inode while this handle is still live.
		f, openErr := os.Open(lockDir)
		if openErr != nil {
			_ = os.Remove(lockDir)
			return nil, fmt.Errorf("open acquired lock %s: %w", lockDir, openErr)
		}
		fi, statErr := f.Stat()
		if statErr != nil || !fi.IsDir() {
			_ = f.Close()
			_ = os.Remove(lockDir)
			return nil, fmt.Errorf("stat acquired lock %s: %w", lockDir, statErr)
		}
		dirPin = f
		acquiredInfo = fi
	} else {
		fi, statErr := os.Lstat(lockDir)
		if statErr != nil || !fi.IsDir() {
			_ = os.Remove(lockDir)
			return nil, fmt.Errorf("stat acquired lock %s: %w", lockDir, statErr)
		}
		acquiredInfo = fi
	}

	h := &properHandle{
		lockDir:      lockDir,
		acquiredInfo: acquiredInfo,
		dirPin:       dirPin,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
		lostCh:       make(chan struct{}),
	}
	go h.touchLoop(opts.TouchInterval, opts.StaleAfter)
	return h, nil
}

func (h *properHandle) touchLoop(interval, staleAfter time.Duration) {
	defer close(h.doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastOK := time.Now()
	lostClosed := false
	markLost := func() {
		if !lostClosed {
			lostClosed = true
			close(h.lostCh)
		}
	}
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			if !h.stillOwned() {
				markLost()
				return
			}
			now := time.Now()
			if err := os.Chtimes(h.lockDir, now, now); err != nil {
				if errors.Is(err, os.ErrNotExist) || time.Since(lastOK) > staleAfter {
					markLost()
					if errors.Is(err, os.ErrNotExist) {
						return
					}
				}
				continue
			}
			lastOK = now
		}
	}
}

// RemoveStaleProperLock safely removes an empty proper-lockfile directory whose
// mtime is older than staleAfter, serialized via a sibling .takeover directory.
func RemoveStaleProperLock(lockDir string, staleAfter time.Duration) bool {
	return removeIfStillStale(lockDir, staleAfter)
}

// removeIfStillStale serializes stale-lock removal across competing waiters
// via a sibling .takeover directory and re-checks mtime before calling os.Remove.
func removeIfStillStale(lockDir string, staleAfter time.Duration) bool {
	takeover := lockDir + takeoverSuffix
	if err := os.Mkdir(takeover, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, statErr := os.Lstat(takeover); statErr == nil && time.Since(info.ModTime()) > TakeoverStaleness {
				if info.IsDir() {
					_ = os.Remove(takeover)
				}
			}
		}
		return false
	}
	defer func() {
		_ = os.Remove(takeover)
	}()

	info, err := os.Lstat(lockDir)
	if err != nil || !info.IsDir() {
		return false
	}
	if time.Since(info.ModTime()) <= staleAfter {
		return false
	}
	// os.Remove removes only an empty directory; fail closed on unexpected content.
	return os.Remove(lockDir) == nil
}

func sleepRemaining(ctx context.Context, want time.Duration, deadline time.Time) error {
	left := time.Until(deadline)
	if left <= 0 {
		return ErrLockTimeout
	}
	if want > left {
		want = left
	}
	timer := time.NewTimer(want)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
