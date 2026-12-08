package lock

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"
)

var (
	// ErrLockTimeout is returned when a lock cannot be acquired before deadline.
	ErrLockTimeout = errors.New("lock acquisition timed out")
	// ErrLockLost is returned if a directory lock heartbeat fails past staleness.
	ErrLockLost = errors.New("lock lost due to heartbeat failure")
)

const (
	ClaudeCredentialsStaleness = 60 * time.Second
	ClaudeConfigStaleness      = 10 * time.Second
	DefaultTouchInterval       = 3 * time.Second
	DefaultLockTimeout         = 9 * time.Second
	TakeoverStaleness          = 5 * time.Second
)

// Handle represents a held mutual-exclusion lock.
type Handle interface {
	Unlock() error
	// Lost returns a channel closed if a background lock heartbeat fails past staleness.
	// File locks return nil.
	Lost() <-chan struct{}
}

// ProperLockOptions configures proper-lockfile-compatible directory lock behavior.
type ProperLockOptions struct {
	StaleAfter    time.Duration
	TouchInterval time.Duration
	Timeout       time.Duration
}

// ClaudeCredLockOptions returns options matching Claude Code's 60s credential locks.
func ClaudeCredLockOptions(timeout time.Duration) ProperLockOptions {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	return ProperLockOptions{
		StaleAfter:    ClaudeCredentialsStaleness,
		TouchInterval: DefaultTouchInterval,
		Timeout:       timeout,
	}
}

// ClaudeConfigLockOptions returns options matching Claude Code's 10s global config lock.
func ClaudeConfigLockOptions(timeout time.Duration) ProperLockOptions {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	return ProperLockOptions{
		StaleAfter:    ClaudeConfigStaleness,
		TouchInterval: DefaultTouchInterval,
		Timeout:       timeout,
	}
}

// ClaudeOAuthRefreshLockDir returns Claude Code's primary OAuth refresh lock path.
func ClaudeOAuthRefreshLockDir(configHome string) string {
	return filepath.Join(configHome, ".oauth_refresh.lock")
}

// ClaudeLegacyCredLockDir returns Claude Code's legacy credential lock path (<configHome>.lock).
func ClaudeLegacyCredLockDir(configHome string) string {
	clean := filepath.Clean(configHome)
	return clean + ".lock"
}

// ClaudeGlobalConfigLockDir returns Claude Code's global config lock path (<globalConfigPath>.lock).
func ClaudeGlobalConfigLockDir(globalConfigPath string) string {
	clean := filepath.Clean(globalConfigPath)
	return clean + ".lock"
}

// AcquireClaudeTriad acquires Claude Code's native proper-lockfile triad in strict order:
//  1. <configHome>/.oauth_refresh.lock (stale 60s)
//  2. <configHome>.lock (stale 60s)
//  3. <globalConfigPath>.lock (stale 10s)
//
// On partial failure, acquired locks are unwound in strict reverse order.
func AcquireClaudeTriad(ctx context.Context, configHome, globalConfigPath string, timeout time.Duration) (Handle, error) {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	credOpts := ClaudeCredLockOptions(timeout)
	cfgOpts := ClaudeConfigLockOptions(timeout)

	h1, err := AcquireProperLock(ctx, ClaudeOAuthRefreshLockDir(configHome), credOpts)
	if err != nil {
		return nil, fmt.Errorf("acquire claude primary oauth lock: %w", err)
	}
	h2, err := AcquireProperLock(ctx, ClaudeLegacyCredLockDir(configHome), credOpts)
	if err != nil {
		_ = h1.Unlock()
		return nil, fmt.Errorf("acquire claude legacy cred lock: %w", err)
	}
	h3, err := AcquireProperLock(ctx, ClaudeGlobalConfigLockDir(globalConfigPath), cfgOpts)
	if err != nil {
		_ = h2.Unlock()
		_ = h1.Unlock()
		return nil, fmt.Errorf("acquire claude config lock: %w", err)
	}
	return newCompositeHandle(h1, h2, h3), nil
}

// AcquireClaudeCredLocks acquires only Claude Code's credential lock pair (primary then legacy).
func AcquireClaudeCredLocks(ctx context.Context, configHome string, timeout time.Duration) (Handle, error) {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	credOpts := ClaudeCredLockOptions(timeout)
	h1, err := AcquireProperLock(ctx, ClaudeOAuthRefreshLockDir(configHome), credOpts)
	if err != nil {
		return nil, fmt.Errorf("acquire claude primary oauth lock: %w", err)
	}
	h2, err := AcquireProperLock(ctx, ClaudeLegacyCredLockDir(configHome), credOpts)
	if err != nil {
		_ = h1.Unlock()
		return nil, fmt.Errorf("acquire claude legacy cred lock: %w", err)
	}
	return newCompositeHandle(h1, h2), nil
}

type compositeHandle struct {
	handles []Handle
	lost    chan struct{}
	stop    chan struct{}
	once    sync.Once
}

func newCompositeHandle(handles ...Handle) *compositeHandle {
	c := &compositeHandle{
		handles: handles,
		lost:    make(chan struct{}),
		stop:    make(chan struct{}),
	}
	var lostOnce sync.Once
	for _, h := range handles {
		ch := h.Lost()
		if ch == nil {
			continue
		}
		go func(src <-chan struct{}) {
			select {
			case <-src:
				lostOnce.Do(func() { close(c.lost) })
			case <-c.stop:
			}
		}(ch)
	}
	return c
}

func (c *compositeHandle) Lost() <-chan struct{} {
	return c.lost
}

func (c *compositeHandle) Unlock() error {
	var firstErr error
	c.once.Do(func() {
		close(c.stop)
		for i := len(c.handles) - 1; i >= 0; i-- {
			if err := c.handles[i].Unlock(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}
