//go:build unix

package lock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type fileHandle struct {
	file *os.File
	once sync.Once
}

func (h *fileHandle) Lost() <-chan struct{} {
	return nil
}

func (h *fileHandle) Unlock() error {
	var err error
	h.once.Do(func() {
		unlockErr := syscall.Flock(int(h.file.Fd()), syscall.LOCK_UN)
		closeErr := h.file.Close()
		if unlockErr != nil {
			err = unlockErr
		} else {
			err = closeErr
		}
	})
	return err
}

// AcquireFile acquires an exclusive advisory flock on path with bounded wait.
func AcquireFile(ctx context.Context, path string, timeout time.Duration) (Handle, error) {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &fileHandle{file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("flock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLockTimeout, filepath.Base(path))
		}
		if err := sleepRemaining(ctx, 40*time.Millisecond, deadline); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
}
