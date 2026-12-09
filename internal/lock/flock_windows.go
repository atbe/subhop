//go:build windows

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
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	lockfileExclusiveLock   = 0x00000002
	lockfileFailImmediately = 0x00000001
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
		var ol syscall.Overlapped
		r1, _, e1 := procUnlockFileEx.Call(
			h.file.Fd(),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		closeErr := h.file.Close()
		if r1 == 0 {
			err = e1
		} else {
			err = closeErr
		}
	})
	return err
}

// AcquireFile acquires an exclusive Windows LockFileEx lock on path.
func AcquireFile(ctx context.Context, path string, timeout time.Duration) (Handle, error) {
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	deadline := time.Now().Add(timeout)
	for {
		var ol syscall.Overlapped
		r1, _, _ := procLockFileEx.Call(
			f.Fd(),
			uintptr(lockfileExclusiveLock|lockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 != 0 {
			return &fileHandle{file: f}, nil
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

// TryRemoveStaleFileLock verifies that path is a regular, unlocked lock file older
// than staleAfter. When dryRun is true it only reports eligibility without deleting.
func TryRemoveStaleFileLock(path string, staleAfter time.Duration, dryRun bool) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !info.Mode().IsRegular() || time.Since(info.ModTime()) <= staleAfter {
		return false, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var ol syscall.Overlapped
	r1, _, _ := procLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		return false, nil
	}
	_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	_ = f.Close()
	if dryRun {
		return true, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}
