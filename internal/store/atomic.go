package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// CheckRegularOrAbsent rejects symlinks, directories, FIFOs, and special files.
func CheckRegularOrAbsent(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink target: %s", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file target: %s", path)
	}
	return nil
}

// WriteFileAtomic writes data to path via temp file + chmod + fsync + rename.
// Refuses symlinks and non-regular files at path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o600
	}
	if err := CheckRegularOrAbsent(path); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("mkdir parent %s: %w", parent, err)
	}
	tmp, err := os.CreateTemp(parent, ".subhop-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	if dir, err := os.Open(parent); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	success = true
	return nil
}

// FileMtimeMilli returns the file's whole-millisecond modification time, or 0
// if the file does not exist or cannot be stat'd.
func FileMtimeMilli(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return info.ModTime().UnixMilli()
}

// WriteFileAtomicAdvanceMtime writes data atomically to path and guarantees
// that the published file's whole-millisecond mtime strictly exceeds
// prevMtimeMs without pushing timestamps into the future on normal clocks.
// If prevMtimeMs <= 0, it publishes atomically and returns the published mtime.
func WriteFileAtomicAdvanceMtime(path string, data []byte, perm os.FileMode, prevMtimeMs int64) (int64, error) {
	if perm == 0 {
		perm = 0o600
	}
	if err := CheckRegularOrAbsent(path); err != nil {
		return 0, err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return 0, fmt.Errorf("mkdir parent %s: %w", parent, err)
	}
	tmp, err := os.CreateTemp(parent, ".subhop-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return 0, fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close temp file: %w", err)
	}

	if prevMtimeMs > 0 {
		if err := ensureTempMtimeStrictlyAfter(tmpPath, prevMtimeMs); err != nil {
			return 0, err
		}
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return 0, fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	if dir, err := os.Open(parent); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	success = true

	info, err := os.Lstat(path)
	if err != nil {
		return 0, fmt.Errorf("stat published file %s: %w", path, err)
	}
	publishedMs := info.ModTime().UnixMilli()
	if prevMtimeMs > 0 && publishedMs <= prevMtimeMs {
		return publishedMs, fmt.Errorf("published file mtime %d did not advance past %d", publishedMs, prevMtimeMs)
	}
	return publishedMs, nil
}

func ensureTempMtimeStrictlyAfter(tmpPath string, prevMtimeMs int64) error {
	const (
		maxAttempts     = 60
		maxWaitAheadMs  = 2000
		coarseRetryStep = 5 * time.Millisecond
	)
	info, err := os.Stat(tmpPath)
	if err != nil {
		return fmt.Errorf("stat temp file: %w", err)
	}
	if info.ModTime().UnixMilli() > prevMtimeMs {
		return nil
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		now := time.Now()
		nowMs := now.UnixMilli()
		if nowMs <= prevMtimeMs {
			deltaMs := prevMtimeMs - nowMs
			if deltaMs > maxWaitAheadMs {
				// Existing file had a far-future timestamp; do not hang waiting
				// for wall clock. Bump minimally past prevMtimeMs so watchers
				// still observe a strictly newer mtime.
				target := time.UnixMilli(prevMtimeMs + 1)
				if err := os.Chtimes(tmpPath, target, target); err != nil {
					return fmt.Errorf("advance far-future temp mtime: %w", err)
				}
				return nil
			}
			time.Sleep(time.Duration(deltaMs+1) * time.Millisecond)
			now = time.Now()
		} else if attempt > 0 {
			time.Sleep(coarseRetryStep)
			now = time.Now()
		}

		if err := os.Chtimes(tmpPath, now, now); err != nil {
			return fmt.Errorf("set temp file mtime: %w", err)
		}
		info, err = os.Stat(tmpPath)
		if err != nil {
			return fmt.Errorf("stat temp file after chtimes: %w", err)
		}
		if info.ModTime().UnixMilli() > prevMtimeMs {
			return nil
		}
	}
	return fmt.Errorf("filesystem mtime did not advance past %d after retries", prevMtimeMs)
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
