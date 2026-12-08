//go:build windows

package store

import (
	"fmt"
	"io"
	"os"
)

// ReadFileNoFollow verifies path is a regular file (not a symlink/reparse point)
// and reads at most maxBytes bytes.
func ReadFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	if err := CheckRegularOrAbsent(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max size %d bytes", path, maxBytes)
	}
	return data, nil
}
