//go:build unix

package cli

import (
	"fmt"
	"os"
	"syscall"
)

// chmodNoFollow opens path with O_NOFOLLOW (rejecting symlinks), verifies it is the
// expected file/directory type, and tightens permissions on the open file descriptor.
func chmodNoFollow(path string, want os.FileMode, isDir bool) error {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW
	if isDir {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if isDir && !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if !isDir && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return f.Chmod(want)
}
