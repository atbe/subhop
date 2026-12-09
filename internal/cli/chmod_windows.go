//go:build windows

package cli

import "os"

// chmodNoFollow is a no-op on Windows where POSIX mode bits do not apply.
func chmodNoFollow(_ string, _ os.FileMode, _ bool) error {
	return nil
}
