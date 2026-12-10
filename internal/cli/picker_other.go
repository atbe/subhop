//go:build !linux && !darwin && !windows

package cli

import (
	"context"
	"io"
	"os"
)

func disableFileEcho(_ uintptr) (func(), error) {
	return nil, ErrEchoDisableUnsupported
}

func enableFileRawMode(_ uintptr) (func(), error) {
	return nil, ErrRawModeUnsupported
}

func platformTerminalSize(_ uintptr) (int, int) {
	return 0, 0
}

func supportsPollInput(_ io.Reader) bool {
	return false
}

func waitInputReadable(_ context.Context, _ io.Reader) (bool, bool) {
	return true, false
}

func enableOutputVT(_ io.Writer) func() {
	return func() {}
}

func notifyResize(_ chan<- os.Signal) {}
