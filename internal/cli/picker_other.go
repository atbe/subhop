//go:build !linux && !darwin && !windows

package cli

import "os"

func disableFileEcho(_ uintptr) (func(), error) {
	return nil, ErrEchoDisableUnsupported
}

func enableFileRawMode(_ uintptr) (func(), error) {
	return nil, ErrRawModeUnsupported
}

func platformTerminalSize(_ uintptr) (int, int) {
	return 0, 0
}

func notifyResize(_ chan<- os.Signal) {}
