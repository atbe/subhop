//go:build !linux && !darwin && !windows

package cli

func disableFileEcho(_ uintptr) (func(), error) {
	return nil, ErrEchoDisableUnsupported
}

func enableFileRawMode(_ uintptr) (func(), error) {
	return nil, ErrRawModeUnsupported
}

func platformTerminalSize(_ uintptr) (int, int) {
	return 0, 0
}
