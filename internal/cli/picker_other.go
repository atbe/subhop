//go:build !linux && !darwin && !windows

package cli

func disableFileEcho(_ uintptr) (func(), error) {
	return nil, ErrEchoDisableUnsupported
}

func enableFileRawMode(_ uintptr) (func(), error) {
	return nil, ErrRawModeUnsupported
}
