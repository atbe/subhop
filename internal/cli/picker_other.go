//go:build !linux && !darwin && !windows

package cli

func disableFileEcho(_ uintptr) (func(), error) {
	return nil, ErrEchoDisableUnsupported
}
