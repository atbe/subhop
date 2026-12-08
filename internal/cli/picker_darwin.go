//go:build darwin

package cli

import (
	"syscall"
	"unsafe"
)

func disableFileEcho(fd uintptr) (func(), error) {
	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TIOCGETA),
		uintptr(unsafe.Pointer(&oldState)),
	); errno != 0 {
		return nil, ErrEchoDisableUnsupported
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TIOCSETA),
		uintptr(unsafe.Pointer(&newState)),
	); errno != 0 {
		return nil, ErrEchoDisableUnsupported
	}

	restore := func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			fd,
			uintptr(syscall.TIOCSETA),
			uintptr(unsafe.Pointer(&oldState)),
		)
	}
	return restore, nil
}
