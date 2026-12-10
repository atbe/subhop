//go:build darwin

package cli

import (
	"os"
	"os/signal"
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

func enableFileRawMode(fd uintptr) (func(), error) {
	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TIOCGETA),
		uintptr(unsafe.Pointer(&oldState)),
	); errno != 0 {
		return nil, ErrRawModeUnsupported
	}

	newState := oldState
	newState.Iflag &^= syscall.ICRNL | syscall.IXON
	newState.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	newState.Cc[syscall.VMIN] = 1
	newState.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TIOCSETA),
		uintptr(unsafe.Pointer(&newState)),
	); errno != 0 {
		return nil, ErrRawModeUnsupported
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

type darwinWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func platformTerminalSize(fd uintptr) (int, int) {
	var ws darwinWinsize
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	); errno == 0 && ws.Col > 0 {
		return int(ws.Col), int(ws.Row)
	}
	return 0, 0
}

func notifyResize(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGWINCH)
}
