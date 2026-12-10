//go:build darwin

package cli

import (
	"context"
	"io"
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

func supportsPollInput(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok || f.Fd() >= 1024 {
		return false
	}
	var st syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCGETA),
		uintptr(unsafe.Pointer(&st)),
	)
	return errno == 0
}

func waitInputReadable(ctx context.Context, in io.Reader) (bool, bool) {
	f, ok := in.(*os.File)
	if !ok {
		return true, false
	}
	fd := int(f.Fd())
	if fd < 0 || fd >= 1024 {
		return true, false
	}
	for {
		if ctx.Err() != nil {
			return false, true
		}
		var rfds syscall.FdSet
		rfds.Bits[fd/32] |= 1 << (uint(fd) % 32)
		tv := syscall.Timeval{Usec: 40_000} // 40ms slice
		err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return true, false
		}
		if rfds.Bits[fd/32]&(1<<(uint(fd)%32)) != 0 {
			return true, true
		}
	}
}

func enableOutputVT(_ io.Writer) func() {
	return func() {}
}

func notifyResize(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGWINCH)
}
