//go:build linux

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
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&oldState)),
	); errno != 0 {
		return nil, ErrEchoDisableUnsupported
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fd,
		uintptr(syscall.TCSETS),
		uintptr(unsafe.Pointer(&newState)),
	); errno != 0 {
		return nil, ErrEchoDisableUnsupported
	}

	restore := func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			fd,
			uintptr(syscall.TCSETS),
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
		uintptr(syscall.TCGETS),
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
		uintptr(syscall.TCSETS),
		uintptr(unsafe.Pointer(&newState)),
	); errno != 0 {
		return nil, ErrRawModeUnsupported
	}

	restore := func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			fd,
			uintptr(syscall.TCSETS),
			uintptr(unsafe.Pointer(&oldState)),
		)
	}
	return restore, nil
}

type linuxWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func platformTerminalSize(fd uintptr) (int, int) {
	var ws linuxWinsize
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

type linuxPollFD struct {
	Fd      int32
	Events  int16
	Revents int16
}

func supportsPollInput(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	var st syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&st)),
	)
	return errno == 0
}

// waitInputReadable polls a Linux TTY file descriptor in short slices so the stdin reader
// goroutine exits cleanly on context cancellation without ever blocking in in.Read and
// stealing input from subsequent terminal prompts.
func waitInputReadable(ctx context.Context, in io.Reader) (bool, bool) {
	f, ok := in.(*os.File)
	if !ok {
		return true, false
	}
	const pollIN int16 = 0x0001
	fd := int32(f.Fd())
	for {
		if ctx.Err() != nil {
			return false, true
		}
		pfd := linuxPollFD{Fd: fd, Events: pollIN}
		ts := syscall.Timespec{Nsec: 40_000_000} // 40ms slice
		r1, _, errno := syscall.Syscall6(
			syscall.SYS_PPOLL,
			uintptr(unsafe.Pointer(&pfd)),
			1,
			uintptr(unsafe.Pointer(&ts)),
			0,
			0,
			0,
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return true, false
		}
		if r1 > 0 {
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
