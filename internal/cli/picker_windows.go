//go:build windows

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	winEnableProcessedInput uint32 = 0x0001
	winEnableLineInput      uint32 = 0x0002
	winEnableEchoInput      uint32 = 0x0004
	winEnableVTInput        uint32 = 0x0200
)

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32DLL.NewProc("SetConsoleMode")
)

func disableFileEcho(fd uintptr) (func(), error) {
	var oldMode uint32
	r1, _, _ := procGetConsoleMode.Call(fd, uintptr(unsafe.Pointer(&oldMode)))
	if r1 == 0 {
		return nil, ErrEchoDisableUnsupported
	}
	newMode := oldMode &^ winEnableEchoInput
	r2, _, _ := procSetConsoleMode.Call(fd, uintptr(newMode))
	if r2 == 0 {
		return nil, ErrEchoDisableUnsupported
	}
	restore := func() {
		_, _, _ = procSetConsoleMode.Call(fd, uintptr(oldMode))
	}
	return restore, nil
}

func enableFileRawMode(fd uintptr) (func(), error) {
	var oldMode uint32
	r1, _, _ := procGetConsoleMode.Call(fd, uintptr(unsafe.Pointer(&oldMode)))
	if r1 == 0 {
		return nil, ErrRawModeUnsupported
	}
	baseMode := oldMode &^ (winEnableProcessedInput | winEnableLineInput | winEnableEchoInput)
	r2, _, _ := procSetConsoleMode.Call(fd, uintptr(baseMode|winEnableVTInput))
	if r2 == 0 {
		r2, _, _ = procSetConsoleMode.Call(fd, uintptr(baseMode))
		if r2 == 0 {
			return nil, ErrRawModeUnsupported
		}
	}
	restore := func() {
		_, _, _ = procSetConsoleMode.Call(fd, uintptr(oldMode))
	}
	return restore, nil
}

func platformTerminalSize(_ uintptr) (int, int) {
	return 0, 0
}

func notifyResize(_ chan<- os.Signal) {}
