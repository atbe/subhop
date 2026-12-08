//go:build windows

package cli

import (
	"syscall"
	"unsafe"
)

const winEnableEchoInput uint32 = 0x0004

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
