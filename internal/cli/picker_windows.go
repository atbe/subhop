//go:build windows

package cli

import (
	"context"
	"io"
	"os"
	"syscall"
	"unsafe"
)

const (
	winEnableProcessedInput     uint32 = 0x0001
	winEnableLineInput          uint32 = 0x0002
	winEnableEchoInput          uint32 = 0x0004
	winEnableVTInput            uint32 = 0x0200
	winEnableVTOutput           uint32 = 0x0004
	winDisableNewlineAutoReturn uint32 = 0x0008
)

var (
	kernel32DLL                 = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode          = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode          = kernel32DLL.NewProc("SetConsoleMode")
	procGetConsoleScreenBufInfo = kernel32DLL.NewProc("GetConsoleScreenBufferInfo")
)

type winCoord struct {
	X int16
	Y int16
}

type winSmallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type winConsoleScreenBufferInfo struct {
	Size              winCoord
	CursorPosition    winCoord
	Attributes        uint16
	Window            winSmallRect
	MaximumWindowSize winCoord
}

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

func platformTerminalSize(fd uintptr) (int, int) {
	var info winConsoleScreenBufferInfo
	r1, _, _ := procGetConsoleScreenBufInfo.Call(fd, uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return 0, 0
	}
	cols := int(info.Window.Right-info.Window.Left) + 1
	rows := int(info.Window.Bottom-info.Window.Top) + 1
	if cols > 0 && rows > 0 {
		return cols, rows
	}
	return 0, 0
}

func supportsPollInput(_ io.Reader) bool {
	return false
}

func waitInputReadable(_ context.Context, _ io.Reader) (bool, bool) {
	return true, false
}

func enableOutputVT(out io.Writer) func() {
	f, ok := out.(*os.File)
	if !ok {
		return func() {}
	}
	fd := f.Fd()
	var oldMode uint32
	r1, _, _ := procGetConsoleMode.Call(fd, uintptr(unsafe.Pointer(&oldMode)))
	if r1 == 0 {
		return func() {}
	}
	wantMode := oldMode | winEnableVTOutput | winDisableNewlineAutoReturn
	if oldMode == wantMode {
		return func() {}
	}
	r2, _, _ := procSetConsoleMode.Call(fd, uintptr(wantMode))
	if r2 == 0 {
		if oldMode&winEnableVTOutput != 0 {
			return func() {}
		}
		r2, _, _ = procSetConsoleMode.Call(fd, uintptr(oldMode|winEnableVTOutput))
		if r2 == 0 {
			return func() {}
		}
	}
	return func() {
		_, _, _ = procSetConsoleMode.Call(fd, uintptr(oldMode))
	}
}

func notifyResize(_ chan<- os.Signal) {}
