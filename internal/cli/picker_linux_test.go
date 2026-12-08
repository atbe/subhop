//go:build linux

package cli

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func openLinuxPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx in this environment: %v", err)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		uintptr(syscall.TIOCSPTLCK),
		uintptr(unsafe.Pointer(&unlock)),
	); errno != 0 {
		_ = ptmx.Close()
		t.Fatalf("TIOCSPTLCK failed: %v", errno)
	}
	var ptyNum uint32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		uintptr(syscall.TIOCGPTN),
		uintptr(unsafe.Pointer(&ptyNum)),
	); errno != 0 {
		_ = ptmx.Close()
		t.Fatalf("TIOCGPTN failed: %v", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	s, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("open %s: %v", slavePath, err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		_ = ptmx.Close()
	})
	return ptmx, s
}

func getTermios(t *testing.T, f *os.File) syscall.Termios {
	t.Helper()
	var term syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&term)),
	); errno != 0 {
		t.Fatalf("TCGETS failed: %v", errno)
	}
	return term
}

func TestReadPassphraseDisablesAndRestoresEchoOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)

	// Confirm ECHO is enabled initially on the slave TTY.
	before := getTermios(t, slave)
	if before.Lflag&syscall.ECHO == 0 {
		before.Lflag |= syscall.ECHO
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))
	}

	const secret = "pty-no-echo-canary-secret-42"
	errOut := &bytes.Buffer{}
	type result struct {
		pass []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		pass, err := ReadPassphrase(slave, errOut, "", false, nil, true, true)
		done <- result{pass: pass, err: err}
	}()

	// Wait until ECHO is actually cleared on the slave TTY before sending secret bytes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if getTermios(t, slave).Lflag&syscall.ECHO == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if getTermios(t, slave).Lflag&syscall.ECHO != 0 {
		t.Fatal("ECHO was not disabled on slave TTY")
	}

	if _, err := master.Write([]byte(secret + "\n" + secret + "\n")); err != nil {
		t.Fatalf("write to PTY master: %v", err)
	}

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("ReadPassphrase returned error: %v", res.err)
		}
		if string(res.pass) != secret {
			t.Fatalf("passphrase mismatch: got %q want %q", string(res.pass), secret)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadPassphrase timed out on PTY")
	}

	// Verify ECHO was restored on return.
	after := getTermios(t, slave)
	if after.Lflag&syscall.ECHO == 0 {
		t.Fatal("ECHO was not restored on slave TTY after ReadPassphrase returned")
	}

	// Drain any echoed bytes from master (non-blocking raw syscall) and verify secret was NEVER echoed.
	// Store fd once because calling master.Fd() resets the descriptor to blocking mode.
	mfd := int(master.Fd())
	_ = syscall.SetNonblock(mfd, true)
	buf := make([]byte, 4096)
	n, _ := syscall.Read(mfd, buf)
	if n > 0 && strings.Contains(string(buf[:n]), secret) {
		t.Fatalf("PTY master received echoed passphrase bytes: %q", string(buf[:n]))
	}
}
