//go:build linux

package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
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

func sampleTUISlots(now time.Time) []provider.Slot {
	r5 := now.Add(2*time.Hour + 41*time.Minute)
	r7 := now.Add(5*24*time.Hour + 5*time.Hour)
	clRem := 82.0
	agRem := 5.0
	return []provider.Slot{
		{
			Number: 1,
			Active: true,
			Record: store.AccountRecord{
				ID:       "cl_work",
				Provider: "claude",
				Alias:    "work",
				Email:    "work@example.com",
				Plan:     "max",
			},
			Quota: &provider.QuotaSnapshot{
				Provider:      "claude",
				AccountID:     "cl_work",
				Plan:          "max",
				Source:        "api",
				BindingRemPct: &clRem,
				FetchedAt:     now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 82, ResetsAt: &r5},
					{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 89, ResetsAt: &r7},
					{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 85, ResetsAt: &r7},
				},
			},
		},
		{
			Number: 2,
			Active: true,
			Record: store.AccountRecord{
				ID:         "ag_main",
				Provider:   "agy",
				Alias:      "main",
				Email:      "main@example.com",
				AuthMethod: "consumer",
			},
			Quota: &provider.QuotaSnapshot{
				Provider:      "agy",
				AccountID:     "ag_main",
				Source:        "cli",
				BindingRemPct: &agRem,
				FetchedAt:     now,
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 50, ResetsAt: &r5},
					{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 5, ResetsAt: &r7},
					{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 0, ResetsAt: &r5},
					{ID: "3p-weekly", Group: "Claude and GPT models", Window: "weekly", RemainingPct: 49, ResetsAt: &r7},
				},
			},
		},
	}
}

func waitForRawMode(t *testing.T, slave *os.File) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		term := getTermios(t, slave)
		if term.Lflag&syscall.ECHO == 0 && term.Lflag&syscall.ICANON == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("slave TTY did not enter raw mode (ECHO and ICANON still set)")
}

func assertTTYRestored(t *testing.T, slave *os.File) {
	t.Helper()
	after := getTermios(t, slave)
	if after.Lflag&syscall.ECHO == 0 || after.Lflag&syscall.ICANON == 0 {
		t.Fatalf("slave TTY was not restored (Lflag=0x%x; want ECHO and ICANON set)", after.Lflag)
	}
}

func TestPickAccountInteractiveRawModeArrowKeysTabRefreshAndRestoreOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)

	// Ensure ECHO + ICANON are set initially.
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	slots := sampleTUISlots(now)
	var refreshCount atomic.Int32
	var out bytes.Buffer

	type pickRes struct {
		slot provider.Slot
		err  error
	}
	done := make(chan pickRes, 1)
	go func() {
		slot, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Title:    "Switch account",
			Slots:    slots,
			UseColor: true,
			Now:      func() time.Time { return now },
			Refresh: func(_ context.Context) ([]provider.Slot, error) {
				refreshCount.Add(1)
				updated := sampleTUISlots(now)
				updated[0].Quota.Buckets[0].RemainingPct = 95
				return updated, nil
			},
		})
		done <- pickRes{slot: slot, err: err}
	}()

	waitForRawMode(t, slave)

	// Drive Down, Up, Tab (Claude), r (refresh), Tab (Antigravity), Tab (Codex), Tab (Grok), Tab (All), Down (ag_main), Enter.
	steps := [][]byte{
		[]byte("\x1b[B"),
		[]byte("\x1b[A"),
		[]byte("\t"),
		[]byte("r"),
		[]byte("\t"),
		[]byte("\t"),
		[]byte("\t"),
		[]byte("\t"),
		[]byte("\x1b[B"),
		[]byte("\r"),
	}
	for _, seq := range steps {
		if _, err := master.Write(seq); err != nil {
			t.Fatalf("write %q to PTY master: %v", seq, err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("PickAccountInteractive failed: %v", res.err)
		}
		if res.slot.Record.ID != "ag_main" {
			t.Fatalf("expected ag_main selected, got %q", res.slot.Record.ID)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("PickAccountInteractive timed out on PTY")
	}

	assertTTYRestored(t, slave)
	if refreshCount.Load() != 1 {
		t.Fatalf("expected refresh callback called once, got %d", refreshCount.Load())
	}

	rendered := out.String()
	for _, want := range []string{"subhop", "Claude", "Antigravity", "Codex", "Gemini", "Claude/GPT", "█", "░", "resets", "95%", "Live quotas refreshed", "● active"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered TUI missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "[quota unavailable]") {
		t.Fatalf("rendered TUI must not contain legacy [quota unavailable]:\n%s", rendered)
	}
}

func TestPickAccountInteractiveCancelQAndEscRestoresTTYOnLinuxPTY(t *testing.T) {
	for _, tc := range []struct {
		name string
		seq  []byte
	}{
		{name: "quit_q", seq: []byte("q")},
		{name: "escape", seq: []byte{0x1b}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, slave := openLinuxPTY(t)
			before := getTermios(t, slave)
			before.Lflag |= syscall.ECHO | syscall.ICANON
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

			now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
			var out bytes.Buffer
			errCh := make(chan error, 1)
			go func() {
				_, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
					Title:    "Switch account",
					Slots:    sampleTUISlots(now),
					UseColor: false,
					Now:      func() time.Time { return now },
				})
				errCh <- err
			}()

			waitForRawMode(t, slave)
			if _, err := master.Write(tc.seq); err != nil {
				t.Fatalf("write cancel seq: %v", err)
			}

			select {
			case err := <-errCh:
				if err == nil || !strings.Contains(err.Error(), "cancelled") {
					t.Fatalf("expected cancellation error, got %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancel timed out on PTY")
			}

			assertTTYRestored(t, slave)
		})
	}
}

func TestPickAccountInteractiveInstantFirstFrameAndAsyncInitialFetchOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	initial := sampleTUISlots(now)
	initial[0].Quota = nil // uncached initially

	fetchedCh := make(chan struct{})
	var out bytes.Buffer
	type pickRes struct {
		slot provider.Slot
		err  error
	}
	done := make(chan pickRes, 1)
	go func() {
		slot, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Title:    "Switch account",
			Slots:    initial,
			UseColor: true,
			Now:      func() time.Time { return now },
			InitialFetch: func(_ context.Context) ([]provider.Slot, error) {
				defer close(fetchedCh)
				time.Sleep(40 * time.Millisecond)
				return sampleTUISlots(now), nil
			},
		})
		done <- pickRes{slot: slot, err: err}
	}()

	waitForRawMode(t, slave)
	select {
	case <-fetchedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("InitialFetch did not complete")
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := master.Write([]byte("\r")); err != nil {
		t.Fatalf("write enter: %v", err)
	}

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("PickAccountInteractive failed: %v", res.err)
		}
		if res.slot.Record.ID != "cl_work" {
			t.Fatalf("expected cl_work, got %q", res.slot.Record.ID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Enter")
	}

	assertTTYRestored(t, slave)
	rendered := out.String()
	for _, want := range []string{"Loading live quotas...", "loading live quota...", "82%", "resets in 2h 41m"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected progressive TUI output to contain %q:\n%s", want, rendered)
		}
	}
}
