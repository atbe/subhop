//go:build linux

package cli

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/atbe/subhop/internal/provider"
)

func TestPickerSuperpowersFilterSortBestAliasDisableOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	h := newHarness(t)
	now := time.Now().UTC()
	rSoon := now.Add(30 * time.Minute)
	rLate := now.Add(4 * time.Hour)
	rem20, rem92 := 20.0, 92.0
	for _, seed := range []struct {
		id    string
		rem   float64
		reset *time.Time
	}{
		{"ag_main", rem20, &rSoon},
		{"ag_alt", rem92, &rLate},
	} {
		r := seed.rem
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", seed.id), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: seed.id, Source: "cli", BindingRemPct: &r, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: r, ResetsAt: seed.reset}},
		}, provider.DefaultAgyFreshness); err != nil {
			t.Fatal(err)
		}
	}

	var out syncBuffer
	h.app.IsTTY = func() bool { return true }
	h.app.Stdin = slave
	h.app.Stdout = &out

	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}

	type pickResult struct {
		slot provider.Slot
		err  error
	}
	resCh := make(chan pickResult, 1)
	go func() {
		slot, perr := h.app.runInteractivePicker(context.Background(), GlobalFlags{}, reg, "Switch account", "agy")
		resCh <- pickResult{slot: slot, err: perr}
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "[sort:default]", 2*time.Second)

	// 1) Fuzzy filter '/' -> type "alx", Backspace, type "t", then Esc clears filter (stays open!).
	if _, err := master.Write([]byte("/alx\x7ft")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "[/alt_]", 2*time.Second)

	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "(2 accounts)", 2*time.Second)

	// 2) Cycle sort order 's' -> headroom -> reset -> default.
	if _, err := master.Write([]byte("s")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "[sort:headroom]", 2*time.Second)

	if _, err := master.Write([]byte("s")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "[sort:reset]", 2*time.Second)

	// 3) Inline alias edit 'a' on cursor (ag_main since active/soonest reset): change "main" -> "main2".
	if _, err := master.Write([]byte("a2\r")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Alias updated: agy/ag_main -> main2", 3*time.Second)

	// 4) Inline disable toggle 'd' on cursor (ag_main), then verify [disabled] badge & registry persistence.
	if _, err := master.Write([]byte("d")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Disabled agy/main2", 3*time.Second)
	waitForOutput(t, &out, "[disabled]", 3*time.Second)

	// 5) Press 'b' in picker -> selects and returns best healthy agy account (ag_alt, 92%)!
	if _, err := master.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("picker failed: %v", res.err)
		}
		if res.slot.Record.ID != "ag_alt" {
			t.Fatalf("expected 'b' in picker to return ag_alt, got %+v", res.slot.Record)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("picker timed out waiting for 'b' selection")
	}

	assertTTYRestored(t, slave)

	// Verify alias and disabled mutations persisted atomically in registry.json.
	afterReg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := afterReg.FindAccount("agy", "ag_main")
	if !ok {
		t.Fatal("ag_main missing after picker")
	}
	if rec.Alias != "main2" || !rec.Disabled {
		t.Fatalf("expected alias=main2 and disabled=true persisted, got %+v", rec)
	}
}

func TestPickerFilterDoubleEscClearsThenQuitsOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	var out syncBuffer
	errCh := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Slots: sampleTUISlots(now),
			Now:   func() time.Time { return now },
		})
		errCh <- err
	}()

	waitForRawMode(t, slave)

	// Enter filter with non-matching query, press Esc once -> clears filter without exiting.
	if _, err := master.Write([]byte("/nomatch")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, `No accounts matching "nomatch"`, 2*time.Second)

	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	// Ensure picker is still running after first Esc.
	select {
	case err := <-errCh:
		t.Fatalf("first Esc should clear filter, not quit (err=%v)", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Second Esc quits cleanly with ErrSelectionCancelled.
	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled on second Esc, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second Esc did not quit picker")
	}
	assertTTYRestored(t, slave)
}

func TestWatchSuperpowersFilterSortAliasDisableOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	h := newHarness(t)
	now := time.Now().UTC()
	rem30, rem85 := 30.0, 85.0
	for _, seed := range []struct {
		id  string
		rem float64
	}{
		{"ag_main", rem30},
		{"ag_alt", rem85},
	} {
		r := seed.rem
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", seed.id), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: seed.id, Source: "cli", BindingRemPct: &r, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: r}},
		}, provider.DefaultAgyFreshness); err != nil {
			t.Fatal(err)
		}
	}

	var out syncBuffer
	h.app.IsTTY = func() bool { return true }
	h.app.Stdin = slave
	h.app.Stdout = &out

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- Run(context.Background(), h.app, []string{"watch", "--provider", "agy", "--interval", "200ms"})
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "subhop watch", 2*time.Second)

	// '/' filter for "alt" + Enter switches in-place inside watch!
	if _, err := master.Write([]byte("/alt\r")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Switched agy -> alt", 3*time.Second)

	// Esc clears filter pill without quitting watch.
	if _, err := master.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "(2 accounts)", 2*time.Second)

	// 'a' edits alias inline on highlighted account (ag_main -> "primary").
	if _, err := master.Write([]byte("a\x7f\x7f\x7f\x7fprimary\r")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Alias updated: agy/ag_main -> primary", 3*time.Second)

	// 'd' toggles Disabled on highlighted account (ag_main).
	if _, err := master.Write([]byte("d")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Disabled agy/primary", 3*time.Second)

	// 's' cycles sort order to headroom.
	if _, err := master.Write([]byte("s")); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "[sort:headroom]", 2*time.Second)

	// 'q' quits cleanly.
	if _, err := master.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("watch exited %d\n%s", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch timed out on quit")
	}
	assertTTYRestored(t, slave)

	regAfter, _ := h.app.Vault.LoadRegistry()
	rec, _ := regAfter.FindAccount("agy", "ag_main")
	if rec.Alias != "primary" || !rec.Disabled {
		t.Fatalf("expected persisted alias=primary disabled=true, got %+v", rec)
	}
	if !strings.Contains(out.String(), "[disabled]") {
		t.Fatalf("expected [disabled] badge in watch output")
	}
}

func TestPickerDoesNotStealStdinAfterReturnOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	var out syncBuffer
	doneCh := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Slots: sampleTUISlots(now),
			Now:   func() time.Time { return now },
		})
		doneCh <- err
	}()

	waitForRawMode(t, slave)
	if _, err := master.Write([]byte("\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("picker failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("picker did not exit on Enter")
	}
	assertTTYRestored(t, slave)

	// Immediately follow with ConfirmDefaultYes on the exact same PTY slave:
	// the very first "n\n" must reach ConfirmDefaultYes without being stolen by a lingering TUI reader.
	confirmCh := make(chan bool, 1)
	confirmErrCh := make(chan error, 1)
	go func() {
		ok, err := ConfirmDefaultYes(slave, &out, "Reload 1 idle agy session now?", true)
		if err != nil {
			confirmErrCh <- err
			return
		}
		confirmCh <- ok
	}()
	time.Sleep(25 * time.Millisecond)
	if _, err := master.Write([]byte("n\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-confirmErrCh:
		t.Fatalf("ConfirmDefaultYes error: %v", err)
	case ok := <-confirmCh:
		if ok {
			t.Fatal("expected ConfirmDefaultYes to read 'n' and return false")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ConfirmDefaultYes hung because lingering picker goroutine stole stdin")
	}
}
