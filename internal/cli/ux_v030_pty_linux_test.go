//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestPickerLivePaneBadgeAndInlineRReloadOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	probeDone := make(chan struct{})
	reloadDone := make(chan struct{})
	var reloadCalls atomic.Int32
	var out bytes.Buffer

	errCh := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Title:    "Switch account",
			Slots:    sampleTUISlots(now),
			UseColor: true,
			Now:      func() time.Time { return now },
			ProbePanes: func(_ context.Context) PaneSummary {
				defer close(probeDone)
				return PaneSummary{
					Available:  true,
					MuxName:    "rex",
					TotalAgy:   2,
					Idle:       1,
					Busy:       1,
					Reloadable: 1,
				}
			},
			ReloadPanes: func(_ context.Context) (string, PaneSummary, error) {
				reloadCalls.Add(1)
				defer close(reloadDone)
				return "Reloaded 1 agy pane", PaneSummary{
					Available:  true,
					MuxName:    "rex",
					TotalAgy:   2,
					Idle:       1,
					Busy:       1,
					Reloadable: 1,
				}, nil
			},
		})
		errCh <- err
	}()

	waitForRawMode(t, slave)
	select {
	case <-probeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("background ProbePanes did not complete")
	}
	time.Sleep(25 * time.Millisecond)

	if _, err := master.Write([]byte("R")); err != nil {
		t.Fatalf("write R: %v", err)
	}
	select {
	case <-reloadDone:
	case <-time.After(2 * time.Second):
		t.Fatal("inline R reload did not complete")
	}
	time.Sleep(25 * time.Millisecond)

	if _, err := master.Write([]byte("q")); err != nil {
		t.Fatalf("write q: %v", err)
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("picker did not exit on q")
	}

	assertTTYRestored(t, slave)
	if reloadCalls.Load() != 1 {
		t.Fatalf("expected ReloadPanes called once, got %d", reloadCalls.Load())
	}
	rendered := stripANSI(out.String())
	for _, want := range []string{"2 agy panes (1 idle, 1 busy)", "Reloaded 1 agy pane", "R reload"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected TUI output to contain %q:\n%s", want, rendered)
		}
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func waitForOutput(t *testing.T, buf *syncBuffer, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in TUI output:\n%s", substr, buf.String())
}

func TestWatchModeKeysAndCacheCadenceOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	h := newHarness(t)
	cacheNow := time.Now().UTC()

	// Seed fresh UsageCache entries for agy and claude, plus an active HTTP 429 backoff on cl_personal.
	rem20, rem90, rem40, rem85 := 20.0, 90.0, 40.0, 85.0
	for _, seed := range []struct {
		prov  string
		id    string
		rem   float64
		floor time.Duration
	}{
		{"agy", "ag_main", rem20, provider.DefaultAgyFreshness},
		{"agy", "ag_alt", rem90, provider.DefaultAgyFreshness},
		{"claude", "cl_work", rem40, provider.DefaultClaudeFreshness},
		{"claude", "cl_personal", rem85, provider.DefaultClaudeFreshness},
	} {
		r := seed.rem
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey(seed.prov, seed.id), "", provider.QuotaSnapshot{
			Provider: seed.prov, AccountID: seed.id, Source: "api", BindingRemPct: &r, FetchedAt: cacheNow,
			Buckets: []provider.Bucket{{ID: "5h", Group: seed.prov, Window: "5h", RemainingPct: r}},
		}, seed.floor); err != nil {
			t.Fatal(err)
		}
	}
	// Put cl_personal under an active 429 backoff: even manual 'r' refresh MUST NOT fetch cl_personal!
	if err := h.app.Cache.RecordFailure(context.Background(), provider.CacheKey("claude", "cl_personal"), "", "HTTP 429 rate limited", true, 5*time.Minute); err != nil {
		t.Fatal(err)
	}

	var clPersFetches atomic.Int32
	var clWorkFetches atomic.Int32
	h.claude.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		if acct.ID == "cl_personal" {
			clPersFetches.Add(1)
		} else {
			clWorkFetches.Add(1)
		}
		return h.claude.quotas[acct.ID], nil
	}

	fm := newCLIFakeMux()
	fm.panes = append(fm.panes, mux.Pane{ID: "block:busy-1", Session: "demo", Label: "busy"})
	fm.screens["block:busy-1"] = "⠋ Generating...\nGemini 3.1 Pro · High   esc to cancel\n"
	attachFakeMux(h, fm)

	var out syncBuffer
	h.app.IsTTY = func() bool { return true }
	h.app.Stdin = slave
	h.app.Stdout = &out

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- Run(context.Background(), h.app, []string{"watch", "--provider", "agy", "--interval", "80ms"})
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "2 agy panes (1 idle, 1 busy)", 2*time.Second)

	// Let at least 2 watch ticks fire while cache is fresh -> ZERO live Claude fetches should happen!
	time.Sleep(220 * time.Millisecond)
	if clWorkFetches.Load() != 0 || clPersFetches.Load() != 0 {
		t.Fatalf("watch auto-tick busted UsageCache floor: cl_work=%d cl_pers=%d", clWorkFetches.Load(), clPersFetches.Load())
	}

	// Drive 'j' + Enter (switch to ag_alt in-place without leaving watch).
	if _, err := master.Write([]byte("j\r")); err != nil {
		t.Fatalf("write j Enter: %v", err)
	}
	waitForOutput(t, &out, "Switched agy -> alt", 3*time.Second)

	// Drive 'k' + Enter (switch back to ag_main in-place).
	if _, err := master.Write([]byte("k\r")); err != nil {
		t.Fatalf("write k Enter: %v", err)
	}
	waitForOutput(t, &out, "Switched agy -> main", 3*time.Second)

	// Drive 'b' (switch agy to best -> ag_alt), wait for completion.
	if _, err := master.Write([]byte("b")); err != nil {
		t.Fatalf("write b: %v", err)
	}
	waitForOutput(t, &out, "Switched agy to best", 3*time.Second)

	// Drive 'R' (reload idle agy pane inline), wait for completion.
	if _, err := master.Write([]byte("R")); err != nil {
		t.Fatalf("write R: %v", err)
	}
	waitForOutput(t, &out, "Reloaded 1 agy pane", 3*time.Second)

	// Drive 'r' (manual refresh), wait for completion, verify 429 backoff on cl_personal still held!
	if _, err := master.Write([]byte("r")); err != nil {
		t.Fatalf("write r: %v", err)
	}
	waitForOutput(t, &out, "Live quotas refreshed", 3*time.Second)

	// Drive Tab (cycle filter) then 'q' (quit cleanly).
	if _, err := master.Write([]byte("\tq")); err != nil {
		t.Fatalf("write Tab q: %v", err)
	}

	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("watch exited with code %d, out:\n%s", code, out.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("watch timed out on PTY")
	}

	assertTTYRestored(t, slave)
	if clPersFetches.Load() != 0 {
		t.Fatalf("manual 'r' refresh bypassed active 429 backoff for cl_pers (%d calls)", clPersFetches.Load())
	}
	if h.agy.live.MatchedID != "ag_alt" {
		t.Fatalf("expected 'b' in watch to switch agy to ag_alt, got %q", h.agy.live.MatchedID)
	}

	rendered := out.String()
	for _, want := range []string{"subhop watch", "2 agy panes (1 idle, 1 busy)", "Switched agy to best", "Reloaded 1 agy pane"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("watch TUI output missing %q:\n%s", want, rendered)
		}
	}
}

func TestWatchExitsImmediatelyOnContextCancelWithoutKeypressOnLinuxPTY(t *testing.T) {
	_, slave := openLinuxPTY(t)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	var out syncBuffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunWatchTUI(ctx, slave, &out, PickOptions{
			Slots:        sampleTUISlots(now),
			Now:          func() time.Time { return now },
			TickInterval: 200 * time.Millisecond,
		})
	}()

	waitForRawMode(t, slave)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil on context cancel in watch, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("idle watch remained blocked in stdin Read after context cancellation")
	}
	assertTTYRestored(t, slave)
}
