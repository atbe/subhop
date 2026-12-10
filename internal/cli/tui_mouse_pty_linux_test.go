//go:build linux

package cli

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
)

func setLinuxPTYSize(t *testing.T, f *os.File, cols, rows uint16) {
	t.Helper()
	ws := linuxWinsize{Row: rows, Col: cols}
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCSWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	); errno != 0 {
		t.Fatalf("TIOCSWINSZ(%dx%d) failed: %v", cols, rows, errno)
	}
}

func TestWatchMobileNarrowPTYMouseTapAndCleanupOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	setLinuxPTYSize(t, slave, 44, 34)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	h := newHarness(t)
	now := time.Now().UTC()
	rem30, rem92, rem65, rem80 := 30.0, 92.0, 65.0, 80.0
	for _, seed := range []struct {
		prov  string
		id    string
		rem   float64
		floor time.Duration
	}{
		{"agy", "ag_main", rem30, provider.DefaultAgyFreshness},
		{"agy", "ag_alt", rem92, provider.DefaultAgyFreshness},
		{"claude", "cl_work", rem65, provider.DefaultClaudeFreshness},
		{"claude", "cl_personal", rem80, provider.DefaultClaudeFreshness},
	} {
		r := seed.rem
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey(seed.prov, seed.id), "", provider.QuotaSnapshot{
			Provider: seed.prov, AccountID: seed.id, Source: "api", BindingRemPct: &r, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: seed.prov, Window: "5h", RemainingPct: r}},
		}, seed.floor); err != nil {
			t.Fatal(err)
		}
	}

	var out syncBuffer
	h.app.IsTTY = func() bool { return true }
	h.app.Stdin = slave
	h.app.Stdout = &out
	h.app.OpenMux = func(context.Context, string) (mux.Multiplexer, error) {
		return nil, errors.New("mux disabled for deterministic layout test")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- Run(ctx, h.app, []string{"watch", "--interval", "10s"})
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "[sort:default]", 2*time.Second)

	if !strings.Contains(out.String(), tuiEnterSeq) {
		t.Fatalf("watch PTY output missing mouse enter sequence %q", tuiEnterSeq)
	}

	// Build exact rendered layout for the 44x34 mobile PTY using the harness's slots.
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	watchSlots, _, _ := h.app.buildSlotsWithOptions(context.Background(), reg, h.app.Registry.All(), true, quotaFetchOptions{})
	watchFilters := buildTUIFilters(h.app.Registry.Names(), watchSlots)

	layoutAt := func(filterIdx, cursor int, sortMode tuiSortMode, status string) tuiLayout {
		_, _, l := renderTUIFrameWithLayout(watchSlots, watchFilters, filterIdx, cursor, status, tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasBest:     true,
			HasReload:   true,
			SortMode:    sortMode,
		}, makePalette(true), h.app.Now().UTC(), 44, 34)
		return l
	}

	// 1) Tap Antigravity ("Agy") tab (index 2) on 44-col mobile header.
	l := layoutAt(0, 0, tuiSortDefault, "")
	col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitFilterTab, index: 2})
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "(2)", 2*time.Second)

	// 2) Tap [sort:default] badge (wrapped onto row 2 at 44 cols) -> headroom.
	l = layoutAt(2, 0, tuiSortDefault, "")
	col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitSortBadge})
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "[sort:headroom]", 2*time.Second)

	// 3) Tap account row 0 (ag_alt, 92% headroom), then tap footer "Enter switch".
	l = layoutAt(2, 0, tuiSortHeadroom, "Sort: headroom")
	col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAccount, index: 0})
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	l = layoutAt(2, 0, tuiSortHeadroom, "")
	col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyEnter})
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}
	waitForOutput(t, &out, "Switched agy -> alt", 3*time.Second)

	// 4) Reload post-switch slots so layout reflects ag_alt's active badge, then tap footer "q/Esc quit".
	afterReg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	watchSlots, _, _ = h.app.buildSlotsWithOptions(context.Background(), afterReg, h.app.Registry.All(), true, quotaFetchOptions{})
	l = layoutAt(2, 0, tuiSortHeadroom, "Switched agy -> alt")
	col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyCancel})
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("watch exited %d\n%s", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch timed out waiting for footer quit tap")
	}

	assertTTYRestored(t, slave)
	if !strings.HasSuffix(out.String(), tuiExitSeq) {
		t.Fatalf("watch PTY output did not end with mouse teardown %q", tuiExitSeq)
	}
	if h.agy.live.MatchedID != "ag_alt" {
		t.Fatalf("expected ag_alt active after touch switch, got %q", h.agy.live.MatchedID)
	}
}

func TestWatchResizeFillsViewportAndUpdatesHitboxesOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	// Start very short (simulating mobile screen with tall soft keyboard open: 50x9).
	setLinuxPTYSize(t, slave, 50, 9)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	h := newHarness(t)
	now := time.Now().UTC()
	for i, id := range []string{"ag_main", "ag_alt"} {
		r := float64(50 + i*20)
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("agy", id), "", provider.QuotaSnapshot{
			Provider: "agy", AccountID: id, Source: "api", BindingRemPct: &r, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Gemini", Window: "5h", RemainingPct: r}},
		}, provider.DefaultAgyFreshness); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"cl_work", "cl_personal"} {
		r := float64(60 + i*20)
		if err := h.app.Cache.RecordSuccess(context.Background(), provider.CacheKey("claude", id), "", provider.QuotaSnapshot{
			Provider: "claude", AccountID: id, Source: "api", BindingRemPct: &r, FetchedAt: now,
			Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: r}},
		}, provider.DefaultClaudeFreshness); err != nil {
			t.Fatal(err)
		}
	}

	var out syncBuffer
	h.app.IsTTY = func() bool { return true }
	h.app.Stdin = slave
	h.app.Stdout = &out
	h.app.OpenMux = func(context.Context, string) (mux.Multiplexer, error) {
		return nil, errors.New("mux disabled for resize test")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- Run(ctx, h.app, []string{"watch", "--interval", "10s"})
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "more below", 2*time.Second)

	// Collapse soft keyboard: resize PTY from 50x14 to 62x48.
	// Even without an explicit SIGWINCH signal, the resize watcher must automatically
	// redraw to show all 4 accounts and pin the footer to row 48.
	setLinuxPTYSize(t, slave, 62, 48)

	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	watchSlots, _, _ := h.app.buildSlotsWithOptions(context.Background(), reg, h.app.Registry.All(), true, quotaFetchOptions{})
	watchFilters := buildTUIFilters(h.app.Registry.Names(), watchSlots)

	// Wait until a post-resize frame renders all 4 accounts (4. claude) without "more below".
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw := out.String()
		if idx := strings.LastIndex(raw, tuiSyncBegin); idx >= 0 {
			lastFrame := stripANSI(raw[idx:])
			if strings.Contains(lastFrame, "4.") && !strings.Contains(lastFrame, "more below") {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	raw := out.String()
	lastIdx := strings.LastIndex(raw, tuiSyncBegin)
	if lastIdx < 0 || !strings.Contains(stripANSI(raw[lastIdx:]), "4.") || strings.Contains(stripANSI(raw[lastIdx:]), "more below") {
		t.Fatalf("expected auto-resize redraw to show all 4 accounts without scroll hint; last frame:\n%s", stripANSI(raw[max(0, lastIdx):]))
	}

	// Tap the newly bottom-pinned "q/Esc quit" at row 48 to prove post-resize hitboxes match!
	_, _, resizedLayout := renderTUIFrameWithLayout(watchSlots, watchFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
		HasBest:     true,
		HasReload:   true,
	}, makePalette(true), h.app.Now().UTC(), 62, 48)
	col, row := firstHitCoords(t, resizedLayout, tuiHitTarget{kind: hitAction, action: keyCancel})
	if row != 48 {
		t.Fatalf("expected post-resize quit hitbox on bottom row 48, got row %d", row)
	}
	if _, err := master.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...)); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("watch exited %d after resize quit tap", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch timed out waiting for post-resize bottom-pinned quit tap")
	}
	assertTTYRestored(t, slave)
}

func TestPickerMouseExitDoesNotLeakLateReleaseOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	setLinuxPTYSize(t, slave, 60, 26)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	var out syncBuffer

	type pickRes struct {
		slot provider.Slot
		err  error
	}
	resCh := make(chan pickRes, 1)
	go func() {
		s, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Title:    "Switch account",
			Slots:    slots,
			UseColor: false,
			Now:      func() time.Time { return now },
		})
		resCh <- pickRes{slot: s, err: err}
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "Enter switch", 2*time.Second)

	_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop",
	}, makePalette(false), now, 60, 26)
	col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyEnter})

	// Send ONLY press first: picker MUST wait for matching release so the late release
	// packet over SSH/mosh cannot leak into the post-switch [Y/n] prompt or shell!
	if _, err := master.Write(sgrPress(0, col, row)); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-resCh:
		t.Fatalf("picker exited on press before release arrived: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}

	// Send matching release, followed by the user's answer "y\n" to the subsequent prompt.
	if _, err := master.Write(sgrRelease(0, col, row)); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-resCh:
		if r.err != nil || r.slot.Record.ID != "cl_work" {
			t.Fatalf("expected cl_work selected on release, got slot=%q err=%v", r.slot.Record.ID, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("picker did not return after matching release")
	}
	assertTTYRestored(t, slave)

	// Immediately read a line from slave (simulating post-switch [Y/n] prompt):
	// must read clean "y\n" with zero leaked mouse release bytes!
	if _, err := master.Write([]byte("y\n")); err != nil {
		t.Fatal(err)
	}
	lineCh := make(chan string, 1)
	go func() {
		br := bufio.NewReader(slave)
		line, _ := br.ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if line != "y\n" {
			t.Fatalf("subsequent stdin read saw leaked mouse bytes: got %q, want %q", line, "y\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out reading subsequent prompt line from PTY")
	}
}

func TestPickerAsyncBestReturnDoesNotStealSubsequentStdinOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	setLinuxPTYSize(t, slave, 60, 26)
	before := getTermios(t, slave)
	before.Lflag |= syscall.ECHO | syscall.ICANON
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&before)))

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	var out syncBuffer

	type pickRes struct {
		slot provider.Slot
		err  error
	}
	resCh := make(chan pickRes, 1)
	go func() {
		s, err := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			Title:    "Switch account",
			Slots:    slots,
			UseColor: false,
			Now:      func() time.Time { return now },
			ResolveBest: func(_ context.Context, _ string, sl []provider.Slot) (provider.Slot, string, error) {
				time.Sleep(40 * time.Millisecond)
				return sl[2], "", nil
			},
		})
		resCh <- pickRes{slot: s, err: err}
	}()

	waitForRawMode(t, slave)
	waitForOutput(t, &out, "[sort:default]", 2*time.Second)

	// Press 'b' to trigger async ResolveBest while the picker's stdin reader goroutine is live.
	if _, err := master.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-resCh:
		if r.err != nil || r.slot.Record.ID != "ag_alt" {
			t.Fatalf("expected ag_alt from async best, got slot=%q err=%v", r.slot.Record.ID, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("picker timed out waiting for async ResolveBest")
	}
	assertTTYRestored(t, slave)

	// Immediately simulate the post-switch [Y/n] confirmation prompt reading from slave.
	// The old picker stdin reader MUST already have exited so it never steals "n\n".
	if _, err := master.Write([]byte("n\n")); err != nil {
		t.Fatal(err)
	}
	lineCh := make(chan string, 1)
	go func() {
		br := bufio.NewReader(slave)
		line, _ := br.ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if line != "n\n" {
			t.Fatalf("subsequent stdin read lost bytes after async best exit: got %q, want %q", line, "n\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for subsequent prompt read (picker stdin reader stole input!)")
	}
}
