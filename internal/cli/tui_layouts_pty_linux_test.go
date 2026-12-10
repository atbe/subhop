//go:build linux

package cli

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
)

func setPTYWinsizeLayout(t *testing.T, fd uintptr, cols, rows uint16) {
	t.Helper()
	ws := struct {
		Row    uint16
		Col    uint16
		Xpixel uint16
		Ypixel uint16
	}{Row: rows, Col: cols}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		t.Fatalf("TIOCSWINSZ(%dx%d) failed: %v", cols, rows, errno)
	}
}

func TestTUILayoutCycleResizeAndCardClickOnLinuxPTY(t *testing.T) {
	master, slave := openLinuxPTY(t)
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()

	setPTYWinsizeLayout(t, slave.Fd(), 46, 20)

	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	var out syncBuffer
	var mu sync.Mutex
	var persisted []string

	type res struct {
		slot provider.Slot
		err  error
	}
	done := make(chan res, 1)
	go func() {
		s, perr := PickAccountInteractive(context.Background(), slave, &out, PickOptions{
			HeaderTitle:   "subhop",
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      true,
			Now:           func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				mu.Lock()
				if p.SetLayout {
					persisted = append(persisted, p.Layout)
				}
				mu.Unlock()
				return nil
			},
		})
		done <- res{slot: s, err: perr}
	}()

	waitOut := func(substr string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(stripANSI(out.String()), substr) {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q in PTY output", substr)
	}

	// Narrow start: compact [v:mat] badge.
	waitOut("[v:mat]")

	// Expand to wide desktop viewport (114x26): full [view:matrix] badge appears automatically.
	setPTYWinsizeLayout(t, slave.Fd(), 114, 26)
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGWINCH)
	waitOut("[view:matrix]")

	// Cycle matrix -> table -> split -> cards.
	_, _ = master.Write([]byte("v"))
	waitOut("[view:table]")
	_, _ = master.Write([]byte("v"))
	waitOut("[view:split]")
	waitOut("Inspector")
	_, _ = master.Write([]byte("v"))
	waitOut("[view:cards]")

	// Click card #2 (right column of 2-column grid, index 1 = agy2) and press Enter.
	_, _, cardsLayout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 2, "Layout: cards (4/5)", tuiFrameMeta{
		HeaderTitle: "subhop",
		Layout:      tuiLayoutCards,
	}, makePalette(true), now, 114, 26)
	var card2 *tuiHitbox
	for i := range cardsLayout.hitboxes {
		hb := cardsLayout.hitboxes[i]
		if hb.target.kind == hitAccount && hb.target.index == 1 {
			c := hb
			card2 = &c
			break
		}
	}
	if card2 == nil {
		t.Fatal("missing hitbox for card index 1 in wide cards grid")
	}
	clickCard2 := fmt.Sprintf("\x1b[<0;%d;%dM\x1b[<0;%d;%dm", card2.colStart+2, card2.row, card2.colStart+2, card2.row)
	_, _ = master.Write([]byte(clickCard2))
	time.Sleep(50 * time.Millisecond)
	_, _ = master.Write([]byte("\r"))

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("PickAccountInteractive failed: %v", r.err)
		}
		if r.slot.Record.ID != "agy2" {
			t.Fatalf("expected clicking card 2 to select agy2, got %q", r.slot.Record.ID)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("PickAccountInteractive timed out on Linux PTY")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(persisted) == 0 || persisted[len(persisted)-1] != "cards" {
		t.Fatalf("expected persisted layout 'cards', got %v", persisted)
	}
}

func TestTUIRemembersTabSortAndLayoutAcrossReopenOnLinuxPTY(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePathsFor(dir, dir)
	if err := config.SaveSettings(paths.ConfigFile, config.DefaultSettings()); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	// Session 1: switch tab to Antigravity (Tab -> Claude, Tab -> Antigravity), cycle sort -> headroom, layout -> cards.
	master1, slave1 := openLinuxPTY(t)
	setPTYWinsizeLayout(t, slave1.Fd(), 114, 26)
	var out1 syncBuffer
	app1 := &App{Paths: paths, Settings: config.DefaultSettings()}
	done1 := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), slave1, &out1, PickOptions{
			HeaderTitle:   "subhop",
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange:  app1.persistTUIView,
		})
		done1 <- err
	}()
	waitStr := func(buf *syncBuffer, substr string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(stripANSI(buf.String()), substr) {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q in PTY output:\n%s", substr, stripANSI(buf.String()))
	}
	waitStr(&out1, "[view:matrix]")
	_, _ = master1.Write([]byte("\t\tsvvvq"))
	if err := <-done1; err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("session 1 expected cancelled error, got %v", err)
	}
	_ = master1.Close()
	_ = slave1.Close()

	// Session 2: reload config.json and verify it opens directly in [Antigravity], [sort:headroom], [view:cards].
	loaded, err := config.LoadSettings(paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	app2 := &App{Paths: paths, Settings: loaded}
	initTab, explicitTab := app2.resolveTUITab("")
	initLayout, err := app2.resolveTUILayout("")
	if err != nil {
		t.Fatalf("resolveTUILayout failed: %v", err)
	}
	initSort := app2.resolveTUISort()
	if initTab != "agy" || explicitTab || initLayout != "cards" || initSort != "headroom" {
		t.Fatalf("unexpected reloaded prefs: tab=%q explicit=%v layout=%q sort=%q", initTab, explicitTab, initLayout, initSort)
	}

	master2, slave2 := openLinuxPTY(t)
	defer func() { _ = master2.Close() }()
	defer func() { _ = slave2.Close() }()
	setPTYWinsizeLayout(t, slave2.Fd(), 114, 26)
	var out2 syncBuffer
	done2 := make(chan error, 1)
	go func() {
		_, perr := PickAccountInteractive(context.Background(), slave2, &out2, PickOptions{
			HeaderTitle:    "subhop",
			InitialFilter:  initTab,
			ExplicitFilter: explicitTab,
			InitialLayout:  initLayout,
			InitialSort:    initSort,
			Slots:          slots,
			UseColor:       false,
			Now:            func() time.Time { return now },
			OnViewChange:   app2.persistTUIView,
		})
		done2 <- perr
	}()
	waitStr(&out2, "[Antigravity]")
	waitStr(&out2, "[sort:headroom]")
	waitStr(&out2, "[view:cards]")

	// Press '0' to reset view defaults cleanly in-session and quit.
	_, _ = master2.Write([]byte("0"))
	waitStr(&out2, "[All]")
	waitStr(&out2, "[sort:default]")
	waitStr(&out2, "[view:matrix]")
	_, _ = master2.Write([]byte("q"))
	if err := <-done2; err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("session 2 expected cancelled error, got %v", err)
	}

	afterReset, _ := config.LoadSettingsStored(paths.ConfigFile)
	if afterReset.TUITab != "" || afterReset.TUISort != "" || afterReset.TUILayout != "" {
		t.Fatalf("expected PTY '0' reset to clear persisted view prefs, got %+v", afterReset)
	}
}
