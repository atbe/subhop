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
			OnLayoutChange: func(l string) error {
				mu.Lock()
				persisted = append(persisted, l)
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
