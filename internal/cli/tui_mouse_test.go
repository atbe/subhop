package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func sgrPress(btn, col, row int) []byte {
	return []byte(fmt.Sprintf("\x1b[<%d;%d;%dM", btn, col, row))
}

func sgrRelease(btn, col, row int) []byte {
	return []byte(fmt.Sprintf("\x1b[<%d;%d;%dm", btn, col, row))
}

func sgrClick(btn, col, row int) []byte {
	return append(sgrPress(btn, col, row), sgrRelease(btn, col, row)...)
}

func x10Mouse(cb, col, row int) []byte {
	return []byte{0x1b, '[', 'M', byte(cb + 32), byte(col + 32), byte(row + 32)}
}

// stripANSI removes ANSI CSI escape sequences so tests can verify exact terminal cell layout.
func stripANSI(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) {
				b := s[i]
				i++
				if b >= '@' && b <= '~' {
					break
				}
			}
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// simulateTerminalGrid simulates VT100/DECAWM line wrapping (including double-width runes
// and zero-width combining marks) and bottom-edge scrolling for a rendered TUI frame,
// returning 0-indexed rows (row 0 = terminal row 1) of cell runes (0 marks continuation cells).
func simulateTerminalGrid(frame string, termWidth, termHeight int) [][]rune {
	if termWidth < 1 {
		termWidth = 80
	}
	logicalLines := strings.Split(frame, "\r\n")
	var rows [][]rune
	for _, line := range logicalLines {
		plain := []rune(stripANSI(line))
		if len(plain) == 0 {
			rows = append(rows, nil)
			continue
		}
		var curRow []rune
		for _, r := range plain {
			w := runeDisplayWidth(r)
			if w == 0 {
				continue
			}
			if w > termWidth {
				w = termWidth
			}
			if len(curRow)+w > termWidth {
				rows = append(rows, curRow)
				curRow = nil
			}
			curRow = append(curRow, r)
			for pad := 1; pad < w; pad++ {
				curRow = append(curRow, 0)
			}
		}
		rows = append(rows, curRow)
	}
	if termHeight > 0 && len(rows) > termHeight {
		rows = rows[len(rows)-termHeight:]
	}
	return rows
}

// gridTextForTarget concatenates the visible runes covered by every hitbox matching target.
func gridTextForTarget(grid [][]rune, layout tuiLayout, target tuiHitTarget) string {
	var out strings.Builder
	for _, b := range layout.hitboxes {
		if b.target != target {
			continue
		}
		if b.row < 1 || b.row > len(grid) {
			continue
		}
		rowRunes := grid[b.row-1]
		for col := b.colStart; col <= b.colEnd; col++ {
			if col-1 >= 0 && col-1 < len(rowRunes) && rowRunes[col-1] != 0 {
				out.WriteRune(rowRunes[col-1])
			}
		}
	}
	return out.String()
}

// firstHitCoords returns the first 1-based (col, row) matching target in layout.
func firstHitCoords(t *testing.T, layout tuiLayout, target tuiHitTarget) (int, int) {
	t.Helper()
	for _, b := range layout.hitboxes {
		if b.target == target {
			return b.colStart, b.row
		}
	}
	t.Fatalf("no hitbox found for target %+v", target)
	return 0, 0
}

func mouseTestSlots(now time.Time) []provider.Slot {
	r5 := now.Add(2*time.Hour + 15*time.Minute)
	r7 := now.Add(4*24*time.Hour + 3*time.Hour)
	rSoon := now.Add(40 * time.Minute)
	rem82, rem45, rem95, rem30 := 82.0, 45.0, 95.0, 30.0
	return []provider.Slot{
		{
			Number: 1,
			Active: true,
			Record: store.AccountRecord{
				ID: "cl_work", Provider: "claude", Alias: "work", Email: "work@example.com", Plan: "max",
			},
			Quota: &provider.QuotaSnapshot{
				Provider: "claude", AccountID: "cl_work", Source: "api", BindingRemPct: &rem82, FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 82, ResetsAt: &r5},
					{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 89, ResetsAt: &r7},
				},
			},
		},
		{
			Number: 2,
			Active: true,
			Record: store.AccountRecord{
				ID: "ag_main", Provider: "agy", Alias: "main", Email: "main@example.com", AuthMethod: "consumer",
			},
			Quota: &provider.QuotaSnapshot{
				Provider: "agy", AccountID: "ag_main", Source: "cli", BindingRemPct: &rem45, FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 45, ResetsAt: &rSoon},
					{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 60, ResetsAt: &r5},
				},
			},
		},
		{
			Number: 3,
			Record: store.AccountRecord{
				ID: "ag_alt", Provider: "agy", Alias: "alt", Email: "alt@example.com", AuthMethod: "consumer",
			},
			Quota: &provider.QuotaSnapshot{
				Provider: "agy", AccountID: "ag_alt", Source: "cli", BindingRemPct: &rem95, FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 95, ResetsAt: &r7},
				},
			},
		},
		{
			Number: 4,
			Active: true,
			Record: store.AccountRecord{
				ID: "cx_dev", Provider: "codex", Alias: "dev", Email: "dev@example.com", Plan: "pro",
			},
			Quota: &provider.QuotaSnapshot{
				Provider: "codex", AccountID: "cx_dev", Source: "api", BindingRemPct: &rem30, FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Codex", Window: "5h", RemainingPct: 30, ResetsAt: &r5},
				},
			},
		},
	}
}

type mouseSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *mouseSyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *mouseSyncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func waitForMouseOutput(t *testing.T, buf *mouseSyncBuffer, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(stripANSI(buf.String()), substr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in TUI output:\n%s", substr, stripANSI(buf.String()))
}

func TestMouseSGRParsing(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want []keyEvent
	}{
		{
			name: "left_press_and_release",
			raw:  append(sgrPress(0, 12, 1), sgrRelease(0, 12, 1)...),
			want: []keyEvent{
				{kind: keyMouse, mouse: mouseEvent{action: mousePress, button: 0, col: 12, row: 1}},
				{kind: keyMouse, mouse: mouseEvent{action: mouseRelease, button: 0, col: 12, row: 1}},
			},
		},
		{
			name: "large_coords_beyond_223",
			raw:  sgrPress(0, 260, 140),
			want: []keyEvent{
				{kind: keyMouse, mouse: mouseEvent{action: mousePress, button: 0, col: 260, row: 140}},
			},
		},
		{
			name: "middle_and_right_with_modifiers",
			raw:  append(sgrPress(1|4, 5, 6), sgrPress(2|16, 7, 8)...),
			want: []keyEvent{
				{kind: keyMouse, mouse: mouseEvent{action: mousePress, button: 1, col: 5, row: 6}},
				{kind: keyMouse, mouse: mouseEvent{action: mousePress, button: 2, col: 7, row: 8}},
			},
		},
		{
			name: "wheel_up_and_down_with_and_without_modifiers",
			raw:  bytes.Join([][]byte{sgrPress(64, 10, 5), sgrPress(65, 10, 5), sgrPress(68, 10, 5), sgrPress(81, 10, 5)}, nil),
			want: []keyEvent{
				{kind: keyMouse, mouse: mouseEvent{action: mouseWheelUp, col: 10, row: 5}},
				{kind: keyMouse, mouse: mouseEvent{action: mouseWheelDown, col: 10, row: 5}},
				{kind: keyMouse, mouse: mouseEvent{action: mouseWheelUp, col: 10, row: 5}},
				{kind: keyMouse, mouse: mouseEvent{action: mouseWheelDown, col: 10, row: 5}},
			},
		},
		{
			name: "drag_motion_extended_buttons_and_wheel_release_ignored",
			raw: bytes.Join([][]byte{
				sgrPress(32, 10, 5), sgrPress(35, 10, 5),
				sgrPress(66, 10, 5), sgrPress(67, 10, 5), sgrRelease(64, 10, 5),
				sgrPress(128, 10, 5), sgrPress(129, 10, 5), sgrPress(130, 10, 5), sgrPress(131, 10, 5),
				[]byte("\x1b[A"),
			}, nil),
			want: []keyEvent{{kind: keyUp}},
		},
		{
			name: "invalid_sgr_sequences_never_leak_digits",
			raw:  []byte("\x1b[<;;M\x1b[<??;1M\x1b[<0;0;1M\x1b[<0;1;0M\x1b[<0;1M\x1b[<0;1;2;3M\x1b[<999999999;1;1M\x1b[B"),
			want: []keyEvent{{kind: keyDown}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseKeyEvents(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("parseKeyEvents(%q) len=%d (%+v), want len=%d (%+v)", tc.raw, len(got), got, len(tc.want), tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("event[%d] = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}

	// Verify malformed SGR sequences also do not leak runes in textMode.
	ev, n := nextKeyEvent([]byte("\x1b[<0;0;1Mq"), true)
	if n != len("\x1b[<0;0;1M") || ev.kind != keyNone {
		t.Fatalf("malformed SGR in textMode: ev=%+v n=%d", ev, n)
	}
}

func TestMouseX10Parsing(t *testing.T) {
	// Include payload bytes matching ASCII 'q' (col=81) and '1' (row=17) to ensure
	// X10 sequences are consumed as 6 bytes and never leak cancel/jump keys.
	raw := bytes.Join([][]byte{
		x10Mouse(0, 81, 17),          // left press at col='q'-32, row='1'-32
		x10Mouse(3, 81, 17),          // release
		x10Mouse(64, 10, 4),          // wheel up
		x10Mouse(65, 10, 4),          // wheel down
		x10Mouse(32, 10, 4),          // motion (ignored)
		{0x1b, '[', 'M', 32, 32, 32}, // invalid col=0,row=0 (ignored, 6 bytes consumed)
		[]byte("\x1b[A"),
	}, nil)

	want := []keyEvent{
		{kind: keyMouse, mouse: mouseEvent{action: mousePress, button: 0, col: 81, row: 17}},
		{kind: keyMouse, mouse: mouseEvent{action: mouseRelease, button: 3, col: 81, row: 17}},
		{kind: keyMouse, mouse: mouseEvent{action: mouseWheelUp, col: 10, row: 4}},
		{kind: keyMouse, mouse: mouseEvent{action: mouseWheelDown, col: 10, row: 4}},
		{kind: keyUp},
	}

	got := parseKeyEvents(raw)
	if len(got) != len(want) {
		t.Fatalf("X10 parse len=%d (%+v), want len=%d (%+v)", len(got), got, len(want), want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("X10 event[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestInputStreamSplitReadsAndEscapeDisambiguation(t *testing.T) {
	// 1) Bare Escape waits when final=false, emits keyEsc when final=true.
	ev, n, needMore := parseNextInputEvent([]byte{0x1b}, false, false)
	if !needMore || n != 0 || ev.kind != keyNone {
		t.Fatalf("bare ESC with final=false: ev=%+v n=%d needMore=%v", ev, n, needMore)
	}
	ev, n, needMore = parseNextInputEvent([]byte{0x1b}, false, true)
	if needMore || n != 1 || ev.kind != keyEsc {
		t.Fatalf("bare ESC with final=true: ev=%+v n=%d needMore=%v", ev, n, needMore)
	}

	// 2) Split SGR mouse across 3 reads reassembles cleanly without emitting Escape.
	var pending []byte
	for _, part := range [][]byte{{0x1b}, []byte("[<0;12"), []byte(";4M")} {
		pending = append(pending, part...)
		ev, n, needMore = parseNextInputEvent(pending, false, false)
		if string(part) != ";4M" {
			if !needMore || n != 0 {
				t.Fatalf("partial SGR %q: expected needMore=true n=0, got needMore=%v n=%d ev=%+v", pending, needMore, n, ev)
			}
			continue
		}
		if needMore || n != len(pending) || ev.kind != keyMouse || ev.mouse != (mouseEvent{action: mousePress, button: 0, col: 12, row: 4}) {
			t.Fatalf("reassembled SGR %q: got ev=%+v n=%d needMore=%v", pending, ev, n, needMore)
		}
	}

	// 3) Split X10 mouse across 3 reads reassembles cleanly.
	pending = nil
	for _, part := range [][]byte{[]byte("\x1b["), []byte("M !"), []byte("#")} {
		pending = append(pending, part...)
		ev, n, needMore = parseNextInputEvent(pending, false, false)
		if string(part) != "#" {
			if !needMore || n != 0 {
				t.Fatalf("partial X10 %q: expected needMore=true n=0, got needMore=%v n=%d", pending, needMore, n)
			}
			continue
		}
		if needMore || n != 6 || ev.kind != keyMouse || ev.mouse != (mouseEvent{action: mousePress, button: 0, col: 1, row: 3}) {
			t.Fatalf("reassembled X10 %q: got ev=%+v n=%d needMore=%v", pending, ev, n, needMore)
		}
	}

	// 4) Split arrow key and SS3 arrow key reassemble cleanly.
	if _, _, nm := parseNextInputEvent([]byte("\x1b["), false, false); !nm {
		t.Fatal("expected ESC [ to request more bytes")
	}
	if _, _, nm := parseNextInputEvent([]byte("\x1bO"), false, false); !nm {
		t.Fatal("expected ESC O to request more bytes")
	}
	if ev, n, nm := parseNextInputEvent([]byte("\x1bOA"), false, false); nm || n != 3 || ev.kind != keyUp {
		t.Fatalf("expected SS3 Up, got ev=%+v n=%d nm=%v", ev, n, nm)
	}

	// 5) Escape followed by another key (or another Escape) parses both without blocking.
	evs := parseKeyEvents([]byte{0x1b, 'q'})
	if len(evs) != 2 || evs[0].kind != keyEsc || evs[1].kind != keyCancel {
		t.Fatalf("ESC+q parsed as %+v", evs)
	}
	evs = parseKeyEvents([]byte{0x1b, 0x1b})
	if len(evs) != 2 || evs[0].kind != keyEsc || evs[1].kind != keyEsc {
		t.Fatalf("double ESC parsed as %+v", evs)
	}

	// 6) Truncated SGR/X10 on final=true discards cleanly without leaking trailing digits.
	if ev, n, nm := parseNextInputEvent([]byte("\x1b[<0;12"), false, true); nm || n != 7 || ev.kind != keyNone {
		t.Fatalf("truncated SGR final flush: ev=%+v n=%d nm=%v", ev, n, nm)
	}
	if ev, n, nm := parseNextInputEvent([]byte("\x1b[M 1"), false, true); nm || n != 5 || ev.kind != keyNone {
		t.Fatalf("truncated X10 final flush: ev=%+v n=%d nm=%v", ev, n, nm)
	}
}

func TestTUIHitboxLayoutWideAndNarrowMobile(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	cases := []struct {
		name       string
		width      int
		height     int
		useColor   bool
		persistent bool
		filterQ    string
		filterAct  bool
	}{
		{name: "wide_watch_color", width: 100, height: 30, useColor: true, persistent: true},
		{name: "standard_picker_nocolor", width: 80, height: 26, useColor: false, persistent: false},
		{name: "mobile_44_watch_color", width: 44, height: 36, useColor: true, persistent: true},
		{name: "mobile_52_picker_color", width: 52, height: 34, useColor: true, persistent: false, filterQ: "a", filterAct: false},
		{name: "mobile_46_filter_active", width: 46, height: 34, useColor: true, persistent: true, filterQ: "cl", filterAct: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := tuiFrameMeta{
				HeaderTitle:       "subhop watch",
				Persistent:        tc.persistent,
				HasBest:           true,
				HasAlias:          true,
				HasToggleDisabled: true,
				HasReload:         true,
				FilterQuery:       tc.filterQ,
				FilterActive:      tc.filterAct,
				SortMode:          tuiSortDefault,
			}
			frame, _, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", meta, makePalette(tc.useColor), now, tc.width, tc.height)
			grid := simulateTerminalGrid(frame, tc.width, tc.height)

			// Verify every provider tab hitbox maps to the exact rendered tab label on the simulated terminal grid!
			for i, f := range defaultTUIFilters {
				gotText := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitFilterTab, index: i})
				wantSub := compactTabLabel(f, tc.width)
				if !strings.Contains(gotText, wantSub) {
					t.Fatalf("tab %d (%s) hitbox text = %q, want substring %q (width=%d)", i, f.label, gotText, wantSub, tc.width)
				}
				// Verify hitTest returns this tab for every cell covered by its hitboxes.
				for _, b := range layout.hitboxes {
					if b.target == (tuiHitTarget{kind: hitFilterTab, index: i}) {
						for col := b.colStart; col <= b.colEnd; col++ {
							ht, ok := layout.hitTest(col, b.row)
							if !ok || ht != b.target {
								t.Fatalf("hitTest(%d,%d) = (%+v,%v), want %+v", col, b.row, ht, ok, b.target)
							}
						}
					}
				}
			}

			// Verify sort badge hitbox maps to exact "[sort:default]" text even when wrapped onto row 2.
			if gotSort := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitSortBadge}); gotSort != "[sort:default]" {
				t.Fatalf("sort badge hitbox text = %q, want %q", gotSort, "[sort:default]")
			}

			// Verify filter pill hitbox when present.
			if tc.filterAct {
				wantPill := "[/" + tc.filterQ + "_]"
				if gotPill := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitFilterPill}); gotPill != wantPill {
					t.Fatalf("active filter pill hitbox text = %q, want %q", gotPill, wantPill)
				}
			} else if tc.filterQ != "" {
				wantPill := "[filter:" + tc.filterQ + "]"
				if gotPill := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitFilterPill}); gotPill != wantPill {
					t.Fatalf("filter pill hitbox text = %q, want %q", gotPill, wantPill)
				}
			}

			// Verify footer action hitboxes map to their exact visible text even when wrapped across rows!
			if tc.filterAct {
				for action, wantLabel := range map[keyKind]string{
					keyUp:        "[↑]",
					keyDown:      "[↓]",
					keyEnter:     "Enter select",
					keyBackspace: "Backspace edit",
					keyEsc:       "Esc clear",
				} {
					if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: action}); got != wantLabel {
						t.Fatalf("filter footer action %v hitbox text = %q, want %q", action, got, wantLabel)
					}
				}
			} else if tc.width < 56 {
				wantQuit := "q cancel"
				if tc.persistent {
					wantQuit = "q quit"
				}
				for action, wantLabel := range map[keyKind]string{
					keyUp:      "[↑]",
					keyDown:    "[↓]",
					keyEnter:   "Enter switch",
					keyBest:    "b best",
					keyFilter:  "/ filter",
					keyRefresh: "r refresh",
					keyHelp:    "? more",
					keyCancel:  wantQuit,
				} {
					if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: action}); got != wantLabel {
						t.Fatalf("mobile footer action %v hitbox text = %q, want %q (width=%d)", action, got, wantLabel, tc.width)
					}
				}
			} else {
				wantQuit := "q/Esc cancel"
				if tc.persistent {
					wantQuit = "q/Esc quit"
				}
				for action, wantLabel := range map[keyKind]string{
					keyUp:             "[↑]",
					keyDown:           "[↓]",
					keyEnter:          "Enter switch",
					keyBest:           "b best",
					keyFilter:         "/ filter",
					keySort:           "s sort",
					keyAlias:          "a alias",
					keyToggleDisabled: "d disable",
					keyRefresh:        "r refresh",
					keyReload:         "R reload",
					keyTab:            "Tab",
					keyHelp:           "? help",
					keyCancel:         wantQuit,
				} {
					if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: action}); got != wantLabel {
						t.Fatalf("footer action %v hitbox text = %q, want %q", action, got, wantLabel)
					}
				}
			}
		})
	}
}

func TestTUIHitboxWindowedScrollHintsAndAccountRows(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	rem := 70.0
	var slots []provider.Slot
	for i := 0; i < 9; i++ {
		id := fmt.Sprintf("cl_%d", i+1)
		slots = append(slots, provider.Slot{
			Number: i + 1,
			Active: i == 0,
			Record: store.AccountRecord{
				ID: id, Provider: "claude", Alias: fmt.Sprintf("acct%d", i+1), Email: fmt.Sprintf("u%d@example.com", i+1),
			},
			Quota: &provider.QuotaSnapshot{
				Provider: "claude", AccountID: id, Source: "api", BindingRemPct: &rem, FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: rem},
				},
			},
		})
	}

	// Render with cursor=4 in a short 60x13 terminal so compact non-selected rows maximize
	// visible accounts while both "more above" and "more below" hints still appear.
	frame, _, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 4, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(true), now, 60, 13)
	grid := simulateTerminalGrid(frame, 60, 13)
	if layout.visibleAccounts < 3 {
		t.Fatalf("expected compact short-screen mode to fit >=3 visible accounts, got %d\nframe:\n%s", layout.visibleAccounts, stripANSI(frame))
	}

	var foundUp, foundDown, foundCursorAcct bool
	for _, b := range layout.hitboxes {
		switch b.target.kind {
		case hitScrollUp:
			foundUp = true
			rowStr := string(grid[b.row-1])
			if !strings.Contains(rowStr, "more above") {
				t.Fatalf("hitScrollUp row %d = %q, want 'more above'", b.row, rowStr)
			}
			if b.target.index < 0 || b.target.index >= 4 {
				t.Fatalf("hitScrollUp jump index = %d, expected in [0,3]", b.target.index)
			}
		case hitScrollDown:
			foundDown = true
			rowStr := string(grid[b.row-1])
			if !strings.Contains(rowStr, "more below") {
				t.Fatalf("hitScrollDown row %d = %q, want 'more below'", b.row, rowStr)
			}
			if b.target.index <= 4 || b.target.index >= len(slots) {
				t.Fatalf("hitScrollDown jump index = %d, expected in [5,8]", b.target.index)
			}
		case hitAccount:
			if b.target.index == 4 {
				foundCursorAcct = true
			}
			if b.colStart != 1 || b.colEnd != 60 {
				t.Fatalf("account hitbox cols = [%d,%d], want [1,60]", b.colStart, b.colEnd)
			}
		}
	}
	if !foundUp || !foundDown || !foundCursorAcct {
		t.Fatalf("expected scrollUp=%v scrollDown=%v cursorAcct=%v\nframe:\n%s", foundUp, foundDown, foundCursorAcct, stripANSI(frame))
	}
}

func TestTUIHitboxOverflowShiftOnTinyScreen(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	// Compact short-screen fallback keeps 40x8 cleanly inside the viewport without scrolling off header tabs.
	frame8, totalRows8, layout8 := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 40, 8)
	if totalRows8 != 8 {
		t.Fatalf("expected 40x8 compact layout to fit inside 8 rows, got %d\n%s", totalRows8, stripANSI(frame8))
	}
	grid8 := simulateTerminalGrid(frame8, 40, 8)
	if got := gridTextForTarget(grid8, layout8, tuiHitTarget{kind: hitAction, action: keyCancel}); got != "q quit" {
		t.Fatalf("40x8 footer quit hitbox text = %q, want %q", got, "q quit")
	}

	// 40x9 with cursor=1 needs both scroll hints: selected block must compact cleanly to stay within 9 rows.
	frame9, totalRows9, layout9 := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 1, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 40, 9)
	if totalRows9 != 9 {
		t.Fatalf("expected 40x9 with both scroll hints to fit inside 9 rows, got %d\n%s", totalRows9, stripANSI(frame9))
	}
	grid9 := simulateTerminalGrid(frame9, 40, 9)
	if got := gridTextForTarget(grid9, layout9, tuiHitTarget{kind: hitSortBadge}); got != "[sort:default]" {
		t.Fatalf("40x9 header sort badge scrolled offscreen: got %q, want %q", got, "[sort:default]")
	}

	// Truly tiny 40x5 overflows even with compact rows; shiftUp must still keep bottom footer hitboxes aligned.
	frame5, totalRows5, layout5 := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 40, 5)
	if totalRows5 <= 5 {
		t.Fatalf("expected totalRows > 5 to exercise overflow shift, got %d", totalRows5)
	}
	grid5 := simulateTerminalGrid(frame5, 40, 5)
	if got := gridTextForTarget(grid5, layout5, tuiHitTarget{kind: hitAction, action: keyCancel}); got != "q quit" {
		t.Fatalf("overflow-shifted 40x5 footer quit hitbox text = %q, want %q", got, "q quit")
	}
}

func TestTUIMouseTapTargetsWatchAndPickerModes(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	t.Setenv("COLUMNS", "50")
	t.Setenv("LINES", "34")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	t.Run("watch_tabs_sort_account_select_wheel_footer_actions_and_cleanup", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pr.Close()
			_ = pw.Close()
		})

		var (
			out          mouseSyncBuffer
			switchCalls  atomic.Int32
			lastSwitched sync.Mutex
			switchedID   string
			bestCalls    atomic.Int32
			refreshCalls atomic.Int32
			reloadCalls  atomic.Int32
		)

		doneCh := make(chan error, 1)
		go func() {
			doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
				Slots:        slots,
				UseColor:     true,
				Now:          func() time.Time { return now },
				TickInterval: time.Hour,
				OnSwitch: func(_ context.Context, s provider.Slot) (string, []provider.Slot, error) {
					switchCalls.Add(1)
					lastSwitched.Lock()
					switchedID = s.Record.ID
					lastSwitched.Unlock()
					return "Switched to " + s.Record.ID, slots, nil
				},
				OnBest: func(_ context.Context, prov string) (string, []provider.Slot, error) {
					bestCalls.Add(1)
					return "Best " + prov + " selected", slots, nil
				},
				Refresh: func(_ context.Context) ([]provider.Slot, error) {
					refreshCalls.Add(1)
					return slots, nil
				},
				ReloadPanes: func(_ context.Context) (string, PaneSummary, error) {
					reloadCalls.Add(1)
					return "Reloaded 1 pane", PaneSummary{}, nil
				},
			})
		}()

		waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)
		if !strings.Contains(out.String(), tuiEnterSeq) {
			t.Fatalf("missing mouse enable sequence %q on enter", tuiEnterSeq)
		}

		// Compute current layout helper matching the watch state at 50x34.
		layoutAt := func(filterIdx, cursor int, sortMode tuiSortMode, status string) tuiLayout {
			_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, filterIdx, cursor, status, tuiFrameMeta{
				HeaderTitle: "subhop watch",
				Persistent:  true,
				HasBest:     true,
				HasReload:   true,
				SortMode:    sortMode,
			}, makePalette(true), now, 50, 34)
			return l
		}

		// 1) Tap every provider tab: Claude (1), Antigravity (2), Codex (3), All (0).
		l := layoutAt(0, 0, tuiSortDefault, "")
		col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitFilterTab, index: 1})
		// Write as split SGR read across 2 writes to verify split-read reassembly in live loop!
		seq := sgrPress(0, col, row)
		_, _ = pw.Write(seq[:1])
		time.Sleep(5 * time.Millisecond)
		_, _ = pw.Write(append(seq[1:], sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "(1 account)", 2*time.Second)

		l = layoutAt(1, 0, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitFilterTab, index: 2})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "(2 accounts)", 2*time.Second)

		l = layoutAt(2, 0, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitFilterTab, index: 3})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "▸ 1. codex", 2*time.Second)

		l = layoutAt(3, 0, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitFilterTab, index: 0})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "(4 accounts)", 2*time.Second)

		// 2) Tap [sort:default] -> headroom -> reset -> default.
		l = layoutAt(0, 0, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitSortBadge})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "[sort:headroom]", 2*time.Second)

		l = layoutAt(0, 0, tuiSortHeadroom, "Sort: headroom")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitSortBadge})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "[sort:reset]", 2*time.Second)

		l = layoutAt(0, 0, tuiSortReset, "Sort: reset")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitSortBadge})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "Sort: default", 2*time.Second)

		// 3) Tap account row #2 (index 2 = ag_alt): must select WITHOUT switching!
		l = layoutAt(0, 0, tuiSortDefault, "Sort: default")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAccount, index: 2})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "▸ 3. agy", 2*time.Second)
		if switchCalls.Load() != 0 {
			t.Fatalf("tapping account row must NOT trigger switch, got %d switches", switchCalls.Load())
		}

		// 4) Tap footer "Enter switch" -> switches to ag_alt!
		l = layoutAt(0, 2, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyEnter})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "Switched to ag_alt", 2*time.Second)
		lastSwitched.Lock()
		gotID := switchedID
		lastSwitched.Unlock()
		if gotID != "ag_alt" {
			t.Fatalf("expected switched account ag_alt, got %q", gotID)
		}

		// 5) Scroll wheel down (SGR 65) moves cursor from 2 -> 3 (cx_dev), then tap Enter switch!
		_, _ = pw.Write(sgrPress(65, 10, 10))
		time.Sleep(30 * time.Millisecond)
		l = layoutAt(0, 3, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyEnter})
		_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, col, row)...))
		waitForMouseOutput(t, &out, "Switched to cx_dev", 2*time.Second)

		// 6) Scroll wheel up via X10 (64) moves cursor back to 2, then tap footer Best / Refresh / ? more -> Reload / Quit!
		_, _ = pw.Write(x10Mouse(64, 10, 10))
		time.Sleep(30 * time.Millisecond)

		l = layoutAt(0, 2, tuiSortDefault, "")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyBest})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Best agy selected", 2*time.Second)

		l = layoutAt(0, 2, tuiSortDefault, "Best agy selected")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyRefresh})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Live quotas refreshed", 2*time.Second)

		// At 50 cols (<56), secondary actions like Reload live inside the tappable "? more" action menu.
		l = layoutAt(0, 2, tuiSortDefault, "Live quotas refreshed")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyHelp})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Actions & Shortcuts", 2*time.Second)

		_, _, lHelp := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 2, "", tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasBest:     true,
			HasReload:   true,
			SortMode:    tuiSortDefault,
			HelpOpen:    true,
		}, makePalette(true), now, 50, 34)
		col, row = firstHitCoords(t, lHelp, tuiHitTarget{kind: hitHelpAction, action: keyReload})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Reloaded 1 pane", 2*time.Second)

		l = layoutAt(0, 2, tuiSortDefault, "Reloaded 1 pane")
		col, row = firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyCancel})
		_, _ = pw.Write(sgrClick(0, col, row))

		select {
		case err := <-doneCh:
			if err != nil {
				t.Fatalf("RunWatchTUI failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RunWatchTUI did not exit on footer Quit tap")
		}

		if bestCalls.Load() != 1 || refreshCalls.Load() != 1 || reloadCalls.Load() != 1 {
			t.Fatalf("unexpected callback counts: best=%d refresh=%d reload=%d", bestCalls.Load(), refreshCalls.Load(), reloadCalls.Load())
		}
		if !strings.HasSuffix(out.String(), tuiExitSeq) {
			t.Fatalf("expected output to end with teardown %q", tuiExitSeq)
		}
	})

	t.Run("picker_select_account_via_tap_and_confirm_via_footer_restores_mouse", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pr.Close()
			_ = pw.Close()
		})
		var out mouseSyncBuffer
		type res struct {
			slot provider.Slot
			err  error
		}
		doneCh := make(chan res, 1)
		go func() {
			s, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
				Title:    "Switch account",
				Slots:    slots,
				UseColor: true,
				Now:      func() time.Time { return now },
			})
			doneCh <- res{slot: s, err: err}
		}()

		waitForMouseOutput(t, &out, "q cancel", 2*time.Second)

		_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop",
		}, makePalette(true), now, 50, 34)

		// Tap account index 3 (cx_dev) using X10 fallback mouse protocol -> highlights without exiting!
		col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitAccount, index: 3})
		_, _ = pw.Write(x10Mouse(0, col, row))
		select {
		case r := <-doneCh:
			t.Fatalf("single tap on account row must not return immediately: %+v", r)
		case <-time.After(60 * time.Millisecond):
		}

		// Tap footer "Enter switch" (press+release) -> returns cx_dev cleanly!
		_, _, l2 := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 3, "", tuiFrameMeta{
			HeaderTitle: "subhop",
		}, makePalette(true), now, 50, 34)
		col, row = firstHitCoords(t, l2, tuiHitTarget{kind: hitAction, action: keyEnter})
		_, _ = pw.Write(sgrClick(0, col, row))

		select {
		case r := <-doneCh:
			if r.err != nil {
				t.Fatalf("picker error: %v", r.err)
			}
			if r.slot.Record.ID != "cx_dev" {
				t.Fatalf("expected cx_dev selected, got %q", r.slot.Record.ID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("picker did not return after footer Enter switch tap")
		}
		if !strings.HasSuffix(out.String(), tuiExitSeq) {
			t.Fatalf("expected teardown sequence %q on picker return", tuiExitSeq)
		}
	})

	t.Run("teardown_emitted_on_context_cancel_and_eof", func(t *testing.T) {
		// Context cancel teardown.
		pr1, pw1 := io.Pipe()
		t.Cleanup(func() {
			_ = pr1.Close()
			_ = pw1.Close()
		})
		ctx, cancel := context.WithCancel(context.Background())
		var out1 mouseSyncBuffer
		errCh := make(chan error, 1)
		go func() {
			_, err := PickAccountInteractive(ctx, pr1, &out1, PickOptions{
				Slots: slots,
				Now:   func() time.Time { return now },
			})
			errCh <- err
		}()
		waitForMouseOutput(t, &out1, "[sort:default]", 2*time.Second)
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, ErrSelectionCancelled) {
				t.Fatalf("expected ErrSelectionCancelled on ctx cancel, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ctx cancel timed out")
		}
		if !strings.HasSuffix(out1.String(), tuiExitSeq) {
			t.Fatalf("missing mouse teardown %q on ctx cancel", tuiExitSeq)
		}

		// Bare Escape followed by EOF flushes Escape and emits teardown cleanly.
		var out2 mouseSyncBuffer
		_, err := PickAccountInteractive(context.Background(), bytes.NewReader([]byte{0x1b}), &out2, PickOptions{
			Slots: slots,
			Now:   func() time.Time { return now },
		})
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled on bare ESC+EOF, got %v", err)
		}
		if !strings.HasSuffix(out2.String(), tuiExitSeq) {
			t.Fatalf("missing mouse teardown %q on ESC+EOF", tuiExitSeq)
		}
	})

	t.Run("filter_and_alias_mode_footer_and_pill_taps", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pr.Close()
			_ = pw.Close()
		})
		var out mouseSyncBuffer
		errCh := make(chan error, 1)
		go func() {
			errCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
				Slots:        slots,
				UseColor:     false,
				Now:          func() time.Time { return now },
				TickInterval: time.Hour,
				OnAlias: func(_ context.Context, s provider.Slot, newAlias string) (string, []provider.Slot, error) {
					return "Saved " + s.Record.ID + "=" + newAlias, slots, nil
				},
			})
		}()

		waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)

		// Enter filter mode via footer "/ filter" tap (press+release).
		_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasAlias:    true,
		}, makePalette(false), now, 50, 34)
		col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyFilter})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "[/_]", 2*time.Second)

		// Type "alt", then tap "[/alt_]" filter pill to clear filter and return to normal mode.
		_, _ = pw.Write([]byte("alt"))
		waitForMouseOutput(t, &out, "[/alt_]", 2*time.Second)

		_, _, lFilter := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle:  "subhop watch",
			Persistent:   true,
			HasAlias:     true,
			FilterQuery:  "alt",
			FilterActive: true,
		}, makePalette(false), now, 50, 34)
		col, row = firstHitCoords(t, lFilter, tuiHitTarget{kind: hitFilterPill})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "(4 accounts)", 2*time.Second)

		// Enter alias mode via "? more" -> "a  Edit alias", tap "Esc cancel" in alias footer, then quit.
		_, _, lNorm := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasAlias:    true,
		}, makePalette(false), now, 50, 34)
		col, row = firstHitCoords(t, lNorm, tuiHitTarget{kind: hitAction, action: keyHelp})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Actions & Shortcuts", 2*time.Second)

		_, _, lHelp := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasAlias:    true,
			HelpOpen:    true,
		}, makePalette(false), now, 50, 34)
		col, row = firstHitCoords(t, lHelp, tuiHitTarget{kind: hitHelpAction, action: keyAlias})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Esc cancel", 2*time.Second)

		_, _, lAlias := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop watch",
			Persistent:  true,
			HasAlias:    true,
			AliasPrompt: "Alias for claude/work (work@example.com): work_",
		}, makePalette(false), now, 50, 34)
		col, row = firstHitCoords(t, lAlias, tuiHitTarget{kind: hitAction, action: keyEsc})
		_, _ = pw.Write(sgrClick(0, col, row))
		waitForMouseOutput(t, &out, "Alias edit cancelled", 2*time.Second)

		_, _ = pw.Write([]byte("q"))
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("RunWatchTUI failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RunWatchTUI did not exit")
		}
	})
}

func TestTUIHitboxWideCharsAndCombiningMarks(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	// Wide CJK + emoji + combining mark alias forces an extra physical wrap at width 44.
	slots[0].Record.Alias = "世界開発チーム東京支部テストcafe\u0301🚀"

	frame, _, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle:       "subhop watch",
		Persistent:        true,
		HasBest:           true,
		HasAlias:          true,
		HasToggleDisabled: true,
		HasReload:         true,
		FilterQuery:       "世界",
		FilterActive:      false,
	}, makePalette(true), now, 44, 36)
	grid := simulateTerminalGrid(frame, 44, 36)

	if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitFilterPill}); got != "[filter:世界]" {
		t.Fatalf("wide filter pill hitbox text = %q, want %q", got, "[filter:世界]")
	}
	if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: keyEnter}); got != "Enter switch" {
		t.Fatalf("footer Enter switch hitbox drifted after wide alias: got %q, want %q", got, "Enter switch")
	}
	if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: keyHelp}); got != "? more" {
		t.Fatalf("footer ? more hitbox drifted after wide alias: got %q, want %q", got, "? more")
	}
	if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: keyCancel}); got != "q quit" {
		t.Fatalf("footer q quit hitbox drifted after wide alias: got %q, want %q", got, "q quit")
	}
}

func TestTUIDelayedSplitX10MouseDoesNotLeakQuit(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	t.Setenv("COLUMNS", "50")
	t.Setenv("LINES", "34")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	var out mouseSyncBuffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
		})
	}()

	waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)

	// Send first 4 bytes of X10 mouse sequence (`\x1b[M `), sleep 60ms (> 25ms bare ESC timeout,
	// < 250ms in-progress sequence timeout), then send `'q'` (col=81) and `'1'` (row=17).
	// Must reassemble as a harmless mouse click, NOT flush early and leak 'q' to quit!
	pkt := x10Mouse(0, 81, 17)
	_, _ = pw.Write(pkt[:4])
	time.Sleep(60 * time.Millisecond)
	_, _ = pw.Write(pkt[4:])

	select {
	case err := <-doneCh:
		t.Fatalf("delayed split X10 packet leaked 'q' and exited early: err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	_, _ = pw.Write([]byte("q"))
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunWatchTUI failed on quit: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunWatchTUI did not exit on explicit 'q'")
	}
}

type zeroThenDataReader struct {
	step int
	data []byte
}

func (r *zeroThenDataReader) Read(p []byte) (int, error) {
	r.step++
	if r.step == 1 {
		return 0, nil
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestTUINoMouseEnvAndZeroByteReadSafety(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	t.Setenv("SUBHOP_NO_MOUSE", "1")
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	var out mouseSyncBuffer
	reader := &zeroThenDataReader{data: []byte("q")}
	_, err := PickAccountInteractive(context.Background(), reader, &out, PickOptions{
		Slots: slots,
		Now:   func() time.Time { return now },
	})
	if !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	raw := out.String()
	if strings.Contains(raw, "\x1b[?1000h") || strings.Contains(raw, "\x1b[?1006h") {
		t.Fatalf("SUBHOP_NO_MOUSE=1 must not emit mouse enable sequences, got %q", raw)
	}
	if strings.Contains(raw, "\x1b[?1000l") || strings.Contains(raw, "\x1b[?1006l") {
		t.Fatalf("SUBHOP_NO_MOUSE=1 must not emit mouse disable sequences, got %q", raw)
	}
	if !strings.HasPrefix(raw, tuiEnterAltScreenSeq) || !strings.HasSuffix(raw, tuiExitAltScreenSeq) {
		t.Fatalf("SUBHOP_NO_MOUSE=1 must still enter/exit alt screen cleanly")
	}
}

func TestTUINarrowReadabilityAndBottomPinnedViewportFill(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	for _, tc := range []struct {
		name   string
		width  int
		height int
	}{
		{name: "phone_44x48", width: 44, height: 48},
		{name: "phone_62x54", width: 62, height: 54},
		{name: "narrow_74x40", width: 74, height: 40},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := tuiFrameMeta{
				HeaderTitle:       "subhop",
				HasBest:           true,
				HasAlias:          true,
				HasToggleDisabled: true,
				HasReload:         true,
				SortMode:          tuiSortDefault,
			}
			frame, totalRows, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", meta, makePalette(true), now, tc.width, tc.height)
			if totalRows != tc.height {
				t.Fatalf("expected frame to fill full viewport height=%d, got totalRows=%d", tc.height, totalRows)
			}
			grid := simulateTerminalGrid(frame, tc.width, tc.height)
			if len(grid) != tc.height {
				t.Fatalf("simulated grid height=%d, want %d", len(grid), tc.height)
			}

			// Every logical line in a narrow frame must fit within tc.width without ugly mid-token wraps.
			for i, line := range strings.Split(frame, "\r\n") {
				if vw := visibleWidth(line); vw > tc.width {
					t.Fatalf("line %d exceeded width %d (vw=%d): %q", i+1, tc.width, vw, stripANSI(line))
				}
			}

			// Sort badge and clickable footer buttons must stay contiguous on a single row (never split mid-word).
			for _, target := range []tuiHitTarget{
				{kind: hitSortBadge},
				{kind: hitAction, action: keyEnter},
				{kind: hitAction, action: keyCancel},
				{kind: hitAction, action: keyRefresh},
			} {
				var matched []tuiHitbox
				for _, b := range layout.hitboxes {
					if b.target == target {
						matched = append(matched, b)
					}
				}
				if len(matched) != 1 {
					t.Fatalf("target %+v split across %d hitboxes at width %d: %+v", target, len(matched), tc.width, matched)
				}
			}

			// Footer cancel action must be pinned to the bottom row of the resized viewport.
			_, cancelRow := firstHitCoords(t, layout, tuiHitTarget{kind: hitAction, action: keyCancel})
			if cancelRow != tc.height {
				t.Fatalf("expected footer pinned to bottom row %d, got cancelRow=%d", tc.height, cancelRow)
			}
		})
	}
}

func TestFormatFlickerFreeFrameAndDedup(t *testing.T) {
	// Line 1 is exact width (10 cols) -> must NOT emit \x1b[K (prevents VT100 pending-wrap last-col erase).
	// Line 2 is shorter (4 cols) -> must emit \x1b[K.
	// Line 3 is empty -> must emit \x1b[K.
	frame := strings.Join([]string{"1234567890", "abcd", ""}, "\r\n")
	got := formatFlickerFreeFrame(frame, 10, 0)
	if !strings.HasPrefix(got, tuiSyncBegin+"\x1b[H") {
		t.Fatalf("missing sync begin + cursor home: %q", got)
	}
	if !strings.HasSuffix(got, "\x1b[J"+tuiSyncEnd) {
		t.Fatalf("missing trailing ED + sync end: %q", got)
	}
	if strings.Contains(got, "1234567890\x1b[K") {
		t.Fatalf("exact-width line must not append EL (\\x1b[K): %q", got)
	}
	if !strings.Contains(got, "abcd\x1b[K") {
		t.Fatalf("shorter line must append EL (\\x1b[K): %q", got)
	}

	// Exact-width LAST line must never erase its bottom-right cell via trailing \x1b[J:
	// - When frame fills termHeight (3 rows == 3), skip trailing \x1b[J completely.
	// - When termHeight is unknown/larger, step onto the next row (\r\n\x1b[J) first.
	exactLast := strings.Join([]string{"abcd", "efgh", "1234567890"}, "\r\n")
	gotFull := formatFlickerFreeFrame(exactLast, 10, 3)
	if strings.Contains(gotFull, "\x1b[J") {
		t.Fatalf("full-viewport frame with exact-width last line must not emit ED (\\x1b[J): %q", gotFull)
	}
	gotShort := formatFlickerFreeFrame(exactLast, 10, 5)
	if !strings.HasSuffix(gotShort, "1234567890\r\n\x1b[J"+tuiSyncEnd) {
		t.Fatalf("short frame with exact-width last line must step to next row before ED: %q", gotShort)
	}

	// Verify unchanged watch ticks skip writing duplicate frames.
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	var tickCount atomic.Int32
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: 20 * time.Millisecond,
			AutoRefresh: func(_ context.Context) ([]provider.Slot, bool, error) {
				tickCount.Add(1)
				return slots, false, nil
			},
		})
	}()

	waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for tickCount.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tickCount.Load() < 3 {
		t.Fatalf("expected >=3 watch ticks, got %d", tickCount.Load())
	}
	time.Sleep(30 * time.Millisecond)
	framesEmitted := strings.Count(out.String(), tuiSyncBegin)
	if framesEmitted != 1 {
		t.Fatalf("expected 1 frame emitted across unchanged watch ticks, got %d", framesEmitted)
	}
	_, _ = pw.Write([]byte("q"))
	if err := <-doneCh; err != nil {
		t.Fatalf("RunWatchTUI failed: %v", err)
	}
}

func TestTUIMouseDragOffCancelsAction(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "60")
	t.Setenv("LINES", "26")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
		})
	}()

	waitForMouseOutput(t, &out, "q/Esc quit", 2*time.Second)
	_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 60, 26)
	col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyCancel})

	// Press on "q/Esc quit", then release off-target (row 1 col 1) -> MUST cancel, NOT exit!
	_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(0, 1, 1)...))
	select {
	case err := <-doneCh:
		t.Fatalf("drag-off release should not quit TUI, exited with err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Press left button on "q/Esc quit", then release right button (button=2) over the same target -> MUST NOT commit!
	_, _ = pw.Write(append(sgrPress(0, col, row), sgrRelease(2, col, row)...))
	select {
	case err := <-doneCh:
		t.Fatalf("right-button release must not commit pending left-button press, exited with err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Matching left-button release commits the pending press cleanly!
	_, _ = pw.Write(sgrRelease(0, col, row))
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunWatchTUI failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunWatchTUI did not exit on matching press+release")
	}
}

func TestTUIStaleSizeTapRedrawsAndDropsTap(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "50")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
		})
	}()

	waitForMouseOutput(t, &out, "q quit", 2*time.Second)
	_, _, oldLayout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 50, 24)
	oldCol, oldRow := firstHitCoords(t, oldLayout, tuiHitTarget{kind: hitAction, action: keyCancel})

	// Resize terminal dimensions before the tap arrives (simulating tap racing SIGWINCH/poll).
	t.Setenv("COLUMNS", "76")
	t.Setenv("LINES", "34")
	_, _ = pw.Write(sgrClick(0, oldCol, oldRow))

	// Must redraw at new 76x34 geometry ("q/Esc quit") and NOT quit from the stale tap!
	waitForMouseOutput(t, &out, "q/Esc quit", 2*time.Second)
	select {
	case err := <-doneCh:
		t.Fatalf("stale-size tap should have been dropped, exited with err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}

	_, _ = pw.Write([]byte("q"))
	if err := <-doneCh; err != nil {
		t.Fatalf("RunWatchTUI failed on clean quit: %v", err)
	}
}

func TestTUIPickerAsyncBestCancellableWithCtrlC(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "80")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	started := make(chan struct{})
	ctxCanceled := make(chan struct{})
	var out mouseSyncBuffer
	errCh := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			Slots: slots,
			Now:   func() time.Time { return now },
			ResolveBest: func(ctx context.Context, _ string, _ []provider.Slot) (provider.Slot, string, error) {
				close(started)
				<-ctx.Done()
				close(ctxCanceled)
				return provider.Slot{}, "", ctx.Err()
			},
		})
		errCh <- err
	}()

	waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)
	_, _ = pw.Write([]byte("b"))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("ResolveBest did not start after pressing 'b'")
	}
	waitForMouseOutput(t, &out, "Selecting best", 2*time.Second)

	// Send Ctrl+C while ResolveBest is blocked -> must cancel immediately (<500ms).
	startCancel := time.Now()
	_, _ = pw.Write([]byte{0x03})
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled, got %v", err)
		}
		if elapsed := time.Since(startCancel); elapsed > 500*time.Millisecond {
			t.Fatalf("Ctrl+C took too long while ResolveBest blocked: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ctrl+C did not cancel blocking ResolveBest")
	}
	select {
	case <-ctxCanceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ResolveBest context was not canceled on Ctrl+C")
	}
}

func TestTUIViewportNavigationKeys(t *testing.T) {
	// Verify parsing of PgUp, PgDn, Home (CSI/SS3/tilde/g), End (CSI/SS3/tilde/G), and ?.
	evs := parseKeyEvents([]byte("\x1b[5~\x1b[6~\x1b[H\x1bOH\x1b[1~\x1b[7~g\x1b[F\x1bOF\x1b[4~\x1b[8~G?"))
	want := []keyKind{
		keyPageUp, keyPageDown,
		keyHome, keyHome, keyHome, keyHome, keyHome,
		keyEnd, keyEnd, keyEnd, keyEnd, keyEnd,
		keyHelp,
	}
	if len(evs) != len(want) {
		t.Fatalf("parsed %d events (%+v), want %d", len(evs), evs, len(want))
	}
	for i, w := range want {
		if evs[i].kind != w {
			t.Fatalf("event[%d] = %v, want %v", i, evs[i].kind, w)
		}
	}

	// Live movement test across 8 accounts on a short screen: G -> End, g -> Home, PgDn -> page forward, PgUp -> back.
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "60")
	t.Setenv("LINES", "13")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	rem := 70.0
	var slots []provider.Slot
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("cl_%d", i+1)
		slots = append(slots, provider.Slot{
			Number: i + 1,
			Active: i == 0,
			Record: store.AccountRecord{ID: id, Provider: "claude", Alias: fmt.Sprintf("acct%d", i+1)},
			Quota: &provider.QuotaSnapshot{
				Provider: "claude", AccountID: id, Source: "api", BindingRemPct: &rem, FetchedAt: now,
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: rem}},
			},
		})
	}
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	type res struct {
		slot provider.Slot
		err  error
	}
	doneCh := make(chan res, 1)
	go func() {
		s, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			Slots: slots,
			Now:   func() time.Time { return now },
		})
		doneCh <- res{slot: s, err: err}
	}()

	waitForMouseOutput(t, &out, "▸ 1. claude", 2*time.Second)
	_, _ = pw.Write([]byte("G"))
	waitForMouseOutput(t, &out, "▸ 8. claude", 2*time.Second)
	_, _ = pw.Write([]byte("g"))
	waitForMouseOutput(t, &out, "▸ 1. claude", 2*time.Second)
	_, _ = pw.Write([]byte("\x1b[6~")) // PgDn jumps by visibleAccounts (>1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		raw := out.String()
		if idx := strings.LastIndex(raw, tuiSyncBegin); idx >= 0 {
			last := stripANSI(raw[idx:])
			if !strings.Contains(last, "▸ 1. claude") && strings.Contains(last, "▸ ") {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = pw.Write([]byte("\x1b[5~\r")) // PgUp back to 0, then Enter selects acct1
	r := <-doneCh
	if r.err != nil || r.slot.Record.ID != "cl_1" {
		t.Fatalf("expected cl_1 after PgDn+PgUp+Enter, got slot=%q err=%v", r.slot.Record.ID, r.err)
	}
}

func TestTUIHelpActionMenuKeyboardAndTouch(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "44")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
		})
	}()

	waitForMouseOutput(t, &out, "? more", 2*time.Second)

	// Open help via keyboard '?', verify selected account label appears, close via '[Close]' tap.
	_, _ = pw.Write([]byte("?"))
	waitForMouseOutput(t, &out, "Switch to claude/work", 2*time.Second)
	_, _, lHelp := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
		HelpOpen:    true,
	}, makePalette(false), now, 44, 24)
	col, row := firstHitCoords(t, lHelp, tuiHitTarget{kind: hitHelpClose})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "▸ 1. claude", 2*time.Second)

	// Open help again, tap "s Cycle sort" -> closes help AND switches to [sort:headroom].
	_, _ = pw.Write([]byte("?"))
	waitForMouseOutput(t, &out, "Cycle sort", 2*time.Second)
	col, row = firstHitCoords(t, lHelp, tuiHitTarget{kind: hitHelpAction, action: keySort})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "[sort:headroom]", 2*time.Second)

	// Open help, press 'q' -> closes help WITHOUT exiting TUI!
	_, _ = pw.Write([]byte("?q"))
	select {
	case err := <-doneCh:
		t.Fatalf("'q' inside help menu must close help, not quit TUI: err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Open help, press Ctrl+C -> exits TUI immediately.
	_, _ = pw.Write([]byte{'?', 0x03})
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunWatchTUI failed on Ctrl+C in help: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ctrl+C in help did not exit TUI")
	}
}

func TestTUIEmptyStateClearFilterAndShowAllTaps(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "64")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	// Only Claude accounts so Codex tab is empty.
	slots := mouseTestSlots(now)[:1]
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
		})
	}()

	waitForMouseOutput(t, &out, "[sort:default]", 2*time.Second)

	// 1) Filter to non-matching query "zzz" -> tap [Clear filter] restores accounts.
	_, _ = pw.Write([]byte("/zzz"))
	waitForMouseOutput(t, &out, "[Clear filter]", 2*time.Second)
	_, _, lEmptyFilter := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle:  "subhop watch",
		Persistent:   true,
		FilterQuery:  "zzz",
		FilterActive: true,
	}, makePalette(false), now, 64, 24)
	col, row := firstHitCoords(t, lEmptyFilter, tuiHitTarget{kind: hitClearFilter})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "(1 account)", 2*time.Second)

	// 2) Switch to empty Codex tab (index 3) -> tap [Show All] returns to All tab.
	_, _, lAll := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 64, 24)
	col, row = firstHitCoords(t, lAll, tuiHitTarget{kind: hitFilterTab, index: 3})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "[Show All]", 2*time.Second)

	_, _, lEmptyTab := renderTUIFrameWithLayout(slots, defaultTUIFilters, 3, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(false), now, 64, 24)
	col, row = firstHitCoords(t, lEmptyTab, tuiHitTarget{kind: hitShowAll})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "[All]", 2*time.Second)

	_, _ = pw.Write([]byte("q"))
	if err := <-doneCh; err != nil {
		t.Fatalf("RunWatchTUI failed: %v", err)
	}
}

func TestTUISessionsReloadPillTap(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	t.Setenv("COLUMNS", "64")
	t.Setenv("LINES", "24")

	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)
	paneSum := PaneSummary{Available: true, MuxName: "rex", TotalAgy: 3, Idle: 2, Busy: 1, Reloadable: 2}

	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var out mouseSyncBuffer
	var reloadCalls atomic.Int32
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunWatchTUI(context.Background(), pr, &out, PickOptions{
			Slots:        slots,
			UseColor:     false,
			Now:          func() time.Time { return now },
			TickInterval: time.Hour,
			ProbePanes:   func(_ context.Context) PaneSummary { return paneSum },
			ReloadPanes: func(_ context.Context) (string, PaneSummary, error) {
				reloadCalls.Add(1)
				return "Reloaded 2 agy panes", PaneSummary{Available: true, MuxName: "rex", TotalAgy: 3, Busy: 3}, nil
			},
		})
	}()

	waitForMouseOutput(t, &out, "[Reload]", 2*time.Second)
	_, _, l := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
		HasReload:   true,
		PaneSummary: paneSum,
	}, makePalette(false), now, 64, 24)
	// First hitAction for keyReload is the [Reload] pill on the sessions: line (above footer hints).
	col, row := firstHitCoords(t, l, tuiHitTarget{kind: hitAction, action: keyReload})
	_, _ = pw.Write(sgrClick(0, col, row))
	waitForMouseOutput(t, &out, "Reloaded 2 agy panes", 2*time.Second)
	if reloadCalls.Load() != 1 {
		t.Fatalf("expected 1 reload call from [Reload] pill tap, got %d", reloadCalls.Load())
	}

	_, _ = pw.Write([]byte("q"))
	if err := <-doneCh; err != nil {
		t.Fatalf("RunWatchTUI failed: %v", err)
	}
}

func TestTUIStatusSanitizationAndUTF8ErrorTruncation(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	slots := mouseTestSlots(now)

	// Multiline + CSI + OSC status message must collapse to 1 sanitized line in red without breaking hitboxes.
	evilStatus := "Action failed: boom\x1b]52;c;ZXZpbA==\x07\n\x1b[31mline2\r\tline3"
	frame, totalRows, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, evilStatus, tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(true), now, 50, 34)
	if totalRows != 34 {
		t.Fatalf("expected totalRows=34 with sanitized single-line status, got %d", totalRows)
	}
	if strings.Contains(frame, "ZXZpbA==") || strings.Contains(frame, "\x1b]52") {
		t.Fatalf("OSC sequence leaked into rendered frame: %q", frame)
	}
	if !strings.Contains(frame, makePalette(true).red+"Action failed: boom") {
		t.Fatalf("expected error status rendered in red, got:\n%q", frame)
	}
	grid := simulateTerminalGrid(frame, 50, 34)
	if got := gridTextForTarget(grid, layout, tuiHitTarget{kind: hitAction, action: keyCancel}); got != "q quit" {
		t.Fatalf("footer hitbox drifted after evil status: got %q, want %q", got, "q quit")
	}

	// Stored account labels with newlines/OSC/CSI must be sanitized in both expanded and compact rows.
	evilSlots := mouseTestSlots(now)
	evilSlots[0].Record.Alias = "bad\x1b]52;c;ZXZpbA==\x07\nname"
	evilSlots[1].Record.Alias = "other\x1b[31m\nline"
	cFrame, cRows, cLayout := renderTUIFrameWithLayout(evilSlots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop watch",
		Persistent:  true,
	}, makePalette(true), now, 50, 12)
	if cRows != 12 {
		t.Fatalf("expected sanitized compact frame to stay 12 rows, got %d", cRows)
	}
	if strings.Contains(cFrame, "ZXZpbA==") || strings.Contains(cFrame, "\x1b]52") {
		t.Fatalf("OSC sequence from account alias leaked into frame: %q", cFrame)
	}
	cGrid := simulateTerminalGrid(cFrame, 50, 12)
	if got := gridTextForTarget(cGrid, cLayout, tuiHitTarget{kind: hitAction, action: keyCancel}); got != "q quit" {
		t.Fatalf("footer hitbox drifted after evil account alias: got %q, want %q", got, "q quit")
	}

	// classifyQuotaError must preserve valid UTF-8 when truncating multi-byte characters.
	longUTF8 := strings.Repeat("日本語エラー", 12)
	gotErr := classifyQuotaError(longUTF8, nil, now)
	if !utf8.ValidString(gotErr) {
		t.Fatalf("classifyQuotaError produced invalid UTF-8: %q", gotErr)
	}
	if visibleWidth(gotErr) > 44 {
		t.Fatalf("classifyQuotaError exceeded 44 display cells (%d): %q", visibleWidth(gotErr), gotErr)
	}
}
