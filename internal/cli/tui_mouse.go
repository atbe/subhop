package cli

import (
	"strings"
	"time"
)

const (
	// tuiEnterSeq enters alt screen, hides the cursor, and enables VT200 + SGR 1006 mouse tracking.
	tuiEnterSeq = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h"
	// tuiExitSeq disables SGR 1006 + VT200 mouse tracking, restores cursor visibility, and exits alt screen.
	tuiExitSeq = "\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l"

	// tuiEscFlushTimeout disambiguates a bare Escape keypress from an escape sequence split across reads.
	tuiEscFlushTimeout = 25 * time.Millisecond
)

type mouseAction int

const (
	mouseActionNone mouseAction = iota
	mousePress
	mouseRelease
	mouseWheelUp
	mouseWheelDown
)

type mouseEvent struct {
	action mouseAction
	button int // 0=left, 1=middle, 2=right
	col    int // 1-based terminal column
	row    int // 1-based terminal row
}

// decodeMouseCode interprets the xterm/VT200/SGR button bitmask cb at 1-based (col, row).
func decodeMouseCode(cb, col, row int, isRelease bool) (mouseEvent, bool) {
	if cb < 0 || col < 1 || row < 1 {
		return mouseEvent{}, false
	}
	// Bit 5 (32) indicates pointer motion/drag; ignore to avoid accidental activations.
	if cb&32 != 0 {
		return mouseEvent{}, false
	}
	// Bit 6 (64) encodes scroll wheel and extended buttons.
	if cb&64 != 0 {
		if isRelease {
			return mouseEvent{}, false
		}
		switch cb & 3 {
		case 0:
			return mouseEvent{action: mouseWheelUp, col: col, row: row}, true
		case 1:
			return mouseEvent{action: mouseWheelDown, col: col, row: row}, true
		default:
			return mouseEvent{}, false
		}
	}
	btn := cb & 3
	if isRelease || btn == 3 {
		return mouseEvent{action: mouseRelease, button: btn, col: col, row: row}, true
	}
	return mouseEvent{action: mousePress, button: btn, col: col, row: row}, true
}

// parseSGRMouse parses the body of an SGR 1006 mouse sequence (`Cb;Cx;Cy` with final 'M' or 'm').
func parseSGRMouse(params []byte, finalByte byte) (mouseEvent, bool) {
	if finalByte != 'M' && finalByte != 'm' {
		return mouseEvent{}, false
	}
	var vals [3]int
	part := 0
	hasDigit := false
	for _, b := range params {
		if b == ';' {
			if !hasDigit || part >= 2 {
				return mouseEvent{}, false
			}
			part++
			hasDigit = false
			continue
		}
		if b < '0' || b > '9' {
			return mouseEvent{}, false
		}
		// Guard against absurd values / integer overflow.
		if vals[part] > 1_000_000 {
			return mouseEvent{}, false
		}
		vals[part] = vals[part]*10 + int(b-'0')
		hasDigit = true
	}
	if part != 2 || !hasDigit {
		return mouseEvent{}, false
	}
	return decodeMouseCode(vals[0], vals[1], vals[2], finalByte == 'm')
}

// parseX10Mouse parses the 3 payload bytes of a legacy X10/VT200 mouse sequence (`\x1b[M<cb><cx><cy>`).
func parseX10Mouse(cbByte, cxByte, cyByte byte) (mouseEvent, bool) {
	cb := int(cbByte) - 32
	cx := int(cxByte) - 32
	cy := int(cyByte) - 32
	return decodeMouseCode(cb, cx, cy, false)
}

type tuiHitKind int

const (
	hitNone tuiHitKind = iota
	hitFilterTab
	hitSortBadge
	hitFilterPill
	hitAccount
	hitScrollUp
	hitScrollDown
	hitAction
)

type tuiHitTarget struct {
	kind   tuiHitKind
	index  int
	action keyKind
}

type tuiHitbox struct {
	row      int // 1-based physical terminal row
	colStart int // 1-based inclusive start column
	colEnd   int // 1-based inclusive end column
	target   tuiHitTarget
}

type tuiLayout struct {
	hitboxes []tuiHitbox
}

func (l tuiLayout) hitTest(col, row int) (tuiHitTarget, bool) {
	if col < 1 || row < 1 {
		return tuiHitTarget{}, false
	}
	for _, b := range l.hitboxes {
		if b.row == row && col >= b.colStart && col <= b.colEnd {
			return b.target, true
		}
	}
	return tuiHitTarget{}, false
}

// addWrappedSpan maps a 0-based visible column interval [startOff, endOff) within a logical
// line beginning at 1-based startRow into one or more physical screen hitboxes at termWidth.
func (l *tuiLayout) addWrappedSpan(startRow, termWidth, startOff, endOff int, target tuiHitTarget) {
	if endOff <= startOff {
		return
	}
	if termWidth < 1 {
		termWidth = 80
	}
	pos := startOff
	for pos < endOff {
		rowIdx := pos / termWidth
		colStart := (pos % termWidth) + 1
		nextBoundary := (rowIdx + 1) * termWidth
		segEnd := endOff
		if segEnd > nextBoundary {
			segEnd = nextBoundary
		}
		colEnd := colStart + (segEnd - pos) - 1
		l.hitboxes = append(l.hitboxes, tuiHitbox{
			row:      startRow + rowIdx,
			colStart: colStart,
			colEnd:   colEnd,
			target:   target,
		})
		pos = segEnd
	}
}

// addRowRange registers full-width hitboxes across rowCount physical rows starting at 1-based startRow.
func (l *tuiLayout) addRowRange(startRow, rowCount, termWidth int, target tuiHitTarget) {
	if rowCount <= 0 {
		return
	}
	if termWidth < 1 {
		termWidth = 80
	}
	for i := 0; i < rowCount; i++ {
		l.hitboxes = append(l.hitboxes, tuiHitbox{
			row:      startRow + i,
			colStart: 1,
			colEnd:   termWidth,
			target:   target,
		})
	}
}

// shiftUp adjusts hitbox rows when a frame taller than termHeight scrolls off the top of the screen.
func (l *tuiLayout) shiftUp(overflow int) {
	if overflow <= 0 || len(l.hitboxes) == 0 {
		return
	}
	kept := l.hitboxes[:0]
	for _, b := range l.hitboxes {
		b.row -= overflow
		if b.row >= 1 {
			kept = append(kept, b)
		}
	}
	l.hitboxes = kept
}

type tuiLineBuilder struct {
	buf       strings.Builder
	off       int
	startRow  int
	termWidth int
	layout    *tuiLayout
}

func newTUILineBuilder(startRow, termWidth int, layout *tuiLayout) *tuiLineBuilder {
	return &tuiLineBuilder{
		startRow:  startRow,
		termWidth: termWidth,
		layout:    layout,
	}
}

func (b *tuiLineBuilder) write(s string) {
	b.buf.WriteString(s)
	b.off += visibleWidth(s)
}

func (b *tuiLineBuilder) writeHit(s string, target tuiHitTarget) {
	start := b.off
	b.buf.WriteString(s)
	b.off += visibleWidth(s)
	b.layout.addWrappedSpan(b.startRow, b.termWidth, start, b.off, target)
}

func (b *tuiLineBuilder) string() string {
	return b.buf.String()
}
