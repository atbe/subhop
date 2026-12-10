package cli

import (
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// tuiSyncBegin and tuiSyncEnd bracket a redraw in DEC Mode 2026 synchronized output
	// so supporting terminals paint the entire frame atomically without tearing or blanking.
	tuiSyncBegin = "\x1b[?2026h"
	tuiSyncEnd   = "\x1b[?2026l"

	// tuiEnterAltScreenSeq enters alt screen and hides the cursor without mouse tracking.
	tuiEnterAltScreenSeq = "\x1b[?1049h\x1b[?25l"
	// tuiExitAltScreenSeq ends synchronized output, restores cursor visibility, and exits alt screen.
	tuiExitAltScreenSeq = "\x1b[?2026l\x1b[?25h\x1b[?1049l"
	// tuiEnterSeq enters alt screen, hides the cursor, and enables VT200 + SGR 1006 mouse tracking.
	tuiEnterSeq = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h"
	// tuiExitSeq ends synchronized output, disables SGR 1006 + VT200 mouse tracking, restores cursor, and exits alt screen.
	tuiExitSeq = "\x1b[?2026l\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l"

	// tuiEscFlushTimeout disambiguates a bare Escape keypress from an escape sequence split across reads.
	tuiEscFlushTimeout = 25 * time.Millisecond
	// tuiSeqFlushTimeout waits longer once a multi-byte escape or UTF-8 sequence has started so
	// high-latency SSH/mosh splits do not discard the prefix and leak trailing bytes as keypresses.
	tuiSeqFlushTimeout = 250 * time.Millisecond
	// tuiResizePollInterval is the fallback polling interval that detects terminal resizes
	// (such as mobile keyboard collapse or Windows console resize) even when SIGWINCH is absent.
	tuiResizePollInterval = 250 * time.Millisecond
)

// tuiLayoutRetryInterval is the backoff between retries when persisting the TUI layout
// fails due to transient lock contention while the TUI remains open.
var tuiLayoutRetryInterval = 2 * time.Second

// formatFlickerFreeFrame wraps frame in DEC Mode 2026 synchronized update markers and
// overwrites lines in-place from row 1 col 1 with per-line EL (\x1b[K).
// EL is skipped when a line's visible width is a non-zero multiple of termWidth so terminals
// in VT100 pending-wrap state never erase the final column. Trailing ED (\x1b[J) is only
// emitted when the frame is shorter than termHeight (or termHeight is unknown), and steps
// onto the next row first if the final line fills termWidth so the bottom-right cell stays intact.
func formatFlickerFreeFrame(frame string, termWidth, termHeight int) string {
	if termWidth < 1 {
		termWidth = 80
	}
	lines := strings.Split(frame, "\r\n")
	var sb strings.Builder
	sb.Grow(len(frame) + len(lines)*4 + 32)
	sb.WriteString(tuiSyncBegin)
	sb.WriteString("\x1b[H")
	lastExactWidth := false
	for i, line := range lines {
		if i > 0 {
			sb.WriteString("\r\n")
		}
		sb.WriteString(line)
		vw := visibleWidth(line)
		exactWidth := vw > 0 && vw%termWidth == 0
		if !exactWidth {
			sb.WriteString("\x1b[K")
		}
		if i == len(lines)-1 {
			lastExactWidth = exactWidth
		}
	}
	totalRows := physicalRows(lines, termWidth)
	if termHeight <= 0 || totalRows < termHeight {
		if lastExactWidth {
			sb.WriteString("\r\n\x1b[J")
		} else {
			sb.WriteString("\x1b[J")
		}
	}
	sb.WriteString(tuiSyncEnd)
	return sb.String()
}

func tuiMouseEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_NO_MOUSE"))) {
	case "1", "true", "yes", "on":
		return false
	default:
		return true
	}
}

func pendingFlushTimeout(pending []byte) time.Duration {
	if len(pending) == 1 && pending[0] == 0x1b {
		return tuiEscFlushTimeout
	}
	return tuiSeqFlushTimeout
}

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
	// Bit 7 (128) and above encode extended buttons (e.g. buttons 8-11 Back/Forward);
	// reject them so cb&3 never spoofs a primary left/middle/right click.
	if cb >= 128 {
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
	hitLayoutBadge
	hitFilterPill
	hitAccount
	hitScrollUp
	hitScrollDown
	hitAction
	hitClearFilter
	hitShowAll
	hitHelpAction
	hitHelpClose
)

func isReleaseActivatedTarget(kind tuiHitKind) bool {
	switch kind {
	case hitAction, hitHelpAction, hitHelpClose:
		return true
	default:
		return false
	}
}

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
	hitboxes        []tuiHitbox
	visibleAccounts int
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

// addRowRange registers full-width hitboxes across rowCount physical rows starting at 1-based startRow.
func (l *tuiLayout) addRowRange(startRow, rowCount, termWidth int, target tuiHitTarget) {
	if termWidth < 1 {
		termWidth = 80
	}
	l.addBoxRange(startRow, rowCount, 1, termWidth, target)
}

// addBoxRange registers 2D hitboxes spanning [colStart..colEnd] across rowCount physical rows starting at startRow.
func (l *tuiLayout) addBoxRange(startRow, rowCount, colStart, colEnd int, target tuiHitTarget) {
	if rowCount <= 0 || colStart < 1 || colEnd < colStart {
		return
	}
	for i := 0; i < rowCount; i++ {
		l.hitboxes = append(l.hitboxes, tuiHitbox{
			row:      startRow + i,
			colStart: colStart,
			colEnd:   colEnd,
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
	row       int // 1-based current physical row
	col       int // 0-based cells used on current row (0..termWidth)
	termWidth int
	layout    *tuiLayout
}

func newTUILineBuilder(startRow, termWidth int, layout *tuiLayout) *tuiLineBuilder {
	if termWidth < 1 {
		termWidth = 80
	}
	return &tuiLineBuilder{
		row:       startRow,
		termWidth: termWidth,
		layout:    layout,
	}
}

func (b *tuiLineBuilder) advance(s string, target *tuiHitTarget) {
	b.buf.WriteString(s)
	segRow := 0
	segStart := 0
	segEnd := 0
	flushSeg := func() {
		if target != nil && segStart > 0 && segEnd >= segStart {
			b.layout.hitboxes = append(b.layout.hitboxes, tuiHitbox{
				row:      segRow,
				colStart: segStart,
				colEnd:   segEnd,
				target:   *target,
			})
		}
		segRow = 0
		segStart = 0
		segEnd = 0
	}

	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) {
				ch := s[i]
				i++
				if ch >= '@' && ch <= '~' {
					break
				}
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		w := runeDisplayWidth(r)
		if w == 0 {
			continue
		}
		if w > b.termWidth {
			w = b.termWidth
		}
		if b.col+w > b.termWidth {
			flushSeg()
			b.row++
			b.col = 0
		}
		cellStart := b.col + 1
		cellEnd := b.col + w
		b.col += w
		if target != nil {
			if segStart == 0 {
				segRow = b.row
				segStart = cellStart
				segEnd = cellEnd
			} else if segRow == b.row && cellStart == segEnd+1 {
				segEnd = cellEnd
			} else {
				flushSeg()
				segRow = b.row
				segStart = cellStart
				segEnd = cellEnd
			}
		}
	}
	flushSeg()
}

func (b *tuiLineBuilder) write(s string) {
	b.advance(s, nil)
}

func (b *tuiLineBuilder) writeHit(s string, target tuiHitTarget) {
	b.advance(s, &target)
}

func (b *tuiLineBuilder) newline() {
	b.buf.WriteString("\r\n")
	b.row++
	b.col = 0
}

// writeToken writes sep+token on the current row if it fits, or breaks cleanly onto
// a new row before token (omitting sep) so tokens never split mid-word across lines.
func (b *tuiLineBuilder) writeToken(sep, token string) {
	b.writeTokenTarget(sep, token, nil)
}

// writeHitToken writes a clickable token with the same word-boundary wrapping as writeToken.
func (b *tuiLineBuilder) writeHitToken(sep, token string, target tuiHitTarget) {
	b.writeTokenTarget(sep, token, &target)
}

func (b *tuiLineBuilder) writeTokenTarget(sep, token string, target *tuiHitTarget) {
	if b.col > 0 {
		sepW := visibleWidth(sep)
		tokW := visibleWidth(token)
		if b.col+sepW+tokW > b.termWidth {
			b.newline()
		} else if sep != "" {
			b.advance(sep, nil)
		}
	}
	b.advance(token, target)
}

func (b *tuiLineBuilder) lines() []string {
	return strings.Split(b.buf.String(), "\r\n")
}
