package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

// ErrRawModeUnsupported is returned when stdin does not support raw terminal mode.
var ErrRawModeUnsupported = errors.New("terminal raw mode unsupported")

var enableRawMode = platformEnableRawMode

func platformEnableRawMode(in io.Reader) (func(), error) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, ErrRawModeUnsupported
	}
	return enableFileRawMode(f.Fd())
}

// PickOptions configures the interactive raw-mode account picker.
type PickOptions struct {
	Title         string
	InitialFilter string // "" (All), "claude", or "agy"
	Slots         []provider.Slot
	UseColor      bool
	Now           func() time.Time
	Refresh       func(ctx context.Context) ([]provider.Slot, error)
}

type tuiFilter struct {
	key   string
	label string
}

var defaultTUIFilters = []tuiFilter{
	{key: "", label: "All"},
	{key: "claude", label: "Claude"},
	{key: "agy", label: "Antigravity"},
}

type keyKind int

const (
	keyNone keyKind = iota
	keyUp
	keyDown
	keyEnter
	keyTab
	keyShiftTab
	keyRefresh
	keyCancel
	keyJump
)

type keyEvent struct {
	kind keyKind
	num  int
}

func parseKeyEvents(data []byte) []keyEvent {
	var events []keyEvent
	for i := 0; i < len(data); {
		b := data[i]
		if b == 0x1b {
			if i+2 < len(data) && (data[i+1] == '[' || data[i+1] == 'O') {
				switch data[i+2] {
				case 'A':
					events = append(events, keyEvent{kind: keyUp})
					i += 3
					continue
				case 'B':
					events = append(events, keyEvent{kind: keyDown})
					i += 3
					continue
				case 'C':
					events = append(events, keyEvent{kind: keyTab})
					i += 3
					continue
				case 'D', 'Z':
					events = append(events, keyEvent{kind: keyShiftTab})
					i += 3
					continue
				default:
					// Consume unknown CSI/SS3 escape sequence cleanly.
					i += 3
					continue
				}
			}
			events = append(events, keyEvent{kind: keyCancel})
			i++
			continue
		}
		switch {
		case b == 0x03 || b == 'q' || b == 'Q':
			events = append(events, keyEvent{kind: keyCancel})
		case b == '\r' || b == '\n':
			events = append(events, keyEvent{kind: keyEnter})
		case b == '\t':
			events = append(events, keyEvent{kind: keyTab})
		case b == 'k' || b == 'K':
			events = append(events, keyEvent{kind: keyUp})
		case b == 'j' || b == 'J':
			events = append(events, keyEvent{kind: keyDown})
		case b == 'r' || b == 'R':
			events = append(events, keyEvent{kind: keyRefresh})
		case b >= '1' && b <= '9':
			events = append(events, keyEvent{kind: keyJump, num: int(b - '0')})
		}
		i++
	}
	return events
}

func filterSlotsByProvider(slots []provider.Slot, provKey string) []provider.Slot {
	if provKey == "" {
		return slots
	}
	out := make([]provider.Slot, 0, len(slots))
	for _, s := range slots {
		if strings.EqualFold(s.Record.Provider, provKey) {
			out = append(out, s)
		}
	}
	return out
}

func renderTUIFrame(
	slots []provider.Slot,
	filters []tuiFilter,
	filterIdx int,
	cursor int,
	statusMsg string,
	p palette,
	now time.Time,
) (string, int) {
	visible := filterSlotsByProvider(slots, filters[filterIdx].key)
	var lines []string

	// Header with title, provider filter tabs, and account count.
	var tabParts []string
	for i, f := range filters {
		if i == filterIdx {
			if p.reset != "" {
				tabParts = append(tabParts, fmt.Sprintf("%s %s %s", p.inverse+p.bold, f.label, p.reset))
			} else {
				tabParts = append(tabParts, "["+f.label+"]")
			}
		} else {
			tabParts = append(tabParts, fmt.Sprintf("%s %s %s", p.dim, f.label, p.reset))
		}
	}
	acctWord := "accounts"
	if len(visible) == 1 {
		acctWord = "account"
	}
	header := fmt.Sprintf("%ssubhop%s  %s  %s(%d %s)%s",
		p.bold+p.cyan, p.reset,
		strings.Join(tabParts, " "),
		p.dim, len(visible), acctWord, p.reset,
	)
	lines = append(lines, header)
	lines = append(lines, fmt.Sprintf("%s%s%s", p.dim, strings.Repeat("─", 74), p.reset))

	if len(visible) == 0 {
		lines = append(lines, fmt.Sprintf("  %sNo accounts for %s (press Tab to switch filter)%s", p.dim, filters[filterIdx].label, p.reset))
	} else {
		for i, s := range visible {
			selected := i == cursor
			pointer := " "
			nameStyle := ""
			if selected {
				pointer = p.cyan + p.bold + "▸" + p.reset
				nameStyle = p.bold
			}
			provTag := RenderProviderTag(s.Record.Provider, p)
			// Pad provider column visually to 6 chars ("claude" = 6, "agy" = 3 + 3 spaces).
			provPad := ""
			if len(s.Record.Provider) < 6 {
				provPad = strings.Repeat(" ", 6-len(s.Record.Provider))
			}
			name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
			planBadge := RenderPlanBadge(s.Record.Plan, s.Record.AuthMethod, p)

			var badges []string
			if planBadge != "" {
				badges = append(badges, planBadge)
			}
			if s.Active {
				badges = append(badges, p.green+"● active"+p.reset)
			}
			if s.Record.Quarantined {
				badges = append(badges, p.red+"[quarantined]"+p.reset)
			}
			if s.Record.Disabled {
				badges = append(badges, p.dim+"[disabled]"+p.reset)
			}
			row := fmt.Sprintf("%s %s%d.%s %s%s  %s%s%s",
				pointer,
				p.dim, i+1, p.reset,
				provTag, provPad,
				nameStyle, name, p.reset,
			)
			if len(badges) > 0 {
				row += " " + strings.Join(badges, " ")
			}
			lines = append(lines, row)
			qLines := RenderQuotaLines(s.Record.Provider, s.Quota, p, now, "     ")
			lines = append(lines, qLines...)
			if i < len(visible)-1 {
				lines = append(lines, "")
			}
		}
	}

	lines = append(lines, fmt.Sprintf("%s%s%s", p.dim, strings.Repeat("─", 74), p.reset))
	if statusMsg != "" {
		lines = append(lines, fmt.Sprintf("%s%s%s", p.cyan, statusMsg, p.reset))
	}
	footer := fmt.Sprintf("%s↑/↓ (j/k) move · Enter switch · r refresh · Tab filter · 1-9 jump · q/Esc cancel%s", p.dim, p.reset)
	lines = append(lines, footer)

	return strings.Join(lines, "\r\n"), len(lines)
}

// PickAccountInteractive launches a raw-mode arrow-key TUI on capable terminals,
// restoring terminal state unconditionally on exit/signal, and falls back to the
// numbered prompt on non-TTY readers.
func PickAccountInteractive(ctx context.Context, in io.Reader, out io.Writer, opts PickOptions) (provider.Slot, error) {
	if len(opts.Slots) == 0 {
		return provider.Slot{}, errors.New("no accounts available to select")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	restoreRaw, err := enableRawMode(in)
	if err != nil {
		initial := filterSlotsByProvider(opts.Slots, strings.ToLower(strings.TrimSpace(opts.InitialFilter)))
		if len(initial) == 0 {
			initial = opts.Slots
		}
		return PickAccount(in, out, opts.Title, initial, opts.UseColor, nowFn().UTC())
	}

	var restoreOnce sync.Once
	restoreTerm := func() {
		restoreOnce.Do(func() {
			_, _ = fmt.Fprint(out, "\x1b[?25h")
			restoreRaw()
		})
	}
	defer restoreTerm()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneSig := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(doneSig)
	}()
	go func() {
		select {
		case <-sigCh:
			restoreTerm()
		case <-doneSig:
		}
	}()

	filters := defaultTUIFilters
	filterIdx := 0
	initProv := strings.ToLower(strings.TrimSpace(opts.InitialFilter))
	for i, f := range filters {
		if f.key == initProv {
			filterIdx = i
			break
		}
	}

	slots := append([]provider.Slot(nil), opts.Slots...)
	cursor := 0
	// Default cursor to the first active slot in the initial view if present.
	visible := filterSlotsByProvider(slots, filters[filterIdx].key)
	for i, s := range visible {
		if s.Active {
			cursor = i
			break
		}
	}

	pal := makePalette(opts.UseColor)
	_, _ = fmt.Fprint(out, "\x1b[?25l")

	lastLines := 0
	draw := func(statusMsg string) {
		if lastLines > 0 {
			if lastLines > 1 {
				_, _ = fmt.Fprintf(out, "\r\x1b[%dA\x1b[J", lastLines-1)
			} else {
				_, _ = fmt.Fprint(out, "\r\x1b[J")
			}
		}
		frame, lineCount := renderTUIFrame(slots, filters, filterIdx, cursor, statusMsg, pal, nowFn().UTC())
		_, _ = fmt.Fprint(out, frame)
		lastLines = lineCount
	}
	clearFrame := func() {
		if lastLines > 1 {
			_, _ = fmt.Fprintf(out, "\r\x1b[%dA\x1b[J", lastLines-1)
		} else if lastLines == 1 {
			_, _ = fmt.Fprint(out, "\r\x1b[J")
		}
		lastLines = 0
	}

	statusMsg := ""
	draw(statusMsg)

	buf := make([]byte, 32)
	for {
		select {
		case <-ctx.Done():
			clearFrame()
			return provider.Slot{}, errors.New("selection cancelled")
		default:
		}

		n, readErr := in.Read(buf)
		if readErr != nil {
			clearFrame()
			if errors.Is(readErr, io.EOF) {
				return provider.Slot{}, errors.New("selection cancelled")
			}
			return provider.Slot{}, fmt.Errorf("read input: %w", readErr)
		}
		if n == 0 {
			continue
		}

		events := parseKeyEvents(buf[:n])
		for _, ev := range events {
			visible = filterSlotsByProvider(slots, filters[filterIdx].key)
			switch ev.kind {
			case keyCancel:
				clearFrame()
				return provider.Slot{}, errors.New("selection cancelled")
			case keyUp:
				if len(visible) > 0 {
					cursor = (cursor - 1 + len(visible)) % len(visible)
				}
				statusMsg = ""
			case keyDown:
				if len(visible) > 0 {
					cursor = (cursor + 1) % len(visible)
				}
				statusMsg = ""
			case keyTab:
				filterIdx = (filterIdx + 1) % len(filters)
				cursor = 0
				statusMsg = ""
			case keyShiftTab:
				filterIdx = (filterIdx - 1 + len(filters)) % len(filters)
				cursor = 0
				statusMsg = ""
			case keyJump:
				if ev.num >= 1 && ev.num <= len(visible) {
					cursor = ev.num - 1
					statusMsg = ""
				}
			case keyRefresh:
				if opts.Refresh != nil {
					draw("Refreshing live quotas...")
					updated, rerr := opts.Refresh(ctx)
					if rerr != nil {
						statusMsg = "Refresh failed: " + ScrubError(rerr)
					} else {
						slots = updated
						visible = filterSlotsByProvider(slots, filters[filterIdx].key)
						if cursor >= len(visible) {
							cursor = 0
						}
						statusMsg = "Live quotas refreshed"
					}
				}
			case keyEnter:
				if len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
					picked := visible[cursor]
					clearFrame()
					return picked, nil
				}
			}
			draw(statusMsg)
		}
	}
}
