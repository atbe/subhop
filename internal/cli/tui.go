package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/atbe/subhop/internal/provider"
)

// ErrRawModeUnsupported is returned when stdin does not support raw terminal mode.
var ErrRawModeUnsupported = errors.New("terminal raw mode unsupported")

// ErrSelectionCancelled is returned when the user exits the picker without selecting an account.
var ErrSelectionCancelled = errors.New("selection cancelled")

var enableRawMode = platformEnableRawMode

func platformEnableRawMode(in io.Reader) (func(), error) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, ErrRawModeUnsupported
	}
	return enableFileRawMode(f.Fd())
}

// PickOptions configures the interactive raw-mode account picker and persistent watch dashboard.
type PickOptions struct {
	Title         string
	HeaderTitle   string // defaults to "subhop" ("subhop watch" in Persistent mode)
	InitialFilter string // "" (All), "claude", "agy", "codex", ...
	ProviderNames []string
	Slots         []provider.Slot
	UseColor      bool
	Now           func() time.Time
	// InitialFetch runs asynchronously right after the instant cached first frame renders.
	InitialFetch func(ctx context.Context) ([]provider.Slot, error)
	// Refresh runs on-demand when the user presses 'r' inside the TUI (honoring 429 backoff).
	Refresh func(ctx context.Context) ([]provider.Slot, error)
	// ProbePanes runs asynchronously in the background to show live rex/tmux pane badges.
	ProbePanes func(ctx context.Context) PaneSummary
	// ReloadPanes runs asynchronously when the user presses 'R' to reload idle/stalled panes inline.
	ReloadPanes func(ctx context.Context) (string, PaneSummary, error)

	// Persistent enables `subhop watch` dashboard mode (Enter/b act in-place, ticker refreshes on cache cadence).
	Persistent   bool
	TickInterval time.Duration
	AutoRefresh  func(ctx context.Context) ([]provider.Slot, bool, error)
	OnSwitch     func(ctx context.Context, slot provider.Slot) (string, []provider.Slot, error)
	OnBest       func(ctx context.Context, provName string) (string, []provider.Slot, error)
	// ResolveBest resolves the best account in picker mode when pressing 'b' so the picker selects & switches immediately.
	ResolveBest func(ctx context.Context, provName string, slots []provider.Slot) (provider.Slot, string, error)
	// OnAlias updates or clears an account's alias atomically in-place without leaving the TUI.
	OnAlias func(ctx context.Context, slot provider.Slot, newAlias string) (string, []provider.Slot, error)
	// OnToggleDisabled toggles Disabled on an account atomically in-place without leaving the TUI.
	OnToggleDisabled func(ctx context.Context, slot provider.Slot) (string, []provider.Slot, error)
}

type tuiFilter struct {
	key   string
	label string
}

var defaultTUIFilters = []tuiFilter{
	{key: "", label: "All"},
	{key: "claude", label: "Claude"},
	{key: "agy", label: "Antigravity"},
	{key: "codex", label: "Codex"},
}

func providerDisplayLabel(prov string) string {
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "claude":
		return "Claude"
	case "agy":
		return "Antigravity"
	case "codex":
		return "Codex"
	default:
		if prov == "" {
			return "All"
		}
		return strings.ToUpper(prov[:1]) + prov[1:]
	}
}

func buildTUIFilters(providerNames []string, slots []provider.Slot) []tuiFilter {
	filters := make([]tuiFilter, 0, len(defaultTUIFilters)+2)
	filters = append(filters, defaultTUIFilters...)
	seen := map[string]bool{
		"":       true,
		"claude": true,
		"agy":    true,
		"codex":  true,
	}
	add := func(name string) {
		k := strings.ToLower(strings.TrimSpace(name))
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		filters = append(filters, tuiFilter{key: k, label: providerDisplayLabel(k)})
	}
	for _, n := range providerNames {
		add(n)
	}
	for _, s := range slots {
		add(s.Record.Provider)
	}
	return filters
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
	keyReload
	keyBest
	keyFilter
	keySort
	keyAlias
	keyToggleDisabled
	keyBackspace
	keyRune
	keyEsc
	keyCancel
	keyJump
	keyMouse
)

type keyEvent struct {
	kind  keyKind
	num   int
	ch    rune
	mouse mouseEvent
}

type tuiInputMode int

const (
	tuiModeNormal tuiInputMode = iota
	tuiModeFilter
	tuiModeAlias
)

type tuiSortMode int

const (
	tuiSortDefault tuiSortMode = iota
	tuiSortHeadroom
	tuiSortReset
)

func (m tuiSortMode) String() string {
	switch m {
	case tuiSortHeadroom:
		return "headroom"
	case tuiSortReset:
		return "reset"
	default:
		return "default"
	}
}

func (m tuiSortMode) next() tuiSortMode {
	return (m + 1) % 3
}

func parseKeyEvents(data []byte) []keyEvent {
	var events []keyEvent
	for len(data) > 0 {
		ev, consumed := nextKeyEvent(data, false)
		if consumed <= 0 {
			break
		}
		if ev.kind != keyNone {
			events = append(events, ev)
		}
		data = data[consumed:]
	}
	return events
}

// nextKeyEvent consumes a single terminal key or mouse event from a complete byte slice.
// When textMode is true, printable characters emit keyRune and Backspace emits keyBackspace
// instead of invoking normal-mode shortcuts (q/j/k/r/b/s/a/d).
func nextKeyEvent(data []byte, textMode bool) (keyEvent, int) {
	ev, consumed, _ := parseNextInputEvent(data, textMode, true)
	return ev, consumed
}

// parseNextInputEvent consumes one terminal key or mouse event from data. When final is false
// and data ends mid-sequence (such as a bare Escape byte or a split SGR/X10 mouse sequence),
// it returns needMore=true with consumed=0 so the caller can wait briefly for remaining bytes.
func parseNextInputEvent(data []byte, textMode bool, final bool) (keyEvent, int, bool) {
	if len(data) == 0 {
		return keyEvent{}, 0, false
	}
	b := data[0]
	if b == 0x1b {
		if len(data) == 1 {
			if !final {
				return keyEvent{}, 0, true
			}
			return keyEvent{kind: keyEsc}, 1, false
		}
		if data[1] == '[' {
			if len(data) == 2 {
				if !final {
					return keyEvent{}, 0, true
				}
				return keyEvent{kind: keyNone}, 2, false
			}
			// Legacy X10/VT200 mouse report: ESC [ M <cb> <cx> <cy> (6 bytes).
			// Check before generic CSI parsing so 'M' does not terminate early and leak payload bytes.
			if data[2] == 'M' {
				if len(data) < 6 {
					if !final {
						return keyEvent{}, 0, true
					}
					return keyEvent{kind: keyNone}, len(data), false
				}
				if mev, ok := parseX10Mouse(data[3], data[4], data[5]); ok {
					return keyEvent{kind: keyMouse, mouse: mev}, 6, false
				}
				return keyEvent{kind: keyNone}, 6, false
			}

			// Parse full CSI sequence: ESC [ (0x30..0x3f)* (0x20..0x2f)* (0x40..0x7e)
			// so multi-byte sequences (PageUp \x1b[5~, Shift+Arrow \x1b[1;2A, SGR mouse)
			// never spill trailing digits into keyJump or text input.
			const maxCSILen = 64
			j := 2
			for j < len(data) && j < maxCSILen && data[j] >= 0x30 && data[j] <= 0x3f {
				j++
			}
			for j < len(data) && j < maxCSILen && data[j] >= 0x20 && data[j] <= 0x2f {
				j++
			}
			if j == len(data) {
				if !final && j < maxCSILen {
					return keyEvent{}, 0, true
				}
				return keyEvent{kind: keyNone}, j, false
			}
			if data[j] >= 0x40 && data[j] <= 0x7e {
				finalByte := data[j]
				if data[2] == '<' && (finalByte == 'M' || finalByte == 'm') {
					if mev, ok := parseSGRMouse(data[3:j], finalByte); ok {
						return keyEvent{kind: keyMouse, mouse: mev}, j + 1, false
					}
					return keyEvent{kind: keyNone}, j + 1, false
				}
				if j == 2 {
					switch finalByte {
					case 'A':
						return keyEvent{kind: keyUp}, j + 1, false
					case 'B':
						return keyEvent{kind: keyDown}, j + 1, false
					case 'C':
						return keyEvent{kind: keyTab}, j + 1, false
					case 'D', 'Z':
						return keyEvent{kind: keyShiftTab}, j + 1, false
					}
				}
				return keyEvent{kind: keyNone}, j + 1, false
			}
			return keyEvent{kind: keyNone}, j, false
		}
		if data[1] == 'O' {
			if len(data) < 3 {
				if !final {
					return keyEvent{}, 0, true
				}
				return keyEvent{kind: keyNone}, len(data), false
			}
			switch data[2] {
			case 'A':
				return keyEvent{kind: keyUp}, 3, false
			case 'B':
				return keyEvent{kind: keyDown}, 3, false
			case 'C':
				return keyEvent{kind: keyTab}, 3, false
			case 'D':
				return keyEvent{kind: keyShiftTab}, 3, false
			}
			return keyEvent{kind: keyNone}, 3, false
		}
		return keyEvent{kind: keyEsc}, 1, false
	}

	if b == 0x03 {
		return keyEvent{kind: keyCancel}, 1, false
	}
	if b == '\r' || b == '\n' {
		return keyEvent{kind: keyEnter}, 1, false
	}
	if b == '\t' {
		return keyEvent{kind: keyTab}, 1, false
	}
	if b == 0x7f || b == 0x08 {
		return keyEvent{kind: keyBackspace}, 1, false
	}

	if textMode {
		if !final && !utf8.FullRune(data) && len(data) < utf8.UTFMax {
			return keyEvent{}, 0, true
		}
		r, sz := utf8.DecodeRune(data)
		if r == utf8.RuneError && sz == 1 {
			return keyEvent{kind: keyNone}, 1, false
		}
		if unicode.IsPrint(r) {
			return keyEvent{kind: keyRune, ch: r}, sz, false
		}
		return keyEvent{kind: keyNone}, sz, false
	}

	switch {
	case b == 'q' || b == 'Q':
		return keyEvent{kind: keyCancel}, 1, false
	case b == 'k' || b == 'K':
		return keyEvent{kind: keyUp}, 1, false
	case b == 'j' || b == 'J':
		return keyEvent{kind: keyDown}, 1, false
	case b == 'r':
		return keyEvent{kind: keyRefresh}, 1, false
	case b == 'R':
		return keyEvent{kind: keyReload}, 1, false
	case b == 'b' || b == 'B':
		return keyEvent{kind: keyBest}, 1, false
	case b == '/':
		return keyEvent{kind: keyFilter}, 1, false
	case b == 's' || b == 'S':
		return keyEvent{kind: keySort}, 1, false
	case b == 'a' || b == 'A':
		return keyEvent{kind: keyAlias}, 1, false
	case b == 'd' || b == 'D':
		return keyEvent{kind: keyToggleDisabled}, 1, false
	case b >= '1' && b <= '9':
		return keyEvent{kind: keyJump, num: int(b - '0')}, 1, false
	}
	return keyEvent{kind: keyNone}, 1, false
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

func fuzzySubsequence(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	hRunes := []rune(strings.ToLower(haystack))
	for _, tok := range strings.Fields(strings.ToLower(needle)) {
		nRunes := []rune(tok)
		ni := 0
		for _, hr := range hRunes {
			if hr == nRunes[ni] {
				ni++
				if ni == len(nRunes) {
					break
				}
			}
		}
		if ni < len(nRunes) {
			return false
		}
	}
	return true
}

func fuzzyMatchSlot(s provider.Slot, query string) bool {
	q := strings.TrimSpace(query)
	if q == "" {
		return true
	}
	haystack := strings.Join([]string{
		s.Record.Provider,
		providerDisplayLabel(s.Record.Provider),
		s.Record.Alias,
		s.Record.Email,
		s.Record.Plan,
		s.Record.ID,
	}, " ")
	return fuzzySubsequence(haystack, q)
}

func slotRemainingPct(s provider.Slot) (float64, bool) {
	if s.Quota == nil {
		return 0, false
	}
	if s.Quota.BindingRemPct != nil {
		return *s.Quota.BindingRemPct, true
	}
	if len(s.Quota.Buckets) > 0 {
		if rem, _ := provider.ComputeBinding(s.Quota.Buckets); rem != nil {
			return *rem, true
		}
	}
	return 0, false
}

func slotEarliestReset(s provider.Slot) (time.Time, bool) {
	if s.Quota == nil || len(s.Quota.Buckets) == 0 {
		return time.Time{}, false
	}
	var earliest time.Time
	found := false
	for _, b := range s.Quota.Buckets {
		if b.ResetsAt == nil || b.ResetsAt.IsZero() {
			continue
		}
		t := b.ResetsAt.UTC()
		if !found || t.Before(earliest) {
			earliest = t
			found = true
		}
	}
	return earliest, found
}

func visibleTUISlots(slots []provider.Slot, provKey, filterQuery string, sortMode tuiSortMode) []provider.Slot {
	byProv := filterSlotsByProvider(slots, provKey)
	out := make([]provider.Slot, 0, len(byProv))
	for _, s := range byProv {
		if fuzzyMatchSlot(s, filterQuery) {
			out = append(out, s)
		}
	}
	switch sortMode {
	case tuiSortHeadroom:
		sort.SliceStable(out, func(i, j int) bool {
			ri, oki := slotRemainingPct(out[i])
			rj, okj := slotRemainingPct(out[j])
			if oki != okj {
				return oki
			}
			if oki && ri != rj {
				return ri > rj
			}
			if out[i].Record.Provider != out[j].Record.Provider {
				return out[i].Record.Provider < out[j].Record.Provider
			}
			return out[i].Record.ID < out[j].Record.ID
		})
	case tuiSortReset:
		sort.SliceStable(out, func(i, j int) bool {
			ti, oki := slotEarliestReset(out[i])
			tj, okj := slotEarliestReset(out[j])
			if oki != okj {
				return oki
			}
			if oki && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			ri, rOki := slotRemainingPct(out[i])
			rj, rOkj := slotRemainingPct(out[j])
			if rOki != rOkj {
				return rOki
			}
			if rOki && ri != rj {
				return ri > rj
			}
			if out[i].Record.Provider != out[j].Record.Provider {
				return out[i].Record.Provider < out[j].Record.Provider
			}
			return out[i].Record.ID < out[j].Record.ID
		})
	}
	return out
}

func findSlotIndex(slots []provider.Slot, prov, id string) int {
	for i, s := range slots {
		if s.Record.Provider == prov && s.Record.ID == id {
			return i
		}
	}
	return -1
}

type tuiFrameMeta struct {
	HeaderTitle       string
	PaneSummary       PaneSummary
	Persistent        bool
	HasReload         bool
	HasBest           bool
	HasAlias          bool
	HasToggleDisabled bool
	FilterQuery       string
	FilterActive      bool
	SortMode          tuiSortMode
	AliasPrompt       string
}

func renderTUIFrame(
	slots []provider.Slot,
	filters []tuiFilter,
	filterIdx int,
	cursor int,
	statusMsg string,
	meta tuiFrameMeta,
	p palette,
	now time.Time,
	termWidth int,
	termHeight int,
) (string, int) {
	frame, rows, _ := renderTUIFrameWithLayout(slots, filters, filterIdx, cursor, statusMsg, meta, p, now, termWidth, termHeight)
	return frame, rows
}

func renderTUIFrameWithLayout(
	slots []provider.Slot,
	filters []tuiFilter,
	filterIdx int,
	cursor int,
	statusMsg string,
	meta tuiFrameMeta,
	p palette,
	now time.Time,
	termWidth int,
	termHeight int,
) (string, int, tuiLayout) {
	effectiveWidth := termWidth
	if effectiveWidth < 1 {
		effectiveWidth = 80
	}
	visible := visibleTUISlots(slots, filters[filterIdx].key, meta.FilterQuery, meta.SortMode)
	ruleWidth := effectiveWidth
	if ruleWidth > 78 {
		ruleWidth = 78
	}
	rule := fmt.Sprintf("%s%s%s", p.dim, strings.Repeat("─", ruleWidth), p.reset)

	title := strings.TrimSpace(meta.HeaderTitle)
	if title == "" {
		if meta.Persistent {
			title = "subhop watch"
		} else {
			title = "subhop"
		}
	}

	var layout tuiLayout
	hb := newTUILineBuilder(1, effectiveWidth, &layout)
	hb.write(fmt.Sprintf("%s%s%s", p.bold+p.cyan, title, p.reset))
	for i, f := range filters {
		sep := " "
		if i == 0 {
			sep = "  "
		}
		var tabStr string
		if i == filterIdx {
			if p.reset != "" {
				tabStr = fmt.Sprintf("%s %s %s", p.inverse+p.bold, f.label, p.reset)
			} else {
				tabStr = "[" + f.label + "]"
			}
		} else {
			tabStr = fmt.Sprintf("%s %s %s", p.dim, f.label, p.reset)
		}
		hb.writeHitToken(sep, tabStr, tuiHitTarget{kind: hitFilterTab, index: i})
	}
	acctWord := "accounts"
	if len(visible) == 1 {
		acctWord = "account"
	}
	hb.writeToken("  ", fmt.Sprintf("%s(%d %s)%s", p.dim, len(visible), acctWord, p.reset))
	sortStyle := p.dim
	if meta.SortMode != tuiSortDefault {
		sortStyle = p.cyan
	}
	hb.writeHitToken(" ", fmt.Sprintf("%s[sort:%s]%s", sortStyle, meta.SortMode.String(), p.reset), tuiHitTarget{kind: hitSortBadge})
	if meta.FilterActive {
		hb.writeHitToken(" ", fmt.Sprintf("%s[/%s_]%s", p.cyan+p.bold, meta.FilterQuery, p.reset), tuiHitTarget{kind: hitFilterPill})
	} else if meta.FilterQuery != "" {
		hb.writeHitToken(" ", fmt.Sprintf("%s[filter:%s]%s", p.cyan, meta.FilterQuery, p.reset), tuiHitTarget{kind: hitFilterPill})
	}
	headerLines := append(hb.lines(), rule)

	var footerPrefixLines []string
	footerPrefixLines = append(footerPrefixLines, rule)
	if badge := FormatPaneBadge(meta.PaneSummary, p); badge != "" {
		muxTag := ""
		if meta.PaneSummary.MuxName != "" {
			muxTag = fmt.Sprintf("%s[%s]%s ", p.dim, meta.PaneSummary.MuxName, p.reset)
		}
		footerPrefixLines = append(footerPrefixLines, fmt.Sprintf("%ssessions:%s %s%s", p.dim, p.reset, muxTag, badge))
	}
	if meta.AliasPrompt != "" {
		footerPrefixLines = append(footerPrefixLines, fmt.Sprintf("%s%s%s", p.cyan+p.bold, meta.AliasPrompt, p.reset))
	} else if statusMsg != "" {
		footerPrefixLines = append(footerPrefixLines, fmt.Sprintf("%s%s%s", p.cyan, statusMsg, p.reset))
	}

	// Build footer hints into a relative layout (startRow=0) so we know total chromeRows now
	// and can offset the hint hitboxes once bodyLines determine the final footer start row.
	var footerHintLayout tuiLayout
	fb := newTUILineBuilder(0, effectiveWidth, &footerHintLayout)
	fb.write(p.dim)
	switch {
	case meta.AliasPrompt != "":
		fb.write("Type alias (empty clears)")
		fb.writeHitToken(" · ", "Enter save", tuiHitTarget{kind: hitAction, action: keyEnter})
		fb.writeHitToken(" · ", "Backspace edit", tuiHitTarget{kind: hitAction, action: keyBackspace})
		fb.writeHitToken(" · ", "Esc cancel", tuiHitTarget{kind: hitAction, action: keyEsc})
	case meta.FilterActive:
		fb.write("Type to filter")
		if effectiveWidth >= 66 {
			fb.write(" (email/alias/provider/plan)")
		}
		if fb.col > 0 && fb.col+visibleWidth(" · ")+visibleWidth("↑/↓ move") > fb.termWidth {
			fb.newline()
		} else {
			fb.write(" · ")
		}
		fb.writeHit("↑", tuiHitTarget{kind: hitAction, action: keyUp})
		fb.write("/")
		fb.writeHit("↓", tuiHitTarget{kind: hitAction, action: keyDown})
		fb.write(" move")
		fb.writeHitToken(" · ", "Enter select", tuiHitTarget{kind: hitAction, action: keyEnter})
		fb.writeHitToken(" · ", "Backspace edit", tuiHitTarget{kind: hitAction, action: keyBackspace})
		fb.writeHitToken(" · ", "Esc clear", tuiHitTarget{kind: hitAction, action: keyEsc})
	case meta.Persistent:
		fb.writeHit("↑", tuiHitTarget{kind: hitAction, action: keyUp})
		fb.write("/")
		fb.writeHit("↓", tuiHitTarget{kind: hitAction, action: keyDown})
		fb.write(" move")
		fb.writeHitToken(" · ", "Enter switch", tuiHitTarget{kind: hitAction, action: keyEnter})
		fb.writeHitToken(" · ", "b best", tuiHitTarget{kind: hitAction, action: keyBest})
		fb.writeHitToken(" · ", "/ filter", tuiHitTarget{kind: hitAction, action: keyFilter})
		fb.writeHitToken(" · ", "s sort", tuiHitTarget{kind: hitAction, action: keySort})
		fb.writeHitToken(" · ", "a alias", tuiHitTarget{kind: hitAction, action: keyAlias})
		fb.writeHitToken(" · ", "d disable", tuiHitTarget{kind: hitAction, action: keyToggleDisabled})
		fb.writeHitToken(" · ", "r refresh", tuiHitTarget{kind: hitAction, action: keyRefresh})
		fb.writeHitToken(" · ", "R reload", tuiHitTarget{kind: hitAction, action: keyReload})
		fb.writeHitToken(" · ", "Tab", tuiHitTarget{kind: hitAction, action: keyTab})
		fb.writeHitToken(" · ", "q/Esc quit", tuiHitTarget{kind: hitAction, action: keyCancel})
	default:
		fb.writeHit("↑", tuiHitTarget{kind: hitAction, action: keyUp})
		fb.write("/")
		fb.writeHit("↓", tuiHitTarget{kind: hitAction, action: keyDown})
		fb.write(" move")
		fb.writeHitToken(" · ", "Enter switch", tuiHitTarget{kind: hitAction, action: keyEnter})
		if meta.HasBest {
			fb.writeHitToken(" · ", "b best", tuiHitTarget{kind: hitAction, action: keyBest})
		}
		fb.writeHitToken(" · ", "/ filter", tuiHitTarget{kind: hitAction, action: keyFilter})
		fb.writeHitToken(" · ", "s sort", tuiHitTarget{kind: hitAction, action: keySort})
		if meta.HasAlias {
			fb.writeHitToken(" · ", "a alias", tuiHitTarget{kind: hitAction, action: keyAlias})
		}
		if meta.HasToggleDisabled {
			fb.writeHitToken(" · ", "d disable", tuiHitTarget{kind: hitAction, action: keyToggleDisabled})
		}
		fb.writeHitToken(" · ", "r refresh", tuiHitTarget{kind: hitAction, action: keyRefresh})
		if meta.HasReload {
			fb.writeHitToken(" · ", "R reload", tuiHitTarget{kind: hitAction, action: keyReload})
		}
		fb.writeHitToken(" · ", "Tab", tuiHitTarget{kind: hitAction, action: keyTab})
		fb.writeToken(" · ", "1-9")
		fb.writeHitToken(" · ", "q/Esc cancel", tuiHitTarget{kind: hitAction, action: keyCancel})
	}
	fb.write(p.reset)
	footerLines := append(append([]string(nil), footerPrefixLines...), fb.lines()...)

	// Build each account block so we can window cleanly around cursor when terminal height is tight.
	narrow := effectiveWidth < 66
	blocks := make([][]string, len(visible))
	for i, s := range visible {
		selected := i == cursor
		pointer := " "
		nameStyle := p.dim
		if s.Active && !s.Record.Disabled {
			nameStyle = ""
		}
		if selected {
			pointer = p.cyan + p.bold + "▸" + p.reset
			if s.Record.Disabled {
				nameStyle = p.dim + p.bold
			} else {
				nameStyle = p.bold
			}
		}
		provTag := RenderProviderTag(s.Record.Provider, p)
		if s.Record.Disabled && p.dim != "" {
			provTag = p.dim + "[" + s.Record.Provider + "]" + p.reset
		}
		provPad := ""
		provGap := "  "
		if effectiveWidth < 58 {
			provGap = " "
		} else if len(s.Record.Provider) < 6 {
			provPad = strings.Repeat(" ", 6-len(s.Record.Provider))
		}
		name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
		planBadge := RenderPlanBadge(s.Record.Plan, s.Record.AuthMethod, p)

		var badges []string
		if planBadge != "" {
			badges = append(badges, planBadge)
		}
		if s.Record.Priority > 0 {
			badges = append(badges, fmt.Sprintf("%s[p%d]%s", p.cyan, s.Record.Priority, p.reset))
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
		prefix := fmt.Sprintf("%s %s%d.%s %s%s%s",
			pointer,
			p.dim, i+1, p.reset,
			provTag, provPad, provGap,
		)
		badgeSuffix := ""
		if len(badges) > 0 {
			badgeSuffix = " " + strings.Join(badges, " ")
		}
		if narrow {
			availName := effectiveWidth - visibleWidth(prefix) - visibleWidth(badgeSuffix)
			if availName >= 8 && visibleWidth(name) > availName {
				if s.Record.Alias != "" && visibleWidth(s.Record.Alias) <= availName {
					name = s.Record.Alias
				} else {
					name = truncateDisplayWidth(name, availName)
				}
			}
		}
		row := fmt.Sprintf("%s%s%s%s%s", prefix, nameStyle, name, p.reset, badgeSuffix)
		blk := make([]string, 0, 5)
		blk = append(blk, row)
		qPal := p
		if s.Record.Disabled && p.dim != "" {
			qPal.green = p.dim
			qPal.amber = p.dim
			qPal.red = p.dim
			qPal.cyan = p.dim
			qPal.blue = p.dim
			qPal.bold = p.dim
		}
		blk = append(blk, RenderQuotaLinesForWidth(s.Record.Provider, s.Quota, qPal, now, "     ", effectiveWidth)...)
		blocks[i] = blk
	}

	curRow := 1 + physicalRows(headerLines, effectiveWidth)
	var bodyLines []string
	if len(blocks) == 0 {
		var emptyLine string
		if meta.FilterQuery != "" {
			emptyLine = fmt.Sprintf("  %sNo accounts matching %q (press Esc to clear filter)%s", p.dim, meta.FilterQuery, p.reset)
		} else {
			emptyLine = fmt.Sprintf("  %sNo accounts for %s (press Tab to switch filter)%s", p.dim, filters[filterIdx].label, p.reset)
		}
		bodyLines = append(bodyLines, emptyLine)
		curRow += physicalRows([]string{emptyLine}, effectiveWidth)
	} else {
		startIdx, endIdx := 0, len(blocks)
		if termHeight > 0 {
			chromeRows := physicalRows(headerLines, effectiveWidth) + physicalRows(footerLines, effectiveWidth)
			budget := termHeight - chromeRows
			if budget < 4 {
				budget = 4
			}
			totalBodyRows := 0
			for i, b := range blocks {
				totalBodyRows += physicalRows(b, effectiveWidth)
				if i < len(blocks)-1 {
					totalBodyRows++
				}
			}
			if totalBodyRows > budget {
				// Window around cursor, reserving up to 2 rows for top/bottom scroll hints.
				winBudget := budget - 2
				if winBudget < 2 {
					winBudget = budget
				}
				cur := cursor
				if cur < 0 || cur >= len(blocks) {
					cur = 0
				}
				startIdx, endIdx = cur, cur+1
				used := physicalRows(blocks[cur], effectiveWidth)
				for {
					expanded := false
					if endIdx < len(blocks) {
						cost := physicalRows(blocks[endIdx], effectiveWidth) + 1
						if used+cost <= winBudget {
							used += cost
							endIdx++
							expanded = true
						}
					}
					if startIdx > 0 {
						cost := physicalRows(blocks[startIdx-1], effectiveWidth) + 1
						if used+cost <= winBudget {
							used += cost
							startIdx--
							expanded = true
						}
					}
					if !expanded {
						break
					}
				}
			}
		}
		if startIdx > 0 {
			upLine := fmt.Sprintf("  %s↑ %d more above%s", p.dim, startIdx, p.reset)
			upRows := physicalRows([]string{upLine}, effectiveWidth)
			layout.addRowRange(curRow, upRows, effectiveWidth, tuiHitTarget{kind: hitScrollUp, index: startIdx - 1})
			bodyLines = append(bodyLines, upLine)
			curRow += upRows
		}
		for i := startIdx; i < endIdx; i++ {
			blkRows := physicalRows(blocks[i], effectiveWidth)
			layout.addRowRange(curRow, blkRows, effectiveWidth, tuiHitTarget{kind: hitAccount, index: i})
			bodyLines = append(bodyLines, blocks[i]...)
			curRow += blkRows
			if i < endIdx-1 {
				bodyLines = append(bodyLines, "")
				curRow++
			}
		}
		if endIdx < len(blocks) {
			downLine := fmt.Sprintf("  %s↓ %d more below%s", p.dim, len(blocks)-endIdx, p.reset)
			downRows := physicalRows([]string{downLine}, effectiveWidth)
			layout.addRowRange(curRow, downRows, effectiveWidth, tuiHitTarget{kind: hitScrollDown, index: endIdx})
			bodyLines = append(bodyLines, downLine)
			curRow += downRows
		}
	}

	// Fill the full terminal height when known so the footer stays pinned at the bottom
	// (especially noticeable after collapsing a mobile keyboard or expanding the terminal window).
	if termHeight > 0 {
		usedRows := (curRow - 1) + physicalRows(footerLines, effectiveWidth)
		if pad := termHeight - usedRows; pad > 0 {
			for i := 0; i < pad; i++ {
				bodyLines = append(bodyLines, "")
			}
			curRow += pad
		}
	}

	hintStartRow := curRow + physicalRows(footerPrefixLines, effectiveWidth)
	for _, b := range footerHintLayout.hitboxes {
		b.row += hintStartRow
		layout.hitboxes = append(layout.hitboxes, b)
	}

	lines := make([]string, 0, len(headerLines)+len(bodyLines)+len(footerLines))
	lines = append(lines, headerLines...)
	lines = append(lines, bodyLines...)
	lines = append(lines, footerLines...)
	totalRows := physicalRows(lines, effectiveWidth)
	if termHeight > 0 && totalRows > termHeight {
		layout.shiftUp(totalRows - termHeight)
	}
	return strings.Join(lines, "\r\n"), totalRows, layout
}

func markMissingSlotsLoading(slots []provider.Slot) []provider.Slot {
	out := make([]provider.Slot, len(slots))
	copy(out, slots)
	for i := range out {
		if out[i].Quota == nil {
			out[i].Quota = &provider.QuotaSnapshot{
				Provider:  out[i].Record.Provider,
				AccountID: out[i].Record.ID,
				Source:    "loading",
			}
		}
	}
	return out
}

// RunWatchTUI runs the persistent alt-screen watch dashboard until the user quits (q/Esc/Ctrl+C).
func RunWatchTUI(ctx context.Context, in io.Reader, out io.Writer, opts PickOptions) error {
	opts.Persistent = true
	if opts.HeaderTitle == "" {
		opts.HeaderTitle = "subhop watch"
	}
	_, err := PickAccountInteractive(ctx, in, out, opts)
	if errors.Is(err, ErrSelectionCancelled) {
		return nil
	}
	return err
}

// PickAccountInteractive launches a raw-mode arrow-key TUI on capable terminals,
// restoring terminal state unconditionally on exit/signal, and falls back to the
// numbered prompt on non-TTY readers (except Persistent watch mode, which returns ErrRawModeUnsupported).
func PickAccountInteractive(ctx context.Context, in io.Reader, out io.Writer, opts PickOptions) (provider.Slot, error) {
	if len(opts.Slots) == 0 && !opts.Persistent {
		return provider.Slot{}, errors.New("no accounts available to select")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	restoreRaw, err := enableRawMode(in)
	if err != nil {
		if opts.Persistent {
			return provider.Slot{}, err
		}
		slots := opts.Slots
		if opts.InitialFetch != nil {
			if fetched, ferr := opts.InitialFetch(ctx); ferr == nil && len(fetched) > 0 {
				slots = fetched
			}
		}
		initial := filterSlotsByProvider(slots, strings.ToLower(strings.TrimSpace(opts.InitialFilter)))
		if len(initial) == 0 {
			initial = slots
		}
		return PickAccount(in, out, opts.Title, initial, opts.UseColor, nowFn().UTC())
	}

	enterSeq, exitSeq := tuiEnterSeq, tuiExitSeq
	if !tuiMouseEnabled() {
		enterSeq, exitSeq = tuiEnterAltScreenSeq, tuiExitAltScreenSeq
	}

	var restoreOnce sync.Once
	restoreTerm := func() {
		restoreOnce.Do(func() {
			_, _ = fmt.Fprint(out, exitSeq)
			restoreRaw()
		})
	}
	defer restoreTerm()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	resizeCh := make(chan os.Signal, 1)
	notifyResize(resizeCh)
	defer signal.Stop(resizeCh)

	filters := buildTUIFilters(opts.ProviderNames, opts.Slots)
	filterIdx := 0
	initProv := strings.ToLower(strings.TrimSpace(opts.InitialFilter))
	for i, f := range filters {
		if f.key == initProv {
			filterIdx = i
			break
		}
	}

	slots := append([]provider.Slot(nil), opts.Slots...)
	statusMsg := ""
	if opts.InitialFetch != nil {
		slots = markMissingSlotsLoading(slots)
		statusMsg = "Loading live quotas..."
	}

	cursor := 0
	filterQuery := ""
	sortMode := tuiSortDefault
	inputMode := tuiModeNormal
	aliasInput := ""
	var aliasTarget provider.Slot

	visible := visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode)
	for i, s := range visible {
		if s.Active {
			cursor = i
			break
		}
	}

	pal := makePalette(opts.UseColor)
	var (
		drawMu      sync.Mutex
		closed      bool
		paneSummary PaneSummary
		lastLayout  tuiLayout
		lastTermW   int
		lastTermH   int
	)

	syncCursorLocked := func(selectedProv, selectedID string) {
		vis := visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode)
		if selectedID != "" {
			if idx := findSlotIndex(vis, selectedProv, selectedID); idx >= 0 {
				cursor = idx
				return
			}
		}
		if cursor >= len(vis) {
			if len(vis) > 0 {
				cursor = len(vis) - 1
			} else {
				cursor = 0
			}
		}
	}

	drawLocked := func(msg string) {
		if closed {
			return
		}
		var sb strings.Builder
		sb.WriteString("\x1b[H\x1b[J")
		tw, th := terminalSize(out, in)
		lastTermW, lastTermH = tw, th
		aliasPrompt := ""
		if inputMode == tuiModeAlias {
			targetLabel := accountDisplayName(aliasTarget.Record.Alias, aliasTarget.Record.Email, aliasTarget.Record.ID)
			aliasPrompt = fmt.Sprintf("Alias for %s/%s: %s_", aliasTarget.Record.Provider, targetLabel, aliasInput)
		}
		meta := tuiFrameMeta{
			HeaderTitle:       opts.HeaderTitle,
			PaneSummary:       paneSummary,
			Persistent:        opts.Persistent,
			HasReload:         opts.ReloadPanes != nil,
			HasBest:           opts.OnBest != nil || opts.ResolveBest != nil,
			HasAlias:          opts.OnAlias != nil,
			HasToggleDisabled: opts.OnToggleDisabled != nil,
			FilterQuery:       filterQuery,
			FilterActive:      inputMode == tuiModeFilter,
			SortMode:          sortMode,
			AliasPrompt:       aliasPrompt,
		}
		frame, _, layout := renderTUIFrameWithLayout(slots, filters, filterIdx, cursor, msg, meta, pal, nowFn().UTC(), tw, th)
		lastLayout = layout
		sb.WriteString(frame)
		_, _ = io.WriteString(out, sb.String())
	}
	clearAndCloseLocked := func() {
		if closed {
			return
		}
		closed = true
	}

	_, _ = fmt.Fprint(out, enterSeq)
	func() {
		drawMu.Lock()
		defer drawMu.Unlock()
		drawLocked(statusMsg)
	}()

	bgCtx, bgCancel := context.WithCancel(ctx)
	var (
		bgWG          sync.WaitGroup
		fetchGen      uint64
		fetchCancel   context.CancelFunc
		fetchInFlight bool
		actionBusy    bool
	)
	cancelActiveFetchLocked := func() {
		if fetchCancel != nil {
			fetchCancel()
			fetchCancel = nil
		}
		fetchInFlight = false
	}
	startFetchLocked := func(fn func(context.Context) ([]provider.Slot, error), loadingMsg, doneMsg, failPrefix string) {
		cancelActiveFetchLocked()
		fetchGen++
		gen := fetchGen
		fctx, fcancel := context.WithCancel(bgCtx)
		fetchCancel = fcancel
		fetchInFlight = true
		if loadingMsg != "" {
			statusMsg = loadingMsg
			drawLocked(statusMsg)
		}
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			defer fcancel()
			updated, ferr := fn(fctx)
			drawMu.Lock()
			defer drawMu.Unlock()
			if closed || gen != fetchGen {
				return
			}
			fetchInFlight = false
			if ferr != nil {
				statusMsg = failPrefix + ScrubError(ferr)
			} else {
				if len(updated) > 0 {
					var selProv, selID string
					if curVis := visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode); cursor >= 0 && cursor < len(curVis) {
						selProv = curVis[cursor].Record.Provider
						selID = curVis[cursor].Record.ID
					}
					slots = updated
					syncCursorLocked(selProv, selID)
				}
				statusMsg = doneMsg
			}
			drawLocked(statusMsg)
		}()
	}

	startPaneProbe := func() {
		if opts.ProbePanes == nil {
			return
		}
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			sum := opts.ProbePanes(bgCtx)
			drawMu.Lock()
			defer drawMu.Unlock()
			if closed {
				return
			}
			if sum != paneSummary {
				paneSummary = sum
				drawLocked(statusMsg)
			}
		}()
	}

	startActionLocked := func(loadingMsg string, fn func(context.Context) (string, []provider.Slot, *PaneSummary, error)) {
		if actionBusy {
			return
		}
		actionBusy = true
		statusMsg = loadingMsg
		drawLocked(statusMsg)
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			msg, updatedSlots, updatedPanes, aerr := fn(bgCtx)
			drawMu.Lock()
			defer drawMu.Unlock()
			actionBusy = false
			if closed {
				return
			}
			if len(updatedSlots) > 0 {
				var selProv, selID string
				if curVis := visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode); cursor >= 0 && cursor < len(curVis) {
					selProv = curVis[cursor].Record.Provider
					selID = curVis[cursor].Record.ID
				}
				slots = updatedSlots
				syncCursorLocked(selProv, selID)
			}
			if updatedPanes != nil {
				paneSummary = *updatedPanes
			}
			if aerr != nil {
				statusMsg = "Action failed: " + ScrubError(aerr)
			} else if msg != "" {
				statusMsg = msg
			}
			drawLocked(statusMsg)
		}()
	}

	defer func() {
		bgCancel()
		bgWG.Wait()
	}()

	if opts.InitialFetch != nil {
		drawMu.Lock()
		startFetchLocked(opts.InitialFetch, "Loading live quotas...", "", "Quota fetch failed: ")
		drawMu.Unlock()
	}
	startPaneProbe()

	// Fallback terminal size watcher: detects resizes (e.g. mobile keyboard collapse, Windows
	// console resize, or muxes that update TIOCGWINSZ without forwarding SIGWINCH) and redraws
	// automatically to fill the new viewport.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(tuiResizePollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				tw, th := terminalSize(out, in)
				drawMu.Lock()
				if closed {
					drawMu.Unlock()
					return
				}
				if tw != lastTermW || th != lastTermH {
					drawLocked(statusMsg)
				}
				drawMu.Unlock()
			}
		}
	}()

	// Persistent watch mode: periodic ticker updates countdowns and checks UsageCache cadence
	// without ever busting freshness floors or active 429 backoffs.
	if opts.Persistent {
		tickInterval := opts.TickInterval
		if tickInterval <= 0 {
			tickInterval = 5 * time.Second
		}
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-ticker.C:
					var (
						updated  []provider.Slot
						didFetch bool
						aerr     error
					)
					if opts.AutoRefresh != nil {
						updated, didFetch, aerr = opts.AutoRefresh(bgCtx)
					}
					var probed *PaneSummary
					if opts.ProbePanes != nil {
						s := opts.ProbePanes(bgCtx)
						probed = &s
					}
					drawMu.Lock()
					if closed {
						drawMu.Unlock()
						return
					}
					if aerr == nil && len(updated) > 0 {
						var selProv, selID string
						if curVis := visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode); cursor >= 0 && cursor < len(curVis) {
							selProv = curVis[cursor].Record.Provider
							selID = curVis[cursor].Record.ID
						}
						slots = updated
						syncCursorLocked(selProv, selID)
						if didFetch {
							statusMsg = "Updated quotas at " + nowFn().Local().Format("15:04:05")
						}
					}
					if probed != nil {
						paneSummary = *probed
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				}
			}
		}()
	}

	type inputChunk struct {
		data []byte
		err  error
	}
	inputCh := make(chan inputChunk, 1)
	readNext := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 256)
		for {
			select {
			case <-readNext:
			case <-bgCtx.Done():
				return
			}
			n, readErr := in.Read(buf)
			var cp []byte
			if n > 0 {
				cp = make([]byte, n)
				copy(cp, buf[:n])
			}
			select {
			case inputCh <- inputChunk{data: cp, err: readErr}:
			case <-bgCtx.Done():
				return
			}
			if readErr != nil {
				return
			}
		}
	}()

	var (
		pending      []byte
		readInFlight bool
		escTimer     *time.Timer
		escTimerCh   <-chan time.Time
	)
	stopEscTimer := func() {
		if escTimer != nil {
			if !escTimer.Stop() {
				select {
				case <-escTimer.C:
				default:
				}
			}
			escTimer = nil
			escTimerCh = nil
		}
	}
	defer stopEscTimer()

	// handleMouseLocked resolves a mouse event against the latest rendered hitboxes.
	// It returns (mappedKind, handled) where mappedKind != keyNone delegates into the
	// standard key switch, and handled == true means the mouse event was already applied
	// or intentionally ignored.
	handleMouseLocked := func(mev mouseEvent, vis []provider.Slot) (keyKind, bool) {
		if inputMode == tuiModeAlias {
			if mev.action != mousePress || mev.button != 0 {
				return keyNone, true
			}
			target, ok := lastLayout.hitTest(mev.col, mev.row)
			if ok && target.kind == hitAction {
				return target.action, false
			}
			return keyNone, true
		}

		switch mev.action {
		case mouseWheelUp:
			if len(vis) > 0 && cursor > 0 {
				cursor--
				statusMsg = ""
				drawLocked(statusMsg)
			}
			return keyNone, true
		case mouseWheelDown:
			if len(vis) > 0 && cursor < len(vis)-1 {
				cursor++
				statusMsg = ""
				drawLocked(statusMsg)
			}
			return keyNone, true
		case mousePress:
			if mev.button != 0 {
				return keyNone, true
			}
		default:
			return keyNone, true
		}

		target, ok := lastLayout.hitTest(mev.col, mev.row)
		if !ok {
			return keyNone, true
		}
		switch target.kind {
		case hitFilterTab:
			if target.index >= 0 && target.index < len(filters) && target.index != filterIdx {
				filterIdx = target.index
				cursor = 0
				statusMsg = ""
				drawLocked(statusMsg)
			}
			return keyNone, true
		case hitSortBadge:
			return keySort, false
		case hitFilterPill:
			if inputMode == tuiModeFilter {
				return keyEsc, false
			}
			if filterQuery != "" {
				filterQuery = ""
				cursor = 0
				statusMsg = ""
				drawLocked(statusMsg)
			}
			return keyNone, true
		case hitAccount, hitScrollUp, hitScrollDown:
			if target.index >= 0 && target.index < len(vis) {
				cursor = target.index
				statusMsg = ""
				drawLocked(statusMsg)
			}
			return keyNone, true
		case hitAction:
			return target.action, false
		default:
			return keyNone, true
		}
	}

	processPending := func(final bool) (provider.Slot, bool, error) {
		for len(pending) > 0 {
			drawMu.Lock()
			textMode := inputMode == tuiModeFilter || inputMode == tuiModeAlias
			ev, consumed, needMore := parseNextInputEvent(pending, textMode, final)
			if needMore {
				drawMu.Unlock()
				return provider.Slot{}, false, nil
			}
			if consumed <= 0 {
				drawMu.Unlock()
				return provider.Slot{}, false, nil
			}
			pending = pending[consumed:]
			if ev.kind == keyNone {
				drawMu.Unlock()
				continue
			}

			visible = visibleTUISlots(slots, filters[filterIdx].key, filterQuery, sortMode)

			if ev.kind == keyMouse {
				mapped, handled := handleMouseLocked(ev.mouse, visible)
				if handled || mapped == keyNone {
					drawMu.Unlock()
					continue
				}
				ev = keyEvent{kind: mapped}
			}

			if inputMode == tuiModeAlias {
				switch ev.kind {
				case keyCancel:
					clearAndCloseLocked()
					drawMu.Unlock()
					return provider.Slot{}, true, ErrSelectionCancelled
				case keyEsc:
					inputMode = tuiModeNormal
					aliasInput = ""
					statusMsg = "Alias edit cancelled"
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyBackspace:
					if len(aliasInput) > 0 {
						_, sz := utf8.DecodeLastRuneInString(aliasInput)
						aliasInput = aliasInput[:len(aliasInput)-sz]
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyRune:
					aliasInput += string(ev.ch)
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyEnter:
					target := aliasTarget
					newAlias := strings.TrimSpace(aliasInput)
					inputMode = tuiModeNormal
					aliasInput = ""
					if opts.OnAlias != nil {
						startActionLocked("Saving alias...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
							msg, updated, aerr := opts.OnAlias(actx, target, newAlias)
							return msg, updated, nil, aerr
						})
					} else {
						drawLocked(statusMsg)
					}
					drawMu.Unlock()
				default:
					drawMu.Unlock()
				}
				continue
			}

			if inputMode == tuiModeFilter {
				switch ev.kind {
				case keyCancel:
					clearAndCloseLocked()
					drawMu.Unlock()
					return provider.Slot{}, true, ErrSelectionCancelled
				case keyEsc:
					filterQuery = ""
					inputMode = tuiModeNormal
					cursor = 0
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyBackspace:
					if len(filterQuery) > 0 {
						_, sz := utf8.DecodeLastRuneInString(filterQuery)
						filterQuery = filterQuery[:len(filterQuery)-sz]
					}
					cursor = 0
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyRune:
					filterQuery += string(ev.ch)
					cursor = 0
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keySort:
					var selProv, selID string
					if cursor >= 0 && cursor < len(visible) {
						selProv = visible[cursor].Record.Provider
						selID = visible[cursor].Record.ID
					}
					sortMode = sortMode.next()
					syncCursorLocked(selProv, selID)
					statusMsg = "Sort: " + sortMode.String()
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyUp:
					if len(visible) > 0 {
						cursor = (cursor - 1 + len(visible)) % len(visible)
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyDown:
					if len(visible) > 0 {
						cursor = (cursor + 1) % len(visible)
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyTab:
					filterIdx = (filterIdx + 1) % len(filters)
					cursor = 0
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyShiftTab:
					filterIdx = (filterIdx - 1 + len(filters)) % len(filters)
					cursor = 0
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyEnter:
					inputMode = tuiModeNormal
					if len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
						picked := visible[cursor]
						if opts.Persistent && opts.OnSwitch != nil {
							target := picked
							startActionLocked("Switching "+target.Record.Provider+"...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
								msg, updated, serr := opts.OnSwitch(actx, target)
								return msg, updated, nil, serr
							})
							drawMu.Unlock()
						} else {
							clearAndCloseLocked()
							drawMu.Unlock()
							return picked, true, nil
						}
					} else {
						drawLocked(statusMsg)
						drawMu.Unlock()
					}
				default:
					drawMu.Unlock()
				}
				continue
			}

			switch ev.kind {
			case keyCancel:
				clearAndCloseLocked()
				drawMu.Unlock()
				return provider.Slot{}, true, ErrSelectionCancelled
			case keyEsc:
				if filterQuery != "" {
					filterQuery = ""
					cursor = 0
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
					continue
				}
				clearAndCloseLocked()
				drawMu.Unlock()
				return provider.Slot{}, true, ErrSelectionCancelled
			case keyFilter:
				inputMode = tuiModeFilter
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keySort:
				var selProv, selID string
				if cursor >= 0 && cursor < len(visible) {
					selProv = visible[cursor].Record.Provider
					selID = visible[cursor].Record.ID
				}
				sortMode = sortMode.next()
				syncCursorLocked(selProv, selID)
				statusMsg = "Sort: " + sortMode.String()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyAlias:
				if opts.OnAlias != nil && len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
					aliasTarget = visible[cursor]
					aliasInput = aliasTarget.Record.Alias
					inputMode = tuiModeAlias
					statusMsg = ""
					drawLocked(statusMsg)
				}
				drawMu.Unlock()
			case keyToggleDisabled:
				if opts.OnToggleDisabled != nil && len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
					target := visible[cursor]
					startActionLocked("Updating account...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
						msg, updated, derr := opts.OnToggleDisabled(actx, target)
						return msg, updated, nil, derr
					})
				}
				drawMu.Unlock()
			case keyUp:
				if len(visible) > 0 {
					cursor = (cursor - 1 + len(visible)) % len(visible)
				}
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyDown:
				if len(visible) > 0 {
					cursor = (cursor + 1) % len(visible)
				}
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyTab:
				filterIdx = (filterIdx + 1) % len(filters)
				cursor = 0
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyShiftTab:
				filterIdx = (filterIdx - 1 + len(filters)) % len(filters)
				cursor = 0
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyJump:
				if ev.num >= 1 && ev.num <= len(visible) {
					cursor = ev.num - 1
					statusMsg = ""
				}
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyRefresh:
				if opts.Refresh != nil && !fetchInFlight {
					startFetchLocked(opts.Refresh, "Refreshing live quotas...", "Live quotas refreshed", "Refresh failed: ")
				}
				drawMu.Unlock()
			case keyReload:
				if opts.ReloadPanes != nil {
					startActionLocked("Reloading idle/stalled agy panes...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
						msg, sum, rerr := opts.ReloadPanes(actx)
						return msg, nil, &sum, rerr
					})
				}
				drawMu.Unlock()
			case keyBest:
				targetProv := filters[filterIdx].key
				if targetProv == "" && len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
					targetProv = visible[cursor].Record.Provider
				}
				if targetProv == "" {
					drawMu.Unlock()
					continue
				}
				if opts.Persistent && opts.OnBest != nil {
					prov := targetProv
					startActionLocked("Selecting best "+prov+" account...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
						msg, updated, berr := opts.OnBest(actx, prov)
						return msg, updated, nil, berr
					})
					drawMu.Unlock()
				} else if !opts.Persistent && opts.ResolveBest != nil {
					slotsCopy := append([]provider.Slot(nil), slots...)
					prov := targetProv
					drawMu.Unlock()
					bestSlot, reasonMsg, berr := opts.ResolveBest(bgCtx, prov, slotsCopy)
					drawMu.Lock()
					if closed {
						drawMu.Unlock()
						return provider.Slot{}, true, ErrSelectionCancelled
					}
					if berr != nil {
						statusMsg = "Best failed: " + ScrubError(berr)
						drawLocked(statusMsg)
						drawMu.Unlock()
					} else if bestSlot.Record.ID == "" {
						statusMsg = reasonMsg
						drawLocked(statusMsg)
						drawMu.Unlock()
					} else {
						clearAndCloseLocked()
						drawMu.Unlock()
						return bestSlot, true, nil
					}
				} else {
					drawMu.Unlock()
				}
			case keyEnter:
				if len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
					picked := visible[cursor]
					if opts.Persistent && opts.OnSwitch != nil {
						target := picked
						startActionLocked("Switching "+target.Record.Provider+"...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
							msg, updated, serr := opts.OnSwitch(actx, target)
							return msg, updated, nil, serr
						})
						drawMu.Unlock()
					} else {
						clearAndCloseLocked()
						drawMu.Unlock()
						return picked, true, nil
					}
				} else {
					drawMu.Unlock()
				}
			default:
				drawMu.Unlock()
			}
		}
		if len(pending) == 0 {
			pending = pending[:0]
		}
		return provider.Slot{}, false, nil
	}

	for {
		if !readInFlight {
			select {
			case readNext <- struct{}{}:
				readInFlight = true
			default:
			}
		}
		select {
		case <-ctx.Done():
			drawMu.Lock()
			clearAndCloseLocked()
			drawMu.Unlock()
			return provider.Slot{}, ErrSelectionCancelled
		case <-sigCh:
			drawMu.Lock()
			clearAndCloseLocked()
			drawMu.Unlock()
			return provider.Slot{}, ErrSelectionCancelled
		case <-resizeCh:
			func() {
				drawMu.Lock()
				defer drawMu.Unlock()
				drawLocked(statusMsg)
			}()
		case <-escTimerCh:
			escTimer = nil
			escTimerCh = nil
			if slot, done, retErr := processPending(true); done {
				return slot, retErr
			}
		case chunk := <-inputCh:
			readInFlight = false
			stopEscTimer()
			if len(chunk.data) > 0 {
				pending = append(pending, chunk.data...)
			}
			if chunk.err != nil {
				if len(pending) > 0 {
					if slot, done, retErr := processPending(true); done {
						return slot, retErr
					}
				}
				drawMu.Lock()
				clearAndCloseLocked()
				drawMu.Unlock()
				if errors.Is(chunk.err, io.EOF) {
					return provider.Slot{}, ErrSelectionCancelled
				}
				return provider.Slot{}, fmt.Errorf("read input: %w", chunk.err)
			}
			if len(pending) == 0 {
				continue
			}
			if slot, done, retErr := processPending(false); done {
				return slot, retErr
			}
			if len(pending) > 0 && escTimer == nil {
				escTimer = time.NewTimer(pendingFlushTimeout(pending))
				escTimerCh = escTimer.C
			}
		}
	}
}
