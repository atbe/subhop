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

// TUIViewPatch describes a partial update to persisted interactive TUI view preferences.
// Only fields whose Set* flag is true are modified in config.json so one-shot CLI overrides
// like --provider or --layout are never clobbered when another view setting changes.
type TUIViewPatch struct {
	SetLayout bool
	Layout    string
	SetTab    bool
	Tab       string // "" clears override, "all" pins All tab, or provider key
	SetSort   bool
	Sort      string // "" clears to default, or "default"|"headroom"|"reset"
}

func (p TUIViewPatch) empty() bool {
	return !p.SetLayout && !p.SetTab && !p.SetSort
}

func (p *TUIViewPatch) merge(next TUIViewPatch) {
	if next.SetLayout {
		p.SetLayout = true
		p.Layout = next.Layout
	}
	if next.SetTab {
		p.SetTab = true
		p.Tab = next.Tab
	}
	if next.SetSort {
		p.SetSort = true
		p.Sort = next.Sort
	}
}

// PickOptions configures the interactive raw-mode account picker and persistent watch dashboard.
type PickOptions struct {
	Title          string
	HeaderTitle    string // defaults to "subhop" ("subhop watch" in Persistent mode)
	InitialFilter  string // "" (All), "claude", "agy", "codex", ...
	DefaultFilter  string // default tab restored on reset ("", "claude", "agy", "codex")
	ExplicitFilter bool   // true when InitialFilter came from an explicit CLI flag/arg
	ProviderNames  []string
	Slots          []provider.Slot
	UseColor       bool
	Now            func() time.Time
	// InitialFetch runs asynchronously right after the instant cached first frame renders.
	InitialFetch func(ctx context.Context) ([]provider.Slot, error)
	// Refresh runs on-demand when the user presses 'r' inside the TUI (honoring 429 backoff).
	Refresh func(ctx context.Context) ([]provider.Slot, error)
	// ProbePanes runs asynchronously in the background to show live rex/tmux pane badges.
	ProbePanes func(ctx context.Context) PaneSummary
	// ReloadPanes runs asynchronously when the user presses 'R' to reload quota-stalled panes inline.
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
	// InitialLayout selects the initial TUI body layout ("matrix"|"table"|"split"|"cards"|"classic").
	InitialLayout string
	// InitialSort selects the initial TUI sort order ("default"|"headroom"|"reset").
	InitialSort string
	// OnViewChange is called asynchronously when the user changes layout, provider tab, or sort inside the TUI.
	OnViewChange func(patch TUIViewPatch) error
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
	keyPageUp
	keyPageDown
	keyHome
	keyEnd
	keyEnter
	keyTab
	keyShiftTab
	keyRefresh
	keyReload
	keyBest
	keyFilter
	keySort
	keyLayoutNext
	keyLayoutPrev
	keyResetView
	keyAlias
	keyToggleDisabled
	keyHelp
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
	tuiModeHelp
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

func parseTUISortMode(raw string) (tuiSortMode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default":
		return tuiSortDefault, true
	case "headroom":
		return tuiSortHeadroom, true
	case "reset":
		return tuiSortReset, true
	default:
		return tuiSortDefault, false
	}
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
					case 'H':
						return keyEvent{kind: keyHome}, j + 1, false
					case 'F':
						return keyEvent{kind: keyEnd}, j + 1, false
					}
				}
				param := string(data[2:j])
				switch finalByte {
				case '~':
					switch param {
					case "5":
						return keyEvent{kind: keyPageUp}, j + 1, false
					case "6":
						return keyEvent{kind: keyPageDown}, j + 1, false
					case "1", "7":
						return keyEvent{kind: keyHome}, j + 1, false
					case "4", "8":
						return keyEvent{kind: keyEnd}, j + 1, false
					}
				case 'H':
					if param == "1" || strings.HasPrefix(param, "1;") {
						return keyEvent{kind: keyHome}, j + 1, false
					}
				case 'F':
					if param == "1" || strings.HasPrefix(param, "1;") {
						return keyEvent{kind: keyEnd}, j + 1, false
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
			case 'H':
				return keyEvent{kind: keyHome}, 3, false
			case 'F':
				return keyEvent{kind: keyEnd}, 3, false
			}
			return keyEvent{kind: keyNone}, 3, false
		}
		return keyEvent{kind: keyEsc}, 1, false
	}

	if b == 0x03 {
		return keyEvent{kind: keyCancel, ch: 0x03}, 1, false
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
		return keyEvent{kind: keyCancel, ch: rune(b)}, 1, false
	case b == 'k' || b == 'K':
		return keyEvent{kind: keyUp}, 1, false
	case b == 'j' || b == 'J':
		return keyEvent{kind: keyDown}, 1, false
	case b == 'g':
		return keyEvent{kind: keyHome}, 1, false
	case b == 'G':
		return keyEvent{kind: keyEnd}, 1, false
	case b == '?':
		return keyEvent{kind: keyHelp}, 1, false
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
	case b == 'v':
		return keyEvent{kind: keyLayoutNext}, 1, false
	case b == 'V':
		return keyEvent{kind: keyLayoutPrev}, 1, false
	case b == 'a' || b == 'A':
		return keyEvent{kind: keyAlias}, 1, false
	case b == 'd' || b == 'D':
		return keyEvent{kind: keyToggleDisabled}, 1, false
	case b == '0':
		return keyEvent{kind: keyResetView}, 1, false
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
	Layout            tuiLayoutMode
	AliasPrompt       string
	HelpOpen          bool
}

func compactTabLabel(f tuiFilter, termWidth int) string {
	if termWidth >= 56 {
		return f.label
	}
	switch f.key {
	case "":
		return "All"
	case "claude":
		if termWidth < 48 {
			return "Cl"
		}
		return "Claude"
	case "agy":
		return "Agy"
	case "codex":
		if termWidth < 48 {
			return "Cdx"
		}
		return "Codex"
	default:
		return truncateDisplayWidth(f.label, 6)
	}
}

func isErrorStatusMsg(msg string) bool {
	for _, prefix := range []string{
		"Action failed:",
		"Refresh failed:",
		"Quota fetch failed:",
		"Best failed:",
	} {
		if strings.HasPrefix(msg, prefix) {
			return true
		}
	}
	return false
}

func styleFooterAction(key, label string, p palette) string {
	if p.reset == "" {
		if label == "" {
			return key
		}
		return key + " " + label
	}
	if label == "" {
		return p.reset + p.bold + key + p.reset + p.dim
	}
	return p.reset + p.bold + key + p.reset + p.dim + " " + label
}

type tuiHelpItem struct {
	key    string
	desc   string
	action keyKind
}

func buildTUIHelpItems(meta tuiFrameMeta, selectedLabel string) []tuiHelpItem {
	switchDesc := "Switch to selected account"
	if selectedLabel != "" {
		switchDesc = "Switch to " + selectedLabel
	}
	items := []tuiHelpItem{
		{key: "Enter", desc: switchDesc, action: keyEnter},
	}
	if meta.Persistent || meta.HasBest {
		items = append(items, tuiHelpItem{key: "b", desc: "Switch to best account", action: keyBest})
	}
	items = append(items,
		tuiHelpItem{key: "/", desc: "Filter accounts", action: keyFilter},
		tuiHelpItem{key: "s", desc: "Cycle sort (default/headroom/reset)", action: keySort},
		tuiHelpItem{key: "v", desc: "Cycle layout (matrix/table/split/cards/classic)", action: keyLayoutNext},
	)
	if meta.Persistent || meta.HasAlias {
		items = append(items, tuiHelpItem{key: "a", desc: "Edit alias for selected account", action: keyAlias})
	}
	if meta.Persistent || meta.HasToggleDisabled {
		items = append(items, tuiHelpItem{key: "d", desc: "Toggle disable on selected account", action: keyToggleDisabled})
	}
	items = append(items, tuiHelpItem{key: "r", desc: "Refresh live quotas", action: keyRefresh})
	if meta.Persistent || meta.HasReload {
		items = append(items, tuiHelpItem{key: "R", desc: "Reload stalled panes", action: keyReload})
	}
	items = append(items,
		tuiHelpItem{key: "Tab", desc: "Next provider filter", action: keyTab},
		tuiHelpItem{key: "0", desc: "Reset view defaults (All · default sort · matrix)", action: keyResetView},
	)
	return items
}

func buildCompactAccountRow(i int, s provider.Slot, selected bool, p palette, now time.Time, effectiveWidth int) string {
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
	provClean := sanitizeSingleLine(s.Record.Provider)
	provTag := RenderProviderTag(provClean, p)
	if s.Record.Disabled && p.dim != "" {
		provTag = p.dim + "[" + provClean + "]" + p.reset
	}
	if effectiveWidth >= 44 {
		provTag = fitANSICell(provTag, 6, p)
	}
	prefix := fmt.Sprintf("%s %s%d.%s %s ", pointer, p.dim, i+1, p.reset, provTag)

	activeTag := ""
	if s.Active {
		activeTag = " " + p.green + "●" + p.reset
	}
	if s.Record.Disabled {
		activeTag += " " + p.dim + "[off]" + p.reset
	} else if s.Record.Quarantined {
		activeTag += " " + p.red + "[q]" + p.reset
	}

	qPal := p
	if s.Record.Disabled && p.dim != "" {
		qPal.green = p.dim
		qPal.amber = p.dim
		qPal.red = p.dim
		qPal.cyan = p.dim
		qPal.blue = p.dim
		qPal.bold = p.dim
	}
	summaryPart := ""
	if summary := RenderCompactSlotSummary(s.Quota, qPal, now); summary != "" {
		summaryPart = " " + summary
	}

	cleanAlias := sanitizeSingleLine(s.Record.Alias)
	name := sanitizeSingleLine(accountDisplayName(cleanAlias, sanitizeSingleLine(s.Record.Email), sanitizeSingleLine(s.Record.ID)))
	availName := effectiveWidth - visibleWidth(prefix) - visibleWidth(activeTag) - visibleWidth(summaryPart)
	if availName < 6 && summaryPart != "" {
		summaryPart = ""
		availName = effectiveWidth - visibleWidth(prefix) - visibleWidth(activeTag)
	}
	if availName < 4 && activeTag != "" {
		activeTag = ""
		availName = effectiveWidth - visibleWidth(prefix)
	}
	if availName > 0 && visibleWidth(name) > availName {
		if cleanAlias != "" && visibleWidth(cleanAlias) <= availName {
			name = cleanAlias
		} else {
			name = truncateDisplayWidth(name, availName)
		}
	}
	return fmt.Sprintf("%s%s%s%s%s%s", prefix, nameStyle, name, p.reset, activeTag, summaryPart)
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
		label := compactTabLabel(f, effectiveWidth)
		var tabStr string
		if i == filterIdx {
			if p.reset != "" {
				tabStr = fmt.Sprintf("%s %s %s", p.inverse+p.bold, label, p.reset)
			} else {
				tabStr = "[" + label + "]"
			}
		} else {
			tabStr = fmt.Sprintf("%s %s %s", p.dim, label, p.reset)
		}
		hb.writeHitToken(sep, tabStr, tuiHitTarget{kind: hitFilterTab, index: i})
	}
	if effectiveWidth < 48 {
		hb.writeToken(" ", fmt.Sprintf("%s(%d)%s", p.dim, len(visible), p.reset))
	} else {
		acctWord := "accounts"
		if len(visible) == 1 {
			acctWord = "account"
		}
		hb.writeToken("  ", fmt.Sprintf("%s(%d %s)%s", p.dim, len(visible), acctWord, p.reset))
	}
	sortStyle := p.dim
	if meta.SortMode != tuiSortDefault {
		sortStyle = p.cyan
	}
	hb.writeHitToken(" ", fmt.Sprintf("%s[sort:%s]%s", sortStyle, meta.SortMode.String(), p.reset), tuiHitTarget{kind: hitSortBadge})
	viewBadgeText := fmt.Sprintf("[view:%s]", meta.Layout.String())
	if effectiveWidth < 48 {
		viewBadgeText = fmt.Sprintf("[v:%s]", meta.Layout.shortLabel())
	}
	hb.writeHitToken(" ", fmt.Sprintf("%s%s%s", p.dim, viewBadgeText, p.reset), tuiHitTarget{kind: hitLayoutBadge})
	cleanFilterQ := truncateDisplayWidth(sanitizeSingleLine(meta.FilterQuery), max(12, effectiveWidth-12))
	if meta.FilterActive {
		hb.writeHitToken(" ", fmt.Sprintf("%s[/%s_]%s", p.cyan+p.bold, cleanFilterQ, p.reset), tuiHitTarget{kind: hitFilterPill})
	} else if cleanFilterQ != "" {
		hb.writeHitToken(" ", fmt.Sprintf("%s[filter:%s]%s", p.cyan, cleanFilterQ, p.reset), tuiHitTarget{kind: hitFilterPill})
	}
	headerLines := append(hb.lines(), rule)

	// Build the entire footer into a relative layout (startRow=0) so clickable elements
	// (the [Reload] pill on the sessions line plus footer action hints) all offset cleanly
	// once bodyLines determine the final footer start row.
	buildFooter := func(includeSession, includeStatus, minimalHints bool) ([]string, tuiLayout) {
		var fLayout tuiLayout
		fLines := []string{rule}
		if includeSession {
			if badge := FormatPaneBadge(meta.PaneSummary, p); badge != "" {
				sb := newTUILineBuilder(physicalRows(fLines, effectiveWidth), effectiveWidth, &fLayout)
				sb.write(fmt.Sprintf("%ssessions:%s ", p.dim, p.reset))
				if meta.PaneSummary.MuxName != "" {
					sb.write(fmt.Sprintf("%s[%s]%s ", p.dim, meta.PaneSummary.MuxName, p.reset))
				}
				sb.write(badge)
				if meta.HasReload && (meta.PaneSummary.Stalled > 0 || meta.PaneSummary.Reloadable > 0 || meta.PaneSummary.CodexStalled > 0 || meta.PaneSummary.CodexReloadable > 0) {
					sb.writeHitToken(" ", fmt.Sprintf("%s[Reload]%s", p.cyan+p.bold, p.reset), tuiHitTarget{kind: hitAction, action: keyReload})
				}
				fLines = append(fLines, sb.lines()...)
			}
		}
		if meta.AliasPrompt != "" {
			cleanAlias := truncateDisplayWidth(sanitizeSingleLine(meta.AliasPrompt), effectiveWidth)
			fLines = append(fLines, fmt.Sprintf("%s%s%s", p.cyan+p.bold, cleanAlias, p.reset))
		} else if includeStatus {
			if cleanStatus := truncateDisplayWidth(sanitizeSingleLine(statusMsg), effectiveWidth); cleanStatus != "" {
				statusColor := p.cyan
				if isErrorStatusMsg(cleanStatus) {
					statusColor = p.red
				}
				fLines = append(fLines, fmt.Sprintf("%s%s%s", statusColor, cleanStatus, p.reset))
			}
		}

		fb := newTUILineBuilder(physicalRows(fLines, effectiveWidth), effectiveWidth, &fLayout)
		fb.write(p.dim)
		writeAct := func(key, label string, action keyKind) {
			fb.writeHitToken(" · ", styleFooterAction(key, label, p), tuiHitTarget{kind: hitAction, action: action})
		}
		writeArrows := func(leadingSep string) {
			if leadingSep != "" {
				if fb.col > 0 && fb.col+visibleWidth(leadingSep)+visibleWidth("[↑] [↓]") > fb.termWidth {
					fb.newline()
				} else if fb.col > 0 {
					fb.write(leadingSep)
				}
			}
			fb.writeHit(styleFooterAction("[↑]", "", p), tuiHitTarget{kind: hitAction, action: keyUp})
			fb.write(" ")
			fb.writeHit(styleFooterAction("[↓]", "", p), tuiHitTarget{kind: hitAction, action: keyDown})
		}
		quitWord := "cancel"
		if meta.Persistent {
			quitWord = "quit"
		}
		switch {
		case meta.HelpOpen:
			fb.write("Tap an action or press its key")
			fb.writeHitToken(" · ", styleFooterAction("Esc/?/q", "close", p), tuiHitTarget{kind: hitHelpClose})
		case meta.AliasPrompt != "":
			fb.write("Type alias (empty clears)")
			writeAct("Enter", "save", keyEnter)
			writeAct("Backspace", "edit", keyBackspace)
			writeAct("Esc", "cancel", keyEsc)
		case meta.FilterActive:
			fb.write("Type to filter")
			if effectiveWidth >= 66 {
				fb.write(" (email/alias/provider/plan)")
			}
			writeArrows(" · ")
			writeAct("Enter", "select", keyEnter)
			writeAct("Backspace", "edit", keyBackspace)
			writeAct("Esc", "clear", keyEsc)
		case minimalHints:
			writeArrows("")
			writeAct("Enter", "", keyEnter)
			writeAct("?", "more", keyHelp)
			writeAct("q", quitWord, keyCancel)
		case effectiveWidth < 56:
			writeArrows("")
			writeAct("Enter", "switch", keyEnter)
			if meta.Persistent || meta.HasBest {
				writeAct("b", "best", keyBest)
			}
			if effectiveWidth >= 46 {
				writeAct("v", "view", keyLayoutNext)
			}
			writeAct("/", "filter", keyFilter)
			writeAct("r", "refresh", keyRefresh)
			writeAct("?", "more", keyHelp)
			writeAct("q", quitWord, keyCancel)
		default:
			writeArrows("")
			writeAct("Enter", "switch", keyEnter)
			if meta.Persistent || meta.HasBest {
				writeAct("b", "best", keyBest)
			}
			writeAct("/", "filter", keyFilter)
			writeAct("s", "sort", keySort)
			writeAct("v", "view", keyLayoutNext)
			if meta.Persistent || meta.HasAlias {
				writeAct("a", "alias", keyAlias)
			}
			if meta.Persistent || meta.HasToggleDisabled {
				writeAct("d", "disable", keyToggleDisabled)
			}
			writeAct("r", "refresh", keyRefresh)
			if meta.Persistent || meta.HasReload {
				writeAct("R", "reload", keyReload)
			}
			writeAct("Tab", "", keyTab)
			if !meta.Persistent && effectiveWidth >= 66 {
				fb.writeToken(" · ", "1-9")
			}
			writeAct("?", "help", keyHelp)
			writeAct("q/Esc", quitWord, keyCancel)
		}
		fb.write(p.reset)
		fLines = append(fLines, fb.lines()...)
		return fLines, fLayout
	}

	headerRows := physicalRows(headerLines, effectiveWidth)
	footerLines, footerLayout := buildFooter(true, true, false)
	// On short terminals, shed optional footer chrome (sessions, status, then multi-line hints)
	// so the header (with tabs/sort/view badges), at least one body row, and the quit hint fit.
	if termHeight > 0 && !meta.HelpOpen && meta.AliasPrompt == "" && !meta.FilterActive {
		if headerRows+physicalRows(footerLines, effectiveWidth)+1 > termHeight {
			footerLines, footerLayout = buildFooter(false, true, false)
		}
		if headerRows+physicalRows(footerLines, effectiveWidth)+1 > termHeight {
			footerLines, footerLayout = buildFooter(false, false, false)
		}
		if headerRows+physicalRows(footerLines, effectiveWidth)+1 > termHeight {
			footerLines, footerLayout = buildFooter(false, false, true)
		}
	}

	curRow := 1 + headerRows
	chromeRows := headerRows + physicalRows(footerLines, effectiveWidth)
	var bodyLines []string

	if meta.HelpOpen {
		hbMenu := newTUILineBuilder(curRow, effectiveWidth, &layout)
		hbMenu.write(fmt.Sprintf("  %sActions & Shortcuts%s", p.bold+p.cyan, p.reset))
		hbMenu.writeHitToken("  ", fmt.Sprintf("%s[Close]%s", p.dim, p.reset), tuiHitTarget{kind: hitHelpClose})
		titleLines := hbMenu.lines()
		bodyLines = append(bodyLines, titleLines...)
		curRow += physicalRows(titleLines, effectiveWidth)

		selectedLabel := ""
		if len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
			sel := visible[cursor]
			selName := sanitizeSingleLine(sel.Record.Alias)
			if selName == "" {
				selName = sanitizeSingleLine(sel.Record.Email)
			}
			if selName == "" {
				selName = sanitizeSingleLine(sel.Record.ID)
			}
			selectedLabel = sanitizeSingleLine(sel.Record.Provider) + "/" + selName
		}
		items := buildTUIHelpItems(meta, selectedLabel)
		maxItems := len(items)
		if termHeight > 0 {
			avail := termHeight - chromeRows - physicalRows(titleLines, effectiveWidth)
			if avail < 1 {
				avail = 1
			}
			if maxItems > avail {
				maxItems = avail
			}
		}
		for i := 0; i < maxItems; i++ {
			it := items[i]
			descW := effectiveWidth - 9
			if descW < 8 {
				descW = 8
			}
			line := fmt.Sprintf("  %s%-6s%s %s", p.bold+p.cyan, it.key, p.reset, truncateDisplayWidth(it.desc, descW))
			rows := physicalRows([]string{line}, effectiveWidth)
			layout.addRowRange(curRow, rows, effectiveWidth, tuiHitTarget{kind: hitHelpAction, action: it.action})
			bodyLines = append(bodyLines, line)
			curRow += rows
		}
		if termHeight <= 0 || (curRow-1)+1+physicalRows(footerLines, effectiveWidth) <= termHeight {
			navText := truncateDisplayWidth("Nav: ↑/↓ j/k · PgUp/PgDn · Home/End g/G · 1-9", max(8, effectiveWidth-2))
			navLine := fmt.Sprintf("  %s%s%s", p.dim, navText, p.reset)
			bodyLines = append(bodyLines, navLine)
			curRow += physicalRows([]string{navLine}, effectiveWidth)
		}
	} else if len(visible) == 0 {
		eb := newTUILineBuilder(curRow, effectiveWidth, &layout)
		if meta.FilterQuery != "" {
			eb.write(fmt.Sprintf("  %sNo accounts matching %q%s", p.dim, sanitizeSingleLine(meta.FilterQuery), p.reset))
			eb.writeHitToken("  ", fmt.Sprintf("%s[Clear filter]%s", p.cyan+p.bold, p.reset), tuiHitTarget{kind: hitClearFilter})
		} else {
			eb.write(fmt.Sprintf("  %sNo accounts for %s%s", p.dim, filters[filterIdx].label, p.reset))
			eb.writeHitToken("  ", fmt.Sprintf("%s[Show All]%s", p.cyan+p.bold, p.reset), tuiHitTarget{kind: hitShowAll})
		}
		emptyLines := eb.lines()
		bodyLines = append(bodyLines, emptyLines...)
		curRow += physicalRows(emptyLines, effectiveWidth)
	} else {
		hasTermHeight := termHeight > 0
		rawBudget := termHeight - chromeRows
		var res windowBlocksResult
		switch meta.Layout {
		case tuiLayoutMatrix:
			res = renderBodyMatrix(visible, cursor, curRow, rawBudget, hasTermHeight, effectiveWidth, p, now, &layout)
		case tuiLayoutTable:
			res = renderBodyTable(visible, cursor, curRow, rawBudget, hasTermHeight, effectiveWidth, p, now, &layout)
		case tuiLayoutSplit:
			res = renderBodySplit(visible, cursor, curRow, rawBudget, hasTermHeight, effectiveWidth, p, now, &layout)
		case tuiLayoutCards:
			res = renderBodyCards(visible, cursor, curRow, rawBudget, hasTermHeight, effectiveWidth, p, now, &layout)
		default:
			res = renderBodyClassic(visible, cursor, curRow, rawBudget, hasTermHeight, effectiveWidth, p, now, &layout)
		}
		bodyLines = append(bodyLines, res.lines...)
		curRow = res.nextRow
		layout.visibleAccounts = res.visibleAccounts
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

	for _, b := range footerLayout.hitboxes {
		b.row += curRow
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

	restoreOutputVT := enableOutputVT(out)

	enterSeq, exitSeq := tuiEnterSeq, tuiExitSeq
	if !tuiMouseEnabled() {
		enterSeq, exitSeq = tuiEnterAltScreenSeq, tuiExitAltScreenSeq
	}

	var restoreOnce sync.Once
	restoreTerm := func() {
		restoreOnce.Do(func() {
			_, _ = fmt.Fprint(out, exitSeq)
			restoreOutputVT()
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
	if !opts.ExplicitFilter && filterIdx > 0 && len(filterSlotsByProvider(opts.Slots, filters[filterIdx].key)) == 0 {
		filterIdx = 0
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
	if parsedSort, ok := parseTUISortMode(opts.InitialSort); ok {
		sortMode = parsedSort
	}
	layoutMode := tuiLayoutClassic
	if parsedLayout, ok := parseTUILayout(opts.InitialLayout); ok {
		layoutMode = parsedLayout
	}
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
		drawMu            sync.Mutex
		closed            bool
		paneSummary       PaneSummary
		lastLayout        tuiLayout
		lastTermW         int
		lastTermH         int
		lastRenderedFrame string
		pressedTarget     *tuiHitTarget
	)
	type bestResolveResult struct {
		slot   provider.Slot
		reason string
		err    error
	}
	bestResCh := make(chan bestResolveResult, 1)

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
		tw, th := terminalSize(out, in)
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
			Layout:            layoutMode,
			AliasPrompt:       aliasPrompt,
			HelpOpen:          inputMode == tuiModeHelp,
		}
		frame, _, layout := renderTUIFrameWithLayout(slots, filters, filterIdx, cursor, msg, meta, pal, nowFn().UTC(), tw, th)
		if frame == lastRenderedFrame && tw == lastTermW && th == lastTermH {
			return
		}
		lastRenderedFrame = frame
		lastTermW, lastTermH = tw, th
		lastLayout = layout
		_, _ = io.WriteString(out, formatFlickerFreeFrame(frame, tw, th))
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

	var (
		readerWG        sync.WaitGroup
		waitStdinReader = supportsPollInput(in)
		viewSaveMu      sync.Mutex
		pendingView     TUIViewPatch
		lastViewErr     error
		viewSaveCh      = make(chan struct{}, 1)
		viewDoneCh      = make(chan struct{})
	)
	if opts.OnViewChange != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			var retryTimer *time.Timer
			var retryCh <-chan time.Time
			stopRetry := func() {
				if retryTimer != nil {
					if !retryTimer.Stop() {
						select {
						case <-retryTimer.C:
						default:
						}
					}
					retryTimer = nil
					retryCh = nil
				}
			}
			defer stopRetry()

			var saveErrMsg string
			flush := func(final bool) {
				for {
					viewSaveMu.Lock()
					if pendingView.empty() {
						viewSaveMu.Unlock()
						return
					}
					patch := pendingView
					pendingView = TUIViewPatch{}
					viewSaveMu.Unlock()

					if err := opts.OnViewChange(patch); err != nil {
						viewSaveMu.Lock()
						lastViewErr = err
						merged := patch
						merged.merge(pendingView)
						pendingView = merged
						viewSaveMu.Unlock()
						if final {
							return
						}
						errBanner := "View preference not saved: " + ScrubError(err)
						drawMu.Lock()
						if !closed {
							saveErrMsg = errBanner
							statusMsg = errBanner
							drawLocked(statusMsg)
						}
						drawMu.Unlock()
						stopRetry()
						retryTimer = time.NewTimer(tuiLayoutRetryInterval)
						retryCh = retryTimer.C
						return
					}
					viewSaveMu.Lock()
					lastViewErr = nil
					viewSaveMu.Unlock()
					drawMu.Lock()
					if !closed && saveErrMsg != "" && statusMsg == saveErrMsg {
						statusMsg = ""
						saveErrMsg = ""
						drawLocked(statusMsg)
					} else {
						saveErrMsg = ""
					}
					drawMu.Unlock()
					stopRetry()
				}
			}
			for {
				select {
				case <-viewSaveCh:
					flush(false)
				case <-retryCh:
					retryTimer = nil
					retryCh = nil
					flush(false)
				case <-viewDoneCh:
					stopRetry()
					flush(true)
					return
				}
			}
		}()
	}
	notifyViewChange := func(patch TUIViewPatch) {
		if opts.OnViewChange == nil || patch.empty() {
			return
		}
		viewSaveMu.Lock()
		pendingView.merge(patch)
		viewSaveMu.Unlock()
		select {
		case viewSaveCh <- struct{}{}:
		default:
		}
	}
	notifyTabChange := func(tabKey string) {
		val := strings.ToLower(strings.TrimSpace(tabKey))
		switch val {
		case "":
			val = "all"
		case "all", "claude", "agy", "codex":
		default:
			return
		}
		notifyViewChange(TUIViewPatch{SetTab: true, Tab: val})
	}
	defaultTUILayoutMode := func() tuiLayoutMode {
		if m, ok := parseTUILayout(defaultAppTUILayout); ok {
			return m
		}
		return tuiLayoutMatrix
	}
	formatLayoutStatus := func(mode tuiLayoutMode) string {
		msg := fmt.Sprintf("Layout: %s (%d/%d)", mode.String(), mode.position(), len(tuiLayoutOrder))
		if strings.TrimSpace(os.Getenv("SUBHOP_LAYOUT")) != "" {
			msg += " (SUBHOP_LAYOUT overrides saved config)"
		}
		return msg
	}
	formatSortStatus := func(mode tuiSortMode) string {
		msg := "Sort: " + mode.String()
		if strings.TrimSpace(os.Getenv("SUBHOP_TUI_SORT")) != "" {
			msg += " (SUBHOP_TUI_SORT overrides saved config)"
		}
		return msg
	}
	formatResetViewStatus := func(tabLabel string) string {
		msg := fmt.Sprintf("View reset to defaults (%s · sort:default · view:%s)", tabLabel, defaultAppTUILayout)
		if strings.TrimSpace(os.Getenv("SUBHOP_LAYOUT")) != "" ||
			strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" ||
			strings.TrimSpace(os.Getenv("SUBHOP_TUI_SORT")) != "" {
			msg += " (env overrides active)"
		}
		return msg
	}
	clearIdleStatusLocked := func() {
		if !actionBusy {
			statusMsg = ""
		}
	}

	defer func() {
		close(viewDoneCh)
		bgCancel()
		if waitStdinReader {
			readerWG.Wait()
		}
		restoreTerm()
		bgWG.Wait()
		viewSaveMu.Lock()
		errVal := lastViewErr
		viewSaveMu.Unlock()
		if errVal != nil {
			_, _ = fmt.Fprintf(out, "warning: could not save view preference: %s\n", ScrubError(errVal))
		}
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
					pressedTarget = nil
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
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		buf := make([]byte, 256)
		for {
			select {
			case <-readNext:
			case <-bgCtx.Done():
				return
			}
			if waitStdinReader {
				if ready, ok := waitInputReadable(bgCtx, in); ok && !ready {
					return
				}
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
		tw, th := terminalSize(out, in)
		if (tw > 0 && tw != lastTermW) || (th > 0 && th != lastTermH) {
			pressedTarget = nil
			drawLocked(statusMsg)
			return keyNone, true
		}

		if inputMode == tuiModeAlias {
			switch mev.action {
			case mousePress:
				if mev.button != 0 {
					pressedTarget = nil
					return keyNone, true
				}
				target, ok := lastLayout.hitTest(mev.col, mev.row)
				if ok && target.kind == hitAction {
					t := target
					pressedTarget = &t
				} else {
					pressedTarget = nil
				}
				return keyNone, true
			case mouseRelease:
				if (mev.button != 0 && mev.button != 3) || pressedTarget == nil {
					return keyNone, true
				}
				prev := *pressedTarget
				pressedTarget = nil
				target, ok := lastLayout.hitTest(mev.col, mev.row)
				if ok && target == prev && target.kind == hitAction {
					return target.action, false
				}
				return keyNone, true
			default:
				return keyNone, true
			}
		}

		if inputMode == tuiModeHelp {
			switch mev.action {
			case mousePress:
				if mev.button != 0 {
					pressedTarget = nil
					return keyNone, true
				}
				target, ok := lastLayout.hitTest(mev.col, mev.row)
				if ok && isReleaseActivatedTarget(target.kind) {
					t := target
					pressedTarget = &t
				} else {
					pressedTarget = nil
				}
				return keyNone, true
			case mouseRelease:
				if (mev.button != 0 && mev.button != 3) || pressedTarget == nil {
					return keyNone, true
				}
				prev := *pressedTarget
				pressedTarget = nil
				target, ok := lastLayout.hitTest(mev.col, mev.row)
				if !ok || target != prev {
					return keyNone, true
				}
				switch target.kind {
				case hitHelpClose:
					return keyHelp, false
				case hitHelpAction, hitAction:
					return target.action, false
				default:
					return keyNone, true
				}
			default:
				return keyNone, true
			}
		}

		switch mev.action {
		case mouseWheelUp:
			pressedTarget = nil
			if len(vis) > 0 && cursor > 0 {
				cursor--
				clearIdleStatusLocked()
				drawLocked(statusMsg)
			}
			return keyNone, true
		case mouseWheelDown:
			pressedTarget = nil
			if len(vis) > 0 && cursor < len(vis)-1 {
				cursor++
				clearIdleStatusLocked()
				drawLocked(statusMsg)
			}
			return keyNone, true
		case mouseRelease:
			if (mev.button != 0 && mev.button != 3) || pressedTarget == nil {
				return keyNone, true
			}
			prev := *pressedTarget
			pressedTarget = nil
			target, ok := lastLayout.hitTest(mev.col, mev.row)
			if !ok || target != prev {
				return keyNone, true
			}
			if target.kind == hitAction {
				return target.action, false
			}
			return keyNone, true
		case mousePress:
			if mev.button != 0 {
				pressedTarget = nil
				return keyNone, true
			}
		default:
			return keyNone, true
		}

		target, ok := lastLayout.hitTest(mev.col, mev.row)
		if !ok {
			pressedTarget = nil
			return keyNone, true
		}
		if isReleaseActivatedTarget(target.kind) {
			t := target
			pressedTarget = &t
			return keyNone, true
		}
		pressedTarget = nil
		switch target.kind {
		case hitFilterTab:
			if target.index >= 0 && target.index < len(filters) && target.index != filterIdx {
				filterIdx = target.index
				cursor = 0
				notifyTabChange(filters[filterIdx].key)
				if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
					statusMsg = "Tab: " + filters[filterIdx].label + " (SUBHOP_TUI_TAB overrides saved config)"
				} else {
					statusMsg = ""
				}
				drawLocked(statusMsg)
			}
			return keyNone, true
		case hitSortBadge:
			return keySort, false
		case hitLayoutBadge:
			return keyLayoutNext, false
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
		case hitClearFilter:
			filterQuery = ""
			if inputMode == tuiModeFilter {
				inputMode = tuiModeNormal
			}
			cursor = 0
			statusMsg = ""
			drawLocked(statusMsg)
			return keyNone, true
		case hitShowAll:
			if filterIdx != 0 {
				notifyTabChange("")
				if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
					statusMsg = "Tab: " + filters[0].label + " (SUBHOP_TUI_TAB overrides saved config)"
				} else {
					statusMsg = ""
				}
			} else {
				statusMsg = ""
			}
			filterIdx = 0
			cursor = 0
			drawLocked(statusMsg)
			return keyNone, true
		case hitAccount, hitScrollUp, hitScrollDown:
			if target.index >= 0 && target.index < len(vis) {
				cursor = target.index
				clearIdleStatusLocked()
				drawLocked(statusMsg)
			}
			return keyNone, true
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
			} else {
				pressedTarget = nil
			}

			if inputMode == tuiModeHelp {
				switch ev.kind {
				case keyCancel:
					if ev.ch == 0x03 {
						clearAndCloseLocked()
						drawMu.Unlock()
						return provider.Slot{}, true, ErrSelectionCancelled
					}
					inputMode = tuiModeNormal
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
					continue
				case keyEsc, keyHelp:
					inputMode = tuiModeNormal
					statusMsg = ""
					drawLocked(statusMsg)
					drawMu.Unlock()
					continue
				case keyEnter, keyBest, keyFilter, keySort, keyLayoutNext, keyLayoutPrev, keyResetView, keyAlias, keyToggleDisabled, keyRefresh, keyReload, keyTab, keyShiftTab:
					inputMode = tuiModeNormal
					// Fall through to execute the chosen action immediately.
				default:
					drawMu.Unlock()
					continue
				}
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
					notifyViewChange(TUIViewPatch{SetSort: true, Sort: sortMode.String()})
					syncCursorLocked(selProv, selID)
					statusMsg = formatSortStatus(sortMode)
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyLayoutNext:
					layoutMode = layoutMode.next()
					notifyViewChange(TUIViewPatch{SetLayout: true, Layout: layoutMode.String()})
					statusMsg = formatLayoutStatus(layoutMode)
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyLayoutPrev:
					layoutMode = layoutMode.prev()
					notifyViewChange(TUIViewPatch{SetLayout: true, Layout: layoutMode.String()})
					statusMsg = formatLayoutStatus(layoutMode)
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
				case keyPageUp:
					if len(visible) > 0 {
						step := lastLayout.visibleAccounts
						if step < 1 {
							step = 1
						}
						cursor -= step
						if cursor < 0 {
							cursor = 0
						}
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyPageDown:
					if len(visible) > 0 {
						step := lastLayout.visibleAccounts
						if step < 1 {
							step = 1
						}
						cursor += step
						if cursor >= len(visible) {
							cursor = len(visible) - 1
						}
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyHome:
					cursor = 0
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyEnd:
					if len(visible) > 0 {
						cursor = len(visible) - 1
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyTab:
					filterIdx = (filterIdx + 1) % len(filters)
					cursor = 0
					notifyTabChange(filters[filterIdx].key)
					if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
						statusMsg = "Tab: " + filters[filterIdx].label + " (SUBHOP_TUI_TAB overrides saved config)"
					} else {
						clearIdleStatusLocked()
					}
					drawLocked(statusMsg)
					drawMu.Unlock()
				case keyShiftTab:
					filterIdx = (filterIdx - 1 + len(filters)) % len(filters)
					cursor = 0
					notifyTabChange(filters[filterIdx].key)
					if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
						statusMsg = "Tab: " + filters[filterIdx].label + " (SUBHOP_TUI_TAB overrides saved config)"
					} else {
						clearIdleStatusLocked()
					}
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
				notifyViewChange(TUIViewPatch{SetSort: true, Sort: sortMode.String()})
				syncCursorLocked(selProv, selID)
				statusMsg = formatSortStatus(sortMode)
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyLayoutNext:
				layoutMode = layoutMode.next()
				notifyViewChange(TUIViewPatch{SetLayout: true, Layout: layoutMode.String()})
				statusMsg = formatLayoutStatus(layoutMode)
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyLayoutPrev:
				layoutMode = layoutMode.prev()
				notifyViewChange(TUIViewPatch{SetLayout: true, Layout: layoutMode.String()})
				statusMsg = formatLayoutStatus(layoutMode)
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyResetView:
				resetIdx := 0
				if defProv := strings.ToLower(strings.TrimSpace(opts.DefaultFilter)); defProv != "" {
					for i, f := range filters {
						if f.key == defProv && len(filterSlotsByProvider(slots, f.key)) > 0 {
							resetIdx = i
							break
						}
					}
				}
				filterIdx = resetIdx
				filterQuery = ""
				cursor = 0
				sortMode = tuiSortDefault
				layoutMode = defaultTUILayoutMode()
				notifyViewChange(TUIViewPatch{
					SetLayout: true, Layout: "",
					SetTab: true, Tab: "",
					SetSort: true, Sort: "",
				})
				statusMsg = formatResetViewStatus(filters[filterIdx].label)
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
			case keyHelp:
				inputMode = tuiModeHelp
				statusMsg = ""
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyUp:
				if len(visible) > 0 {
					cursor = (cursor - 1 + len(visible)) % len(visible)
				}
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyDown:
				if len(visible) > 0 {
					cursor = (cursor + 1) % len(visible)
				}
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyPageUp:
				if len(visible) > 0 {
					step := lastLayout.visibleAccounts
					if step < 1 {
						step = 1
					}
					cursor -= step
					if cursor < 0 {
						cursor = 0
					}
				}
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyPageDown:
				if len(visible) > 0 {
					step := lastLayout.visibleAccounts
					if step < 1 {
						step = 1
					}
					cursor += step
					if cursor >= len(visible) {
						cursor = len(visible) - 1
					}
				}
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyHome:
				cursor = 0
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyEnd:
				if len(visible) > 0 {
					cursor = len(visible) - 1
				}
				clearIdleStatusLocked()
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyTab:
				filterIdx = (filterIdx + 1) % len(filters)
				cursor = 0
				notifyTabChange(filters[filterIdx].key)
				if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
					statusMsg = "Tab: " + filters[filterIdx].label + " (SUBHOP_TUI_TAB overrides saved config)"
				} else {
					clearIdleStatusLocked()
				}
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyShiftTab:
				filterIdx = (filterIdx - 1 + len(filters)) % len(filters)
				cursor = 0
				notifyTabChange(filters[filterIdx].key)
				if strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB")) != "" {
					statusMsg = "Tab: " + filters[filterIdx].label + " (SUBHOP_TUI_TAB overrides saved config)"
				} else {
					clearIdleStatusLocked()
				}
				drawLocked(statusMsg)
				drawMu.Unlock()
			case keyJump:
				if ev.num >= 1 && ev.num <= len(visible) {
					cursor = ev.num - 1
					clearIdleStatusLocked()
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
					startActionLocked("Reloading stalled agy/codex panes...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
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
					if actionBusy {
						drawMu.Unlock()
						continue
					}
					actionBusy = true
					slotsCopy := append([]provider.Slot(nil), slots...)
					prov := targetProv
					statusMsg = "Selecting best " + prov + " account..."
					drawLocked(statusMsg)
					bgWG.Add(1)
					go func() {
						defer bgWG.Done()
						bestSlot, reasonMsg, berr := opts.ResolveBest(bgCtx, prov, slotsCopy)
						select {
						case bestResCh <- bestResolveResult{slot: bestSlot, reason: reasonMsg, err: berr}:
						case <-bgCtx.Done():
						}
					}()
					drawMu.Unlock()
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
		case res := <-bestResCh:
			drawMu.Lock()
			actionBusy = false
			if closed {
				drawMu.Unlock()
				return provider.Slot{}, ErrSelectionCancelled
			}
			if res.err != nil {
				statusMsg = "Best failed: " + ScrubError(res.err)
				drawLocked(statusMsg)
				drawMu.Unlock()
			} else if res.slot.Record.ID == "" {
				statusMsg = res.reason
				drawLocked(statusMsg)
				drawMu.Unlock()
			} else {
				clearAndCloseLocked()
				drawMu.Unlock()
				return res.slot, nil
			}
		case <-resizeCh:
			func() {
				drawMu.Lock()
				defer drawMu.Unlock()
				pressedTarget = nil
				lastRenderedFrame = ""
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
