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
			if i+1 < len(data) && data[i+1] == '[' {
				// Parse full CSI sequence: ESC [ (0x30..0x3f)* (0x20..0x2f)* (0x40..0x7e)
				// so multi-byte sequences (PageUp \x1b[5~, Shift+Arrow \x1b[1;2A, mouse)
				// never spill trailing digits into keyJump.
				j := i + 2
				for j < len(data) && data[j] >= 0x30 && data[j] <= 0x3f {
					j++
				}
				for j < len(data) && data[j] >= 0x20 && data[j] <= 0x2f {
					j++
				}
				if j < len(data) && data[j] >= 0x40 && data[j] <= 0x7e {
					finalByte := data[j]
					if j == i+2 {
						switch finalByte {
						case 'A':
							events = append(events, keyEvent{kind: keyUp})
						case 'B':
							events = append(events, keyEvent{kind: keyDown})
						case 'C':
							events = append(events, keyEvent{kind: keyTab})
						case 'D', 'Z':
							events = append(events, keyEvent{kind: keyShiftTab})
						}
					}
					i = j + 1
					continue
				}
				i = j
				continue
			}
			if i+2 < len(data) && data[i+1] == 'O' {
				switch data[i+2] {
				case 'A':
					events = append(events, keyEvent{kind: keyUp})
				case 'B':
					events = append(events, keyEvent{kind: keyDown})
				case 'C':
					events = append(events, keyEvent{kind: keyTab})
				case 'D':
					events = append(events, keyEvent{kind: keyShiftTab})
				}
				i += 3
				continue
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
		case b == 'r':
			events = append(events, keyEvent{kind: keyRefresh})
		case b == 'R':
			events = append(events, keyEvent{kind: keyReload})
		case b == 'b' || b == 'B':
			events = append(events, keyEvent{kind: keyBest})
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

type tuiFrameMeta struct {
	HeaderTitle string
	PaneSummary PaneSummary
	Persistent  bool
	HasReload   bool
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
	visible := filterSlotsByProvider(slots, filters[filterIdx].key)
	ruleWidth := termWidth
	if ruleWidth > 78 {
		ruleWidth = 78
	}
	if ruleWidth < 40 {
		ruleWidth = 40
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

	var headerLines []string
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
	header := fmt.Sprintf("%s%s%s  %s  %s(%d %s)%s",
		p.bold+p.cyan, title, p.reset,
		strings.Join(tabParts, " "),
		p.dim, len(visible), acctWord, p.reset,
	)
	headerLines = append(headerLines, header, rule)

	var footerLines []string
	footerLines = append(footerLines, rule)
	if badge := FormatPaneBadge(meta.PaneSummary, p); badge != "" {
		muxTag := ""
		if meta.PaneSummary.MuxName != "" {
			muxTag = fmt.Sprintf("%s[%s]%s ", p.dim, meta.PaneSummary.MuxName, p.reset)
		}
		footerLines = append(footerLines, fmt.Sprintf("%ssessions:%s %s%s", p.dim, p.reset, muxTag, badge))
	}
	if statusMsg != "" {
		footerLines = append(footerLines, fmt.Sprintf("%s%s%s", p.cyan, statusMsg, p.reset))
	}
	switch {
	case meta.Persistent:
		footerLines = append(footerLines, fmt.Sprintf("%s↑/↓ (j/k) move · Enter switch · b best · r refresh · R reload · Tab filter · q/Esc quit%s", p.dim, p.reset))
	case meta.HasReload:
		footerLines = append(footerLines, fmt.Sprintf("%s↑/↓ (j/k) move · Enter switch · r refresh · R reload · Tab filter · 1-9 jump · q/Esc cancel%s", p.dim, p.reset))
	default:
		footerLines = append(footerLines, fmt.Sprintf("%s↑/↓ (j/k) move · Enter switch · r refresh · Tab filter · 1-9 jump · q/Esc cancel%s", p.dim, p.reset))
	}

	// Build each account block so we can window cleanly around cursor when terminal height is tight.
	blocks := make([][]string, len(visible))
	for i, s := range visible {
		selected := i == cursor
		pointer := " "
		nameStyle := p.dim
		if s.Active {
			nameStyle = ""
		}
		if selected {
			pointer = p.cyan + p.bold + "▸" + p.reset
			nameStyle = p.bold
		}
		provTag := RenderProviderTag(s.Record.Provider, p)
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
		blk := make([]string, 0, 5)
		blk = append(blk, row)
		blk = append(blk, RenderQuotaLines(s.Record.Provider, s.Quota, p, now, "     ")...)
		blocks[i] = blk
	}

	var bodyLines []string
	if len(blocks) == 0 {
		bodyLines = append(bodyLines, fmt.Sprintf("  %sNo accounts for %s (press Tab to switch filter)%s", p.dim, filters[filterIdx].label, p.reset))
	} else {
		startIdx, endIdx := 0, len(blocks)
		if termHeight > 0 {
			chromeRows := physicalRows(headerLines, termWidth) + physicalRows(footerLines, termWidth)
			budget := termHeight - chromeRows
			if budget < 4 {
				budget = 4
			}
			totalBodyRows := 0
			for i, b := range blocks {
				totalBodyRows += physicalRows(b, termWidth)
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
				used := physicalRows(blocks[cur], termWidth)
				for {
					expanded := false
					if endIdx < len(blocks) {
						cost := physicalRows(blocks[endIdx], termWidth) + 1
						if used+cost <= winBudget {
							used += cost
							endIdx++
							expanded = true
						}
					}
					if startIdx > 0 {
						cost := physicalRows(blocks[startIdx-1], termWidth) + 1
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
			bodyLines = append(bodyLines, fmt.Sprintf("  %s↑ %d more above%s", p.dim, startIdx, p.reset))
		}
		for i := startIdx; i < endIdx; i++ {
			bodyLines = append(bodyLines, blocks[i]...)
			if i < endIdx-1 {
				bodyLines = append(bodyLines, "")
			}
		}
		if endIdx < len(blocks) {
			bodyLines = append(bodyLines, fmt.Sprintf("  %s↓ %d more below%s", p.dim, len(blocks)-endIdx, p.reset))
		}
	}

	lines := make([]string, 0, len(headerLines)+len(bodyLines)+len(footerLines))
	lines = append(lines, headerLines...)
	lines = append(lines, bodyLines...)
	lines = append(lines, footerLines...)
	return strings.Join(lines, "\r\n"), physicalRows(lines, termWidth)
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

	var restoreOnce sync.Once
	restoreTerm := func() {
		restoreOnce.Do(func() {
			_, _ = fmt.Fprint(out, "\x1b[?25h\x1b[?1049l")
			restoreRaw()
		})
	}
	defer restoreTerm()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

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
	visible := filterSlotsByProvider(slots, filters[filterIdx].key)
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
	)

	drawLocked := func(msg string) {
		if closed {
			return
		}
		var sb strings.Builder
		sb.WriteString("\x1b[H\x1b[J")
		tw, th := terminalSize(out, in)
		meta := tuiFrameMeta{
			HeaderTitle: opts.HeaderTitle,
			PaneSummary: paneSummary,
			Persistent:  opts.Persistent,
			HasReload:   opts.ReloadPanes != nil,
		}
		frame, _ := renderTUIFrame(slots, filters, filterIdx, cursor, msg, meta, pal, nowFn().UTC(), tw, th)
		sb.WriteString(frame)
		_, _ = io.WriteString(out, sb.String())
	}
	clearAndCloseLocked := func() {
		if closed {
			return
		}
		closed = true
	}

	_, _ = fmt.Fprint(out, "\x1b[?1049h\x1b[?25l")
	drawMu.Lock()
	drawLocked(statusMsg)
	drawMu.Unlock()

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
					slots = updated
					vis := filterSlotsByProvider(slots, filters[filterIdx].key)
					if cursor >= len(vis) {
						cursor = 0
					}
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
				slots = updatedSlots
				vis := filterSlotsByProvider(slots, filters[filterIdx].key)
				if cursor >= len(vis) {
					cursor = 0
				}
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
		drawMu.Lock()
		cancelActiveFetchLocked()
		drawMu.Unlock()
		bgWG.Wait()
	}()

	if opts.InitialFetch != nil {
		drawMu.Lock()
		startFetchLocked(opts.InitialFetch, "Loading live quotas...", "", "Quota fetch failed: ")
		drawMu.Unlock()
	}
	startPaneProbe()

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
						slots = updated
						vis := filterSlotsByProvider(slots, filters[filterIdx].key)
						if cursor >= len(vis) {
							cursor = 0
						}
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
	inputCh := make(chan inputChunk, 4)
	go func() {
		buf := make([]byte, 32)
		for {
			n, readErr := in.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case inputCh <- inputChunk{data: cp}:
				case <-bgCtx.Done():
					return
				}
			}
			if readErr != nil {
				select {
				case inputCh <- inputChunk{err: readErr}:
				case <-bgCtx.Done():
				}
				return
			}
		}
	}()

	for {
		var chunk inputChunk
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
		case chunk = <-inputCh:
		}

		if chunk.err != nil {
			drawMu.Lock()
			clearAndCloseLocked()
			drawMu.Unlock()
			if errors.Is(chunk.err, io.EOF) {
				return provider.Slot{}, ErrSelectionCancelled
			}
			return provider.Slot{}, fmt.Errorf("read input: %w", chunk.err)
		}
		if len(chunk.data) == 0 {
			continue
		}

		events := parseKeyEvents(chunk.data)
		for _, ev := range events {
			drawMu.Lock()
			visible = filterSlotsByProvider(slots, filters[filterIdx].key)
			switch ev.kind {
			case keyCancel:
				clearAndCloseLocked()
				drawMu.Unlock()
				return provider.Slot{}, ErrSelectionCancelled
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
				if opts.Persistent && opts.OnBest != nil {
					targetProv := filters[filterIdx].key
					if targetProv == "" && len(visible) > 0 && cursor >= 0 && cursor < len(visible) {
						targetProv = visible[cursor].Record.Provider
					}
					if targetProv != "" {
						prov := targetProv
						startActionLocked("Selecting best "+prov+" account...", func(actx context.Context) (string, []provider.Slot, *PaneSummary, error) {
							msg, updated, berr := opts.OnBest(actx, prov)
							return msg, updated, nil, berr
						})
					}
				}
				drawMu.Unlock()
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
						return picked, nil
					}
				} else {
					drawMu.Unlock()
				}
			default:
				drawMu.Unlock()
			}
		}
	}
}
