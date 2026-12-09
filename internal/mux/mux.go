package mux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultContinuationPrompt is sent to a resumed agy session unless overridden or disabled.
const DefaultContinuationPrompt = "this session was restarted, please continue where you left off"

const (
	defaultExitTimeout   = 12 * time.Second
	defaultResumeTimeout = 20 * time.Second
	defaultPollInterval  = 250 * time.Millisecond
	defaultSettleDelay   = 200 * time.Millisecond
	defaultSendDelay     = 80 * time.Millisecond
	maxReloadConcurrency = 4
)

// Key represents a named terminal key press sent through a multiplexer.
type Key string

const (
	KeyEnter  Key = "enter"
	KeyEscape Key = "escape"
	KeyCtrlC  Key = "ctrl+c"
)

// PaneState classifies what is currently running inside a multiplexer pane/block.
type PaneState string

const (
	StateIdle  PaneState = "idle"
	StateBusy  PaneState = "busy"
	StateSelf  PaneState = "self"
	StateOther PaneState = "other"
)

// ReloadStatus describes the outcome for a single inspected pane.
type ReloadStatus string

const (
	StatusReloaded    ReloadStatus = "reloaded"
	StatusWouldReload ReloadStatus = "would_reload"
	StatusSkipped     ReloadStatus = "skipped"
	StatusFailed      ReloadStatus = "failed"
)

// Pane describes a single terminal block (rex) or pane (tmux).
type Pane struct {
	ID             string `json:"pane_id"`
	Session        string `json:"session"`
	SessionID      string `json:"session_id,omitempty"`
	Window         string `json:"window,omitempty"`
	Label          string `json:"label,omitempty"`
	CurrentCommand string `json:"current_command,omitempty"`
	CurrentPath    string `json:"current_path,omitempty"`
	PID            int    `json:"pid,omitempty"`
	ForegroundPID  int    `json:"foreground_pid,omitempty"`
	TTY            string `json:"tty,omitempty"`
	IsSelf         bool   `json:"is_self,omitempty"`
	InCopyMode     bool   `json:"in_copy_mode,omitempty"`
}

// ProcInfo holds OS-level process metadata discovered for a pane before reload.
type ProcInfo struct {
	PID           int
	Argv          []string
	ManagedByRun  bool // true when agy is running under `subhop run agy` isolated profile
	ConfirmedNonA bool // true when foreground process is locally readable and confirmed NOT agy
}

// BlockProcessInspector is an optional interface implemented by multiplexers (e.g. rex)
// that can report the shell and foreground PIDs for a pane directly.
type BlockProcessInspector interface {
	InspectBlockPIDs(ctx context.Context, paneID string) (shellPID int, foregroundPID int)
}

// PaneAnalysis is the classified screen state of a Pane.
type PaneAnalysis struct {
	State       PaneState
	ScreenState PaneState // underlying idle/busy/other state independent of IsSelf
	ModalOpen   bool      // true if an esc-dismissible modal or toast is visible
	Reason      string
}

// Multiplexer abstracts terminal multiplexer operations (rex, tmux, or test doubles).
type Multiplexer interface {
	Name() string
	ListPanes(ctx context.Context, sessionFilter string) ([]Pane, error)
	Capture(ctx context.Context, paneID string) (string, error)
	SendText(ctx context.Context, paneID string, text string) error
	SendKey(ctx context.Context, paneID string, key Key) error
}

// ReloadOptions controls pane selection, interruption, timeouts, and continuation prompting.
type ReloadOptions struct {
	Provider      string // "agy" (default) or "codex"
	Session       string
	PaneIDs       []string
	Force         bool
	IncludeSelf   bool
	Prompt        string
	NoPrompt      bool
	DryRun        bool
	Timeout       time.Duration
	ExitTimeout   time.Duration
	ResumeTimeout time.Duration
	PollInterval  time.Duration
	SettleDelay   time.Duration
	SendDelay     time.Duration
	// InspectArgv optionally overrides OS process argv inspection for deterministic tests.
	InspectArgv func(ctx context.Context, muxName string, pane Pane) ([]string, error)
	// BeforeRelaunch optionally synchronizes with an in-flight account switch lock before relaunching.
	BeforeRelaunch func(ctx context.Context) error
}

// PaneResult captures the outcome of inspecting or reloading one pane.
type PaneResult struct {
	PaneID          string       `json:"pane_id"`
	Session         string       `json:"session"`
	Window          string       `json:"window,omitempty"`
	Label           string       `json:"label,omitempty"`
	State           PaneState    `json:"state"`
	Status          ReloadStatus `json:"status"`
	ConversationID  string       `json:"conversation_id,omitempty"`
	PreservedFlags  []string     `json:"preserved_flags,omitempty"`
	RelaunchCommand string       `json:"relaunch_command,omitempty"`
	PromptSent      bool         `json:"prompt_sent,omitempty"`
	Reason          string       `json:"reason,omitempty"`
	Error           string       `json:"error,omitempty"`
	DurationMs      int64        `json:"duration_ms"`
}

// Summary aggregates per-pane outcomes across a reload run.
type Summary struct {
	TotalPanes   int `json:"total_panes"`
	AgyPanes     int `json:"agy_panes"`
	MatchedPanes int `json:"matched_panes,omitempty"`
	Reloaded     int `json:"reloaded"`
	WouldReload  int `json:"would_reload"`
	Skipped      int `json:"skipped"`
	Failed       int `json:"failed"`
}

// Report is the full structured output of ReloadAll.
type Report struct {
	Provider string       `json:"provider,omitempty"`
	Mux      string       `json:"mux"`
	DryRun   bool         `json:"dry_run"`
	Summary  Summary      `json:"summary"`
	Results  []PaneResult `json:"results"`
}

var (
	ansiPattern     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	strictUUIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	convLinePattern = regexp.MustCompile(`^\s*agy\s+--conversation=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*$`)
	horizontalRule  = strings.Repeat("─", 10)
	brailleSpinners = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏⡿⣟⣯⣷⣾⣽⣻⢿"
)

// Open returns a Multiplexer for kind ("auto", "rex", or "tmux").
func Open(ctx context.Context, kind string, getenv func(string) string) (Multiplexer, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" {
		k = "auto"
	}

	switch k {
	case "rex":
		bin, err := exec.LookPath("rex")
		if err != nil {
			return nil, fmt.Errorf("rex binary not found in PATH: %w", err)
		}
		return NewRex(bin, getenv), nil
	case "tmux":
		bin, err := exec.LookPath("tmux")
		if err != nil {
			return nil, fmt.Errorf("tmux binary not found in PATH: %w", err)
		}
		return NewTmux(bin, getenv), nil
	case "auto":
		return detectAuto(ctx, getenv)
	default:
		return nil, fmt.Errorf("unsupported multiplexer %q (expected auto, rex, or tmux)", kind)
	}
}

func detectAuto(ctx context.Context, getenv func(string) string) (Multiplexer, error) {
	rexBin, rexErr := exec.LookPath("rex")
	tmuxBin, tmuxErr := exec.LookPath("tmux")

	if strings.TrimSpace(getenv("REX_BLOCK")) != "" && rexErr == nil {
		return NewRex(rexBin, getenv), nil
	}
	if (strings.TrimSpace(getenv("TMUX_PANE")) != "" || strings.TrimSpace(getenv("TMUX")) != "") && tmuxErr == nil {
		return NewTmux(tmuxBin, getenv), nil
	}

	// Outside both environments, prefer whichever multiplexer has live sessions/panes.
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if rexErr == nil {
		r := NewRex(rexBin, getenv)
		if panes, err := r.ListPanes(probeCtx, ""); err == nil && len(panes) > 0 {
			return r, nil
		}
	}
	if tmuxErr == nil {
		tm := NewTmux(tmuxBin, getenv)
		if panes, err := tm.ListPanes(probeCtx, ""); err == nil && len(panes) > 0 {
			return tm, nil
		}
	}
	if rexErr == nil {
		return NewRex(rexBin, getenv), nil
	}
	if tmuxErr == nil {
		return NewTmux(tmuxBin, getenv), nil
	}
	return nil, errors.New("no supported terminal multiplexer found (install rex or tmux, or specify --mux)")
}

// StripANSI removes terminal CSI and OSC escape sequences from captured text.
func StripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}

// IsValidUUID reports whether s is a strict canonical 36-character hex UUID.
func IsValidUUID(s string) bool {
	return strictUUIDRe.MatchString(s)
}

// ExtractConversationID extracts the last strict agy --conversation=<uuid> line from capture.
// Any line containing extra characters, shell metacharacters, or non-UUID values is rejected.
func ExtractConversationID(capture string) (string, bool) {
	matches := extractAllConversationMatches(capture)
	if len(matches) == 0 {
		return "", false
	}
	return matches[len(matches)-1].id, true
}

type convMatch struct {
	id        string
	lineIndex int
}

func extractAllConversationMatches(capture string) []convMatch {
	lines := nonEmptyLines(capture)
	var matches []convMatch
	for idx := 0; idx < len(lines); idx++ {
		line := lines[idx]
		m := convLinePattern.FindStringSubmatch(line)
		if len(m) == 2 && IsValidUUID(m[1]) {
			matches = append(matches, convMatch{id: m[1], lineIndex: idx})
			continue
		}
		// Handle narrow panes (<55 columns) where `agy --conversation=<uuid>` soft-wraps onto the next line.
		if strings.HasPrefix(line, "agy --conversation=") && idx+1 < len(lines) && len(line) < 56 {
			joined := line + lines[idx+1]
			if jm := convLinePattern.FindStringSubmatch(joined); len(jm) == 2 && IsValidUUID(jm[1]) {
				matches = append(matches, convMatch{id: jm[1], lineIndex: idx + 1})
				idx++
			}
		}
	}
	return matches
}

func nonEmptyLines(capture string) []string {
	cleaned := strings.ReplaceAll(StripANSI(capture), "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	raw := strings.Split(cleaned, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ClassifyPane inspects a terminal screen capture and determines whether the pane
// is running agy (idle or busy), is the caller's own block/pane, or is another program.
func ClassifyPane(pane Pane, capture string) PaneAnalysis {
	lines := nonEmptyLines(capture)
	if len(lines) == 0 {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "empty pane"}
	}

	tail := tailSlice(lines, 30)
	bottom := tailSlice(lines, 12)
	last6 := tailSlice(lines, 6)
	last2 := tailSlice(lines, 2)

	// Folder trust prompt appears before any conversation exists; never treat as reloadable.
	for _, l := range bottom {
		if strings.Contains(l, "Do you trust the contents of this project?") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy trust prompt"}
		}
	}

	// If agy just printed its exit resume banner at the bottom of the screen, it has exited to shell.
	for _, l := range last6 {
		if convLinePattern.MatchString(l) || strings.Contains(l, "Resume with -c") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy exited to shell"}
		}
	}

	hasShortcuts := containsAnyFold(last2, "? for shortcuts")
	hasCancel := containsAnyFold(last2, "esc to cancel")
	hasModalClose := containsAnyFold(last2, "esc close", "esc to close", "esc back")
	hasToastDismiss := containsAnyFold(bottom, "esc to dismiss")
	hasModel := hasModelIndicator(last2)
	hasInputBox := hasAgyInputBoxAtBottom(tailSlice(lines, 6))
	hasSpinner := hasBusySpinner(tailSlice(bottom, 10))
	hasActiveWork := hasActiveWorkSpinner(tailSlice(bottom, 10))
	hasRetrySpin := hasRetryingSpinner(tailSlice(bottom, 10))
	hasQuotaStall := isQuotaStalled(tailSlice(lines, 8))
	hasHardQuotaStall := isHardQuotaStalled(tailSlice(lines, 8))

	// Reject Claude Code panes that share "? for shortcuts" / horizontal rules without agy chrome.
	if isClaudeCodeScreen(bottom) && !hasAgyHeader(tail) && !hasAgyModelIndicator(last2) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "claude code pane (not agy)"}
	}

	isAgy := hasShortcuts || hasCancel || hasModalClose || (hasInputBox && (hasModel || hasToastDismiss || hasAgyHeader(tail))) || (hasQuotaStall && (hasModel || hasInputBox || hasToastDismiss || containsAnyFold(last2, "navigate", "esc")))

	if !isAgy {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not an agy pane"}
	}

	var screenState PaneState
	var reason string
	modalOpen := hasModalClose || hasToastDismiss

	// Never treat an actively generating/running agy pane as quota-stalled just
	// because conversation output mentions "rate limit" or "usage limit".
	quotaStalledReloadable := false
	switch {
	case hasActiveWork:
		quotaStalledReloadable = false
	case hasRetrySpin && hasQuotaStall:
		quotaStalledReloadable = true
	case hasHardQuotaStall && !hasActiveWork:
		quotaStalledReloadable = true
	case hasQuotaStall && !hasCancel && !hasSpinner:
		quotaStalledReloadable = true
	}

	switch {
	case quotaStalledReloadable:
		screenState = StateIdle
		reason = "agy quota-stalled (reloadable)"
		if hasCancel || hasModalClose || hasToastDismiss || containsAnyFold(last2, "navigate", "esc") {
			modalOpen = true
		}
	case hasCancel || hasSpinner:
		screenState = StateBusy
		reason = "agy actively streaming or running tools"
	case hasModalClose:
		screenState = StateIdle
		reason = "agy modal open"
	case hasShortcuts || hasInputBox:
		screenState = StateIdle
		reason = "agy idle at prompt"
	default:
		screenState = StateBusy
		reason = "agy state indeterminate"
	}

	state := screenState
	if pane.IsSelf {
		state = StateSelf
		reason = "self agy pane (" + string(screenState) + ")"
	}
	return PaneAnalysis{
		State:       state,
		ScreenState: screenState,
		ModalOpen:   modalOpen,
		Reason:      reason,
	}
}

func tailSlice(lines []string, n int) []string {
	if len(lines) <= n {
		return lines
	}
	return lines[len(lines)-n:]
}

func containsAnyFold(lines []string, substrs ...string) bool {
	for _, line := range lines {
		low := strings.ToLower(line)
		for _, sub := range substrs {
			if strings.Contains(low, strings.ToLower(sub)) {
				return true
			}
		}
	}
	return false
}

func hasModelIndicator(lines []string) bool {
	for _, line := range lines {
		low := strings.ToLower(line)
		if strings.Contains(low, "gemini ") ||
			strings.Contains(low, "claude ") ||
			strings.Contains(low, "gpt-") ||
			strings.Contains(low, "· high") ||
			strings.Contains(low, "· medium") ||
			strings.Contains(low, "· low") {
			return true
		}
	}
	return false
}

func hasAgyModelIndicator(lines []string) bool {
	for _, line := range lines {
		low := strings.ToLower(line)
		if strings.Contains(low, "gemini ") ||
			strings.Contains(low, "· high") ||
			strings.Contains(low, "· medium") ||
			strings.Contains(low, "· low") {
			return true
		}
	}
	return false
}

func isClaudeCodeScreen(lines []string) bool {
	return containsAnyFold(
		lines,
		"claude code",
		"bypass permissions on",
		"shift+tab to cycle",
		"accept edits on",
		"plan mode on",
		"esc to interrupt",
	)
}

func hasAgyHeader(lines []string) bool {
	for _, line := range lines {
		if strings.Contains(line, "Antigravity CLI") {
			return true
		}
	}
	return false
}

// hasAgyInputBoxAtBottom matches agy's horizontal-rule framed `>` prompt at the bottom of the viewport
// while rejecting shell prompts like `> $`.
func hasAgyInputBoxAtBottom(lines []string) bool {
	firstRule := -1
	for i, line := range lines {
		if strings.Contains(line, horizontalRule) {
			if firstRule >= 0 && i > firstRule+1 && len(lines)-1-i <= 2 {
				for j := firstRule + 1; j < i; j++ {
					t := strings.TrimSpace(lines[j])
					if t == ">" || strings.HasPrefix(t, "> ") {
						// Reject shell prompts like "> $".
						if strings.HasPrefix(t, "> $") || strings.HasPrefix(t, "> #") {
							continue
						}
						return true
					}
				}
			}
			firstRule = i
		}
	}
	return false
}

func hasBusySpinner(lines []string) bool {
	for _, line := range lines {
		if isSpinnerLine(line) {
			return true
		}
	}
	return false
}

func hasActiveWorkSpinner(lines []string) bool {
	for _, line := range lines {
		if isSpinnerLine(line) && !strings.Contains(strings.ToLower(line), "retry") {
			return true
		}
	}
	return false
}

func hasRetryingSpinner(lines []string) bool {
	for _, line := range lines {
		if isSpinnerLine(line) && strings.Contains(strings.ToLower(line), "retry") {
			return true
		}
	}
	return false
}

func isSpinnerLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	var first rune
	for _, r := range trimmed {
		first = r
		break
	}
	return strings.ContainsRune(brailleSpinners, first)
}

func isHardQuotaStalled(lines []string) bool {
	return containsAnyFold(
		lines,
		"resource_exhausted",
		"model_capacity_exhausted",
		"exhausted your capacity",
		"capacity exhausted",
		"error: quota exceeded",
		"quota exhausted",
		"out of quota",
		"no quota remaining",
	)
}

func isQuotaStalled(lines []string) bool {
	return containsAnyFold(
		lines,
		"quota exceeded",
		"quota exhausted",
		"quota limit",
		"model quota",
		"usage limit",
		"rate limit",
		"resource_exhausted",
		"model_capacity_exhausted",
		"exhausted your capacity",
		"capacity exhausted",
		"reached your",
		"hit your limit",
		"limit reached",
		"out of quota",
		"no quota remaining",
		"weekly limit",
		"5-hour limit",
		"credit limit",
	)
}

func (o ReloadOptions) normalized() ReloadOptions {
	out := o
	out.Provider = normalizeMuxProvider(out.Provider)
	if out.Timeout > 0 {
		if out.ExitTimeout <= 0 {
			out.ExitTimeout = out.Timeout * 2 / 5
			if out.ExitTimeout <= 0 {
				out.ExitTimeout = out.Timeout / 2
			}
		}
		if out.ResumeTimeout <= 0 {
			out.ResumeTimeout = out.Timeout - out.ExitTimeout
			if out.ResumeTimeout <= 0 {
				out.ResumeTimeout = out.Timeout / 2
			}
		}
	}
	if out.ExitTimeout <= 0 {
		out.ExitTimeout = defaultExitTimeout
	}
	if out.ResumeTimeout <= 0 {
		out.ResumeTimeout = defaultResumeTimeout
	}
	if out.PollInterval <= 0 {
		out.PollInterval = defaultPollInterval
	}
	if out.SettleDelay <= 0 {
		out.SettleDelay = defaultSettleDelay
	}
	if out.SendDelay <= 0 {
		out.SendDelay = defaultSendDelay
	}
	if !out.NoPrompt && strings.TrimSpace(out.Prompt) == "" {
		out.Prompt = DefaultContinuationPrompt
	}
	return out
}

// sanitizePrompt collapses newlines and strips control characters so continuation prompts
// cannot prematurely inject Enter, Escape, or Ctrl+C into the terminal.
func sanitizePrompt(prompt string) string {
	var b strings.Builder
	b.Grow(len(prompt))
	prevSpace := false
	for _, r := range prompt {
		if r == '\r' || r == '\n' || r == '\t' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		prevSpace = r == ' '
	}
	return strings.TrimSpace(b.String())
}

// ReloadAll discovers panes from m, filters by opts.Session / opts.PaneIDs, and safely reloads
// eligible agy panes with bounded concurrency while preserving deterministic output order.
func ReloadAll(ctx context.Context, m Multiplexer, opts ReloadOptions) (Report, error) {
	if m == nil {
		return Report{}, errors.New("multiplexer is required")
	}
	opts = opts.normalized()
	panes, err := m.ListPanes(ctx, strings.TrimSpace(opts.Session))
	if err != nil {
		return Report{}, err
	}

	selected, err := filterPanes(dedupePanes(panes), opts.PaneIDs)
	if err != nil {
		return Report{}, err
	}

	report := Report{
		Provider: opts.Provider,
		Mux:      m.Name(),
		DryRun:   opts.DryRun,
		Results:  make([]PaneResult, len(selected)),
	}

	if len(selected) == 0 {
		return report, nil
	}

	sem := make(chan struct{}, maxReloadConcurrency)
	var wg sync.WaitGroup
	for i, p := range selected {
		wg.Add(1)
		go func(idx int, pane Pane) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			report.Results[idx] = ReloadPane(ctx, m, pane, opts)
		}(i, p)
	}
	wg.Wait()

	report.Summary.TotalPanes = len(report.Results)
	for _, res := range report.Results {
		if res.State != StateOther {
			report.Summary.MatchedPanes++
			if opts.Provider == "agy" {
				report.Summary.AgyPanes++
			}
		}
		switch res.Status {
		case StatusReloaded:
			report.Summary.Reloaded++
		case StatusWouldReload:
			report.Summary.WouldReload++
		case StatusSkipped:
			report.Summary.Skipped++
		case StatusFailed:
			report.Summary.Failed++
		}
	}
	return report, nil
}

func filterPanes(panes []Pane, paneIDs []string) ([]Pane, error) {
	if len(paneIDs) == 0 {
		return panes, nil
	}
	want := make(map[string]bool, len(paneIDs))
	matched := make(map[string]bool, len(paneIDs))
	for _, id := range paneIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" {
			want[trimmed] = true
		}
	}
	if len(want) == 0 {
		return panes, nil
	}
	var out []Pane
	for _, p := range panes {
		for w := range want {
			if paneIDMatches(p.ID, w) {
				out = append(out, p)
				matched[w] = true
				break
			}
		}
	}
	var missing []string
	for w := range want {
		if !matched[w] {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("requested pane/block not found: %s", strings.Join(missing, ", "))
	}
	return out, nil
}

func dedupePanes(panes []Pane) []Pane {
	if len(panes) <= 1 {
		return panes
	}
	seen := make(map[string]bool, len(panes))
	out := make([]Pane, 0, len(panes))
	for _, p := range panes {
		if seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	return out
}

func paneIDMatches(fullID, query string) bool {
	if fullID == query {
		return true
	}
	// Only allow prefix matching on rex block UUIDs ("block:..."), never on tmux "%1" vs "%10".
	if strings.HasPrefix(fullID, "block:") {
		trimmedFull := strings.TrimPrefix(fullID, "block:")
		trimmedQuery := strings.TrimPrefix(query, "block:")
		if len(trimmedQuery) >= 4 && strings.HasPrefix(trimmedFull, trimmedQuery) {
			return true
		}
	}
	return false
}

// ReloadPane runs the safe agy reload state machine on a single pane.
func ReloadPane(ctx context.Context, m Multiplexer, pane Pane, opts ReloadOptions) (res PaneResult) {
	start := time.Now()
	opts = opts.normalized()

	paneBudget := opts.Timeout
	if paneBudget <= 0 {
		paneBudget = opts.ExitTimeout + opts.ResumeTimeout + 5*time.Second
	}
	paneCtx, cancel := context.WithTimeout(ctx, paneBudget)
	defer cancel()
	ctx = paneCtx

	res = PaneResult{
		PaneID:  pane.ID,
		Session: pane.Session,
		Window:  pane.Window,
		Label:   pane.Label,
	}
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
	}()

	if pane.InCopyMode {
		res.State = StateOther
		res.Status = StatusSkipped
		res.Reason = "tmux pane is in copy-mode"
		return res
	}

	initialCap, err := m.Capture(ctx, pane.ID)
	if err != nil {
		res.State = StateOther
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("capture pane: %v", err)
		return res
	}

	analysis := classifyPaneForProvider(opts.Provider, pane, initialCap)
	res.State = analysis.State

	if analysis.ScreenState == StateOther {
		res.Status = StatusSkipped
		res.Reason = analysis.Reason
		return res
	}
	if analysis.State == StateSelf && !opts.IncludeSelf {
		res.Status = StatusSkipped
		res.Reason = "self pane (pass --include-self to include)"
		return res
	}
	if analysis.ScreenState == StateBusy && !opts.Force {
		res.Status = StatusSkipped
		res.Reason = opts.Provider + " pane is busy (pass --force or --all to interrupt and reload)"
		return res
	}
	// Capture original process argv BEFORE sending /exit (or for dry-run preview)
	// so every startup flag is preserved.
	inspectPane := pane
	if inspectPane.ForegroundPID == 0 && inspectPane.PID == 0 {
		if bpi, ok := m.(BlockProcessInspector); ok {
			inspectPane.PID, inspectPane.ForegroundPID = bpi.InspectBlockPIDs(ctx, pane.ID)
		}
	}
	var procInfo ProcInfo
	if opts.InspectArgv != nil {
		argv, _ := opts.InspectArgv(ctx, m.Name(), inspectPane)
		procInfo.Argv = argv
	} else {
		procInfo, _ = inspectPaneProcessForProvider(ctx, m.Name(), inspectPane, opts.Provider)
	}
	if procInfo.ConfirmedNonA {
		res.State = StateOther
		res.Status = StatusSkipped
		res.Reason = "foreground process is not " + opts.Provider
		return res
	}
	if procInfo.ManagedByRun {
		res.Status = StatusSkipped
		res.Reason = "managed by subhop run " + opts.Provider + " (handles handoff automatically)"
		return res
	}
	origArgv := procInfo.Argv
	if opts.Provider == "codex" {
		if verr := ValidateCodexReloadArgv(origArgv); verr != nil {
			res.Status = StatusSkipped
			res.Reason = verr.Error()
			return res
		}
	}
	var previewCmd string
	var preservedFlags []string
	if opts.Provider == "codex" {
		previewCmd, preservedFlags = PreviewCodexRelaunchCommand(origArgv)
	} else {
		previewCmd, preservedFlags = PreviewRelaunchCommand(origArgv)
	}
	res.PreservedFlags = preservedFlags

	if opts.DryRun {
		res.RelaunchCommand = previewCmd
		res.Status = StatusWouldReload
		res.Reason = analysis.Reason
		return res
	}

	// Step 1: If busy and --force is set, interrupt cleanly before exiting.
	curCap := initialCap
	curAnalysis := analysis
	if curAnalysis.ScreenState == StateBusy {
		var intErr error
		curCap, curAnalysis, intErr = interruptBusyPane(ctx, m, pane, opts)
		if intErr != nil {
			res.Status = StatusFailed
			res.Error = intErr.Error()
			return res
		}
	}

	// Step 2: Dismiss any open modal or startup toast before typing /exit.
	if curAnalysis.ModalOpen {
		if err := m.SendKey(ctx, pane.ID, KeyEscape); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("dismiss modal: %v", err)
			return res
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if refreshed, rerr := m.Capture(ctx, pane.ID); rerr == nil {
			curCap = refreshed
			if classifyPaneForProvider(opts.Provider, pane, curCap).ModalOpen {
				_ = m.SendKey(ctx, pane.ID, KeyEscape)
				_ = sleepCtx(ctx, opts.SettleDelay)
				if refreshed2, rerr2 := m.Capture(ctx, pane.ID); rerr2 == nil {
					curCap = refreshed2
				}
			}
		}
	}

	// Step 3: Record pre-exit conversation-ID watermark and send /exit + Enter.
	// If the user has unsent draft text in the input box, skip cleanly unless --force
	// so typing /exit does not append to and submit their draft message.
	if hasUnsentDraftForProvider(opts.Provider, curCap) && !opts.Force {
		res.Status = StatusSkipped
		res.Reason = opts.Provider + " input box has unsent draft text (clear it or pass --force)"
		return res
	}
	preMatches := extractAllMatchesForProvider(opts.Provider, curCap)
	preTail := tailFingerprint(curCap)

	if err := m.SendText(ctx, pane.ID, "/exit"); err != nil {
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("send /exit: %v", err)
		return res
	}
	if err := sleepCtx(ctx, opts.SendDelay); err != nil {
		res.Status = StatusFailed
		res.Error = err.Error()
		return res
	}
	if err := m.SendKey(ctx, pane.ID, KeyEnter); err != nil {
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("submit /exit: %v", err)
		return res
	}

	// Step 4: Poll until process exits to shell and extract strict UUID conversation ID.
	convID, exitCleanNoUUID, err := waitForExitAndConversationID(ctx, m, pane, len(preMatches), preTail, opts)
	var relaunchCmd string
	var preserved []string
	usedFallbackContinue := false
	if err != nil {
		if !exitCleanNoUUID {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if opts.Provider == "codex" {
			// Codex exited cleanly without printing a session UUID: resume most recent session.
			var berr error
			relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(origArgv, "")
			if berr != nil {
				res.Status = StatusFailed
				res.Error = berr.Error()
				return res
			}
		} else {
			// agy exited cleanly without printing any conversation UUID (e.g. fresh empty session).
			// Recover with `agy <preserved_flags> -c` so the pane is never left orphaned at bare shell.
			bin, pflags := PreserveAgyArgs(origArgv)
			relaunchCmd = formatRelaunchCommand(bin, pflags, "-c")
			preserved = pflags
			usedFallbackContinue = true
		}
	} else {
		if !IsValidUUID(convID) {
			res.Status = StatusFailed
			res.Error = "refused non-UUID conversation ID"
			return res
		}
		res.ConversationID = convID
		var berr error
		if opts.Provider == "codex" {
			relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(origArgv, convID)
		} else {
			relaunchCmd, preserved, berr = BuildRelaunchCommand(origArgv, convID)
		}
		if berr != nil {
			res.Status = StatusFailed
			res.Error = berr.Error()
			return res
		}
	}

	// Synchronize with any concurrent `subhop use` switch before relaunching agy.
	if opts.BeforeRelaunch != nil {
		if serr := opts.BeforeRelaunch(ctx); serr != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("wait for active switch before relaunch: %v", serr)
			return res
		}
	}

	// Step 5: Relaunch agy with exact conversation ID (or -c fallback) and preserved startup flags.
	res.PreservedFlags = preserved
	res.RelaunchCommand = relaunchCmd
	var sendErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := m.SendText(ctx, pane.ID, relaunchCmd); err != nil {
			sendErr = fmt.Errorf("send relaunch command: %w", err)
			_ = sleepCtx(ctx, opts.SettleDelay)
			continue
		}
		if err := sleepCtx(ctx, opts.SendDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if err := m.SendKey(ctx, pane.ID, KeyEnter); err != nil {
			sendErr = fmt.Errorf("submit relaunch command: %w", err)
			_ = sleepCtx(ctx, opts.SettleDelay)
			continue
		}
		sendErr = nil
		break
	}
	if sendErr != nil {
		res.Status = StatusFailed
		res.Error = sendErr.Error()
		return res
	}

	// Step 6: Wait until agy's idle prompt returns, dismissing any startup toast.
	resumedAnalysis, err := waitForResumePrompt(ctx, m, pane, opts)
	if err != nil {
		res.Status = StatusFailed
		res.Error = err.Error()
		return res
	}
	if resumedAnalysis.ModalOpen {
		if err := m.SendKey(ctx, pane.ID, KeyEscape); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("dismiss startup toast: %v", err)
			return res
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
	}

	// Step 7: Send continuation prompt unless --no-prompt is set (or empty-session fallback).
	if !opts.NoPrompt && !usedFallbackContinue {
		prompt := sanitizePrompt(opts.Prompt)
		if prompt == "" {
			prompt = DefaultContinuationPrompt
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if err := m.SendText(ctx, pane.ID, prompt); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("send continuation prompt: %v", err)
			return res
		}
		if err := sleepCtx(ctx, opts.SendDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if err := m.SendKey(ctx, pane.ID, KeyEnter); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("submit continuation prompt: %v", err)
			return res
		}
		res.PromptSent = true
	}

	res.Status = StatusReloaded
	return res
}

func interruptBusyPane(ctx context.Context, m Multiplexer, pane Pane, opts ReloadOptions) (string, PaneAnalysis, error) {
	if err := m.SendKey(ctx, pane.ID, KeyEscape); err != nil {
		return "", PaneAnalysis{}, fmt.Errorf("send escape to busy pane: %w", err)
	}
	waitLimit := opts.ExitTimeout / 2
	if waitLimit < 2*time.Second {
		waitLimit = 2 * time.Second
	}
	deadline := time.Now().Add(waitLimit)
	sentCtrlC := false
	for {
		if err := sleepCtx(ctx, opts.PollInterval); err != nil {
			return "", PaneAnalysis{}, err
		}
		capText, err := m.Capture(ctx, pane.ID)
		if err != nil {
			return "", PaneAnalysis{}, fmt.Errorf("capture pane after interrupt: %w", err)
		}
		an := classifyPaneForProvider(opts.Provider, pane, capText)
		if an.ScreenState == StateIdle {
			return capText, an, nil
		}
		if !sentCtrlC && time.Now().After(deadline.Add(-waitLimit/2)) {
			if err := m.SendKey(ctx, pane.ID, KeyCtrlC); err != nil {
				return "", PaneAnalysis{}, fmt.Errorf("send ctrl+c to busy pane: %w", err)
			}
			sentCtrlC = true
		}
		if time.Now().After(deadline) {
			return capText, an, fmt.Errorf("busy pane did not interrupt to idle within %s", waitLimit)
		}
	}
}

func hasUnsentDraftInput(capture string) bool {
	lines := nonEmptyLines(capture)
	recent := tailSlice(lines, 6)
	firstRule := -1
	for i, line := range recent {
		if strings.Contains(line, horizontalRule) {
			if firstRule >= 0 && i > firstRule+1 && len(recent)-1-i <= 2 {
				for j := firstRule + 1; j < i; j++ {
					t := strings.TrimSpace(recent[j])
					if strings.HasPrefix(t, "> ") {
						draft := strings.TrimSpace(strings.TrimPrefix(t, ">"))
						low := strings.ToLower(draft)
						if draft == "" || strings.HasPrefix(draft, "$") || strings.HasPrefix(draft, "#") ||
							strings.HasPrefix(low, "type your message") || strings.HasPrefix(low, "ask anything") ||
							strings.HasPrefix(low, "send a message") || strings.HasPrefix(low, "try \"") {
							continue
						}
						return true
					}
				}
			}
			firstRule = i
		}
	}
	return false
}

func hasMalformedConversationLine(capture string) bool {
	lines := nonEmptyLines(capture)
	for _, line := range tailSlice(lines, 25) {
		if strings.Contains(line, "--conversation=") && !convLinePattern.MatchString(line) {
			return true
		}
	}
	return false
}

func tailFingerprint(capture string) string {
	lines := nonEmptyLines(capture)
	return strings.Join(tailSlice(lines, 10), "\n")
}

func waitForExitAndConversationID(
	ctx context.Context,
	m Multiplexer,
	pane Pane,
	preMatchCount int,
	preTail string,
	opts ReloadOptions,
) (string, bool, error) {
	deadline := time.Now().Add(opts.ExitTimeout)
	var shellReturnAt time.Time
	var pendingConvID string
	var pendingSeenAt time.Time
	var lastCap string

	for {
		if err := sleepCtx(ctx, opts.PollInterval); err != nil {
			return "", false, err
		}
		capText, err := m.Capture(ctx, pane.ID)
		if err != nil {
			return "", false, fmt.Errorf("capture pane while waiting for /exit: %w", err)
		}
		lastCap = capText
		an := classifyPaneForProvider(opts.Provider, pane, capText)
		if an.ScreenState == StateOther {
			if shellReturnAt.IsZero() {
				shellReturnAt = time.Now()
			}
			convID, hasPromptLine := extractNewPostExitConversationIDForProvider(opts.Provider, capText, preMatchCount, preTail)
			if convID != "" {
				if hasPromptLine {
					return convID, false, nil
				}
				if pendingConvID == "" {
					pendingConvID = convID
					pendingSeenAt = time.Now()
				} else if time.Since(pendingSeenAt) >= opts.SettleDelay*3 {
					return pendingConvID, false, nil
				}
			} else if time.Since(shellReturnAt) >= opts.SettleDelay*8 && time.Since(shellReturnAt) >= 1500*time.Millisecond {
				if hasMalformedConversationLineForProvider(opts.Provider, capText) {
					return "", false, fmt.Errorf("refused malformed or injected %s resume line after /exit", opts.Provider)
				}
				return "", true, fmt.Errorf("%s exited without printing a valid conversation UUID (empty session or invalid output)", opts.Provider)
			}
		}
		if time.Now().After(deadline) {
			if pendingConvID != "" {
				return pendingConvID, false, nil
			}
			if !shellReturnAt.IsZero() {
				if hasMalformedConversationLineForProvider(opts.Provider, lastCap) {
					return "", false, fmt.Errorf("refused malformed or injected %s resume line after /exit", opts.Provider)
				}
				return "", true, fmt.Errorf("timed out waiting for valid %s resume UUID after /exit", opts.Provider)
			}
			return "", false, fmt.Errorf("timed out after %s waiting for %s to exit", opts.ExitTimeout, opts.Provider)
		}
	}
}

func normalizeMuxProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "codex":
		return "codex"
	default:
		return "agy"
	}
}

func classifyPaneForProvider(prov string, pane Pane, capture string) PaneAnalysis {
	if normalizeMuxProvider(prov) == "codex" {
		return ClassifyCodexPane(pane, capture)
	}
	return ClassifyPane(pane, capture)
}

func extractAllMatchesForProvider(prov, capture string) []convMatch {
	if normalizeMuxProvider(prov) == "codex" {
		return extractAllCodexConversationMatches(capture)
	}
	return extractAllConversationMatches(capture)
}

func hasUnsentDraftForProvider(prov, capture string) bool {
	if normalizeMuxProvider(prov) == "codex" {
		return hasUnsentCodexDraftInput(capture)
	}
	return hasUnsentDraftInput(capture)
}

func hasMalformedConversationLineForProvider(prov, capture string) bool {
	if normalizeMuxProvider(prov) == "codex" {
		return hasMalformedCodexConversationLine(capture)
	}
	return hasMalformedConversationLine(capture)
}

func extractNewPostExitConversationIDForProvider(prov, postCap string, preMatchCount int, preTail string) (string, bool) {
	lines := nonEmptyLines(postCap)
	if len(lines) == 0 {
		return "", false
	}
	allMatches := extractAllMatchesForProvider(prov, postCap)
	if len(allMatches) == 0 {
		return "", false
	}

	last := allMatches[len(allMatches)-1]
	// Restrict to the bottom 25 non-empty lines so historical scrollback cannot leak through.
	if len(lines)-last.lineIndex > 25 {
		return "", false
	}

	isNew := len(allMatches) > preMatchCount
	if !isNew {
		if normalizeMuxProvider(prov) == "codex" {
			if tailFingerprint(postCap) != preTail {
				isNew = true
			}
		} else {
			// Handle bounded scrollback windows (e.g. tmux -S -200) where an older match rolled off.
			lastRuleIdx := -1
			for i := len(lines) - 1; i >= 0; i-- {
				if strings.Contains(lines[i], horizontalRule) {
					lastRuleIdx = i
					break
				}
			}
			if lastRuleIdx >= 0 && last.lineIndex > lastRuleIdx && tailFingerprint(postCap) != preTail {
				isNew = true
			}
		}
	}
	if !isNew {
		return "", false
	}

	hasPromptLine := last.lineIndex < len(lines)-1
	return last.id, hasPromptLine
}

func waitForResumePrompt(ctx context.Context, m Multiplexer, pane Pane, opts ReloadOptions) (PaneAnalysis, error) {
	deadline := time.Now().Add(opts.ResumeTimeout)
	for {
		if err := sleepCtx(ctx, opts.PollInterval); err != nil {
			return PaneAnalysis{}, err
		}
		capText, err := m.Capture(ctx, pane.ID)
		if err != nil {
			return PaneAnalysis{}, fmt.Errorf("capture pane while waiting for %s resume: %w", opts.Provider, err)
		}
		an := classifyPaneForProvider(opts.Provider, pane, capText)
		if an.ScreenState == StateIdle {
			return an, nil
		}
		if time.Now().After(deadline) {
			return PaneAnalysis{}, fmt.Errorf("timed out after %s waiting for resumed %s prompt", opts.ResumeTimeout, opts.Provider)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
