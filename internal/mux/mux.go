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
const DefaultContinuationPrompt = "this session was restarted, please continue where you left off, and if you hit quota limits those have likely gone back up now"

const (
	defaultExitTimeout   = 20 * time.Second
	defaultResumeTimeout = 25 * time.Second
	defaultPollInterval  = 250 * time.Millisecond
	defaultSettleDelay   = 200 * time.Millisecond
	defaultSendDelay     = 120 * time.Millisecond
	maxReloadConcurrency = 4
	maxScanConcurrency   = 12
)

// Key represents a named terminal key press sent through a multiplexer.
type Key string

const (
	KeyEnter  Key = "enter"
	KeyEscape Key = "escape"
	KeyCtrlC  Key = "ctrl+c"
	KeyCtrlU  Key = "ctrl+u"
)

// PaneState classifies what is currently running inside a multiplexer pane/block.
type PaneState string

const (
	StateIdle    PaneState = "idle"
	StateStalled PaneState = "stalled"
	StateBusy    PaneState = "busy"
	StateSelf    PaneState = "self"
	StateOther   PaneState = "other"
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

// PaneShellChecker is an optional interface implemented by multiplexers (rex, tmux)
// that can verify whether a pane's live foreground process is an interactive shell.
type PaneShellChecker interface {
	IsPaneIdleAtShell(ctx context.Context, paneID string) (atShell bool, confirmed bool)
}

// PaneAnalysis is the classified screen state of a Pane.
type PaneAnalysis struct {
	State          PaneState
	ScreenState    PaneState // underlying idle/stalled/busy/other state independent of IsSelf
	ModalOpen      bool      // true if an esc-dismissible modal or toast is visible
	SurveyOpen     bool      // true if a single-Escape feedback survey prompt is visible
	BackgroundBusy bool      // true when StateBusy is due to background subagents while prompt is ready
	Reason         string
}

// Multiplexer abstracts terminal multiplexer operations (rex, tmux, or test doubles).
type Multiplexer interface {
	Name() string
	ListPanes(ctx context.Context, sessionFilter string) ([]Pane, error)
	Capture(ctx context.Context, paneID string) (string, error)
	SendText(ctx context.Context, paneID string, text string) error
	SendKey(ctx context.Context, paneID string, key Key) error
}

// RecoveryHint carries pre-exit metadata so a pane that finished exiting to shell
// after an interrupted or timed-out reload can be relaunched safely on a catch-up pass.
type RecoveryHint struct {
	Executable     string
	ConversationID string
	PreservedFlags []string
}

// ReloadOptions controls pane selection, interruption, timeouts, and continuation prompting.
type ReloadOptions struct {
	Provider           string // "agy" (default), "codex", or "grok"
	Session            string
	Panes              []Pane // optional pre-discovered panes snapshot; skips m.ListPanes when non-nil
	PaneIDs            []string
	ExcludePaneIDs     map[string]bool
	Force              bool
	IncludeIdle        bool
	IncludeIdlePaneIDs map[string]bool
	IncludeSelf        bool
	ResumeExited       bool
	RecoverOnly        bool
	RecoveryHints      map[string]RecoveryHint
	Prompt             string
	NoPrompt           bool
	DryRun             bool
	Timeout            time.Duration
	ExitTimeout        time.Duration
	ResumeTimeout      time.Duration
	PollInterval       time.Duration
	SettleDelay        time.Duration
	SendDelay          time.Duration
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
	Executable      string       `json:"executable,omitempty"`
	ConversationID  string       `json:"conversation_id,omitempty"`
	PreservedFlags  []string     `json:"preserved_flags,omitempty"`
	RelaunchCommand string       `json:"relaunch_command,omitempty"`
	ExitSent        bool         `json:"exit_sent,omitempty"`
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
	ansiPattern              = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	strictUUIDRe             = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	convLinePattern          = regexp.MustCompile(`^\s*agy\s+--conversation=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*$`)
	agyResumePrefixRe        = regexp.MustCompile(`(?i)^\s*agy\s+--conversation=`)
	activeSubagentsRe        = regexp.MustCompile(`(?i)\b[1-9]\d*\s+subagent(?:\(s\)|s)?\b`)
	youveReachedQuotaLimitRe = regexp.MustCompile(`(?i)\byou(?:'|\x{2019})?ve reached your\b.{0,48}\bquota limit\b`)
	horizontalRule           = strings.Repeat("─", 10)
	brailleSpinners          = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏⡿⣟⣯⣷⣾⣽⣻⢿"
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
		if r.HasLiveSessions(probeCtx) {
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
	last3 := tailSlice(lines, 3)

	// Folder trust prompt appears before any conversation exists; never treat as reloadable.
	for _, l := range bottom {
		if strings.Contains(l, "Do you trust the contents of this project?") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy trust prompt"}
		}
	}

	// If agy just printed its exit resume banner at the bottom of the screen, it has exited to shell.
	if len(extractAllConversationMatches(strings.Join(last6, "\n"))) > 0 {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy exited to shell"}
	}
	for _, l := range last6 {
		if strings.Contains(l, "Resume with -c") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy exited to shell"}
		}
	}

	footerLines := filterAgyFooterLines(last3)
	hasShortcuts := containsAnyFold(footerLines, "? for shortcuts")
	hasCancel := containsAnyFold(footerLines, "esc to cancel")
	hasStrictModalClose := hasAgyStrictModalFooter(footerLines)
	hasModalClose := hasAgyModalFooter(footerLines)
	hasModel := hasModelIndicator(footerLines)
	box, hasInputBox := findAgyInputBox(lines)

	// Onboarding and Terms of Service screens block before any conversation TUI
	// exists; check after exit banners and active conversation footer chrome so
	// scrollback quoting ToS text never masks an exited or active conversation.
	if !hasInputBox && !hasShortcuts && !hasCancel && hasAgyOnboardingPrompt(tail) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy onboarding/terms prompt"}
	}

	var spinnerWindow []string
	var overlayWindow []string
	var drawerLines []string
	if hasInputBox {
		spinnerWindow = tailSlice(lines[:box.topRule], 6)
		overlayStart := box.topRule - 6
		if overlayStart < 0 {
			overlayStart = 0
		}
		drawerLines = lines[box.botRule+1:]
		drawerFooter := filterAgyFooterLines(drawerLines)
		overlayWindow = make([]string, 0, (box.topRule-overlayStart)+len(drawerFooter))
		overlayWindow = append(overlayWindow, lines[overlayStart:box.topRule]...)
		overlayWindow = append(overlayWindow, drawerFooter...)
	} else {
		spinnerWindow = tailSlice(bottom, 10)
		overlayWindow = filterAgyFooterLines(bottom)
	}

	hasToastDismiss := containsAnyFold(overlayWindow, "esc to dismiss")
	hasFeedbackSurvey := hasAgyFeedbackSurvey(overlayWindow)
	hasSpinner := hasBusySpinner(spinnerWindow)
	hasActiveWork := hasActiveWorkSpinner(spinnerWindow)
	hasRetrySpin := hasRetryingSpinner(spinnerWindow)
	subagentFooter := tailSlice(lines, 2)
	if hasInputBox {
		subagentFooter = drawerLines
	}
	hasSubagents := hasActiveAgySubagents(drawerLines, subagentFooter)

	quotaWindow := extractAgyTrailingTurnLines(lines, box, hasInputBox)
	quotaModalWindow := drawerLines
	if !hasInputBox {
		quotaModalWindow = tailSlice(lines, 16)
	}
	hasQuotaModal := isAgyQuotaModal(quotaModalWindow)
	hasQuotaStall := isQuotaStalled(quotaWindow) || hasQuotaModal
	hasHardQuotaStall := isHardQuotaStalled(quotaWindow) || hasQuotaModal

	// Reject Claude Code panes that share "? for shortcuts" / horizontal rules without agy chrome.
	if isClaudeCodeScreen(bottom) && !hasAgyHeader(tail) && !hasAgyModelIndicator(footerLines) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "claude code pane (not agy)"}
	}

	isAgy := hasShortcuts || hasCancel || hasStrictModalClose || hasQuotaModal || ((hasModalClose || hasInputBox) && (hasModel || hasToastDismiss || hasAgyHeader(tail))) || (hasQuotaStall && (hasModel || hasInputBox || hasToastDismiss))

	if !isAgy {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not an agy pane"}
	}

	var screenState PaneState
	var reason string
	modalOpen := hasModalClose || hasToastDismiss || hasQuotaModal
	surveyOpen := hasFeedbackSurvey
	backgroundBusy := false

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
		screenState = StateStalled
		reason = "agy quota-stalled (reloadable)"
		if hasCancel || hasModalClose || hasToastDismiss {
			modalOpen = true
		}
	case hasCancel || hasSpinner:
		screenState = StateBusy
		reason = "agy actively streaming or running tools"
	case hasSubagents:
		screenState = StateBusy
		backgroundBusy = true
		reason = "agy background subagents running"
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
		State:          state,
		ScreenState:    screenState,
		ModalOpen:      modalOpen,
		SurveyOpen:     surveyOpen,
		BackgroundBusy: backgroundBusy,
		Reason:         reason,
	}
}

func tailSlice(lines []string, n int) []string {
	if len(lines) <= n {
		return lines
	}
	return lines[len(lines)-n:]
}

func filterAgyFooterLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if isAgyDrawerItemLine(line) {
			continue
		}
		out = append(out, line)
	}
	return out
}

func isAgyDrawerItemLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	for _, prefix := range []string{"●", "○", "✓", "✗", "▸", "▾", "└", "├", "│", "↳", "↻"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func hasAgyStrictModalFooter(lines []string) bool {
	return containsAnyFold(
		lines,
		"esc close",
		"esc to close",
		"esc back",
		"esc to go back",
		"esc to step back",
	)
}

func hasAgyModalFooter(lines []string) bool {
	return hasAgyStrictModalFooter(lines) || containsAnyFold(
		lines,
		"esc cancel",
		"esc dismiss",
		"↑/↓ navigate",
	)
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
			strings.Contains(low, "orchestrator (") ||
			strings.Contains(low, "claude ") ||
			strings.Contains(low, "gpt-") ||
			strings.Contains(low, "· xhigh") ||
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
			strings.Contains(low, "orchestrator (") ||
			strings.Contains(low, "· xhigh") ||
			strings.Contains(low, "· high") ||
			strings.Contains(low, "· medium") ||
			strings.Contains(low, "· low") {
			return true
		}
	}
	return false
}

func isAgyQuotaModal(lines []string) bool {
	if len(lines) == 0 || !hasAgyModalFooter(lines) {
		return false
	}
	if containsAnyFold(lines, "quota limit reached", "antigravity cli  quota limit reached", "antigravity cli quota limit reached") {
		return true
	}
	return containsAnyFold(lines, "add ai credits") && containsAnyFold(lines, "wait until quota resets")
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

func hasAgyOnboardingPrompt(lines []string) bool {
	if hasAgyInputBoxLines(lines) {
		return false
	}
	hasTitle := containsAnyFold(lines,
		"terms of service & data use",
		"choose your color scheme:",
	)
	if !hasTitle {
		return false
	}
	return containsAnyFold(lines,
		"https://antigravity.google/terms",
		"https://cloud.google.com/terms",
		"terms and privacy:",
		"google privacy policy",
		"migration options:",
		"[done]",
		"[previous]",
	)
}

func hasAgyInputBoxLines(lines []string) bool {
	_, ok := findAgyInputBox(lines)
	return ok
}

type agyInputBox struct {
	topRule int
	botRule int
}

// findAgyInputBox locates agy's horizontal-rule framed `>` prompt near the bottom of the
// viewport (tolerating bottom drawers such as active swarm/subagent/task lists and wrapped
// footers) while rejecting shell prompts like `> $` and old prompts buried above replies.
func findAgyInputBox(lines []string) (agyInputBox, bool) {
	if len(lines) < 3 {
		return agyInputBox{}, false
	}
	start := len(lines) - 36
	if start < 0 {
		start = 0
	}
	var rules []int
	for i := start; i < len(lines); i++ {
		if strings.Contains(lines[i], horizontalRule) {
			rules = append(rules, i)
		}
	}
	if len(rules) < 2 {
		return agyInputBox{}, false
	}

	footerLines := filterAgyFooterLines(tailSlice(lines, 3))
	hasStrictModal := hasAgyStrictModalFooter(footerLines)
	hasFooter := containsAnyFold(footerLines, "? for shortcuts", "esc to cancel") || hasAgyModalFooter(footerLines) || hasModelIndicator(footerLines)

	for r := len(rules) - 1; r >= 1; r-- {
		bot := rules[r]
		top := rules[r-1]
		if bot-top < 2 || bot-top > 10 {
			continue
		}
		below := lines[bot+1:]
		modalBelow := hasStrictModal || isAgyQuotaModal(below)
		maxBelow := 16
		if modalBelow {
			maxBelow = 24
		}
		if len(below) > maxBelow {
			continue
		}
		if len(below) > 2 {
			if modalBelow {
				validModal := true
				for _, bl := range below {
					trimmed := strings.TrimSpace(bl)
					if isShellPromptContent(strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))) ||
						strings.Contains(trimmed, "Resume with -c") {
						validModal = false
						break
					}
				}
				if !validModal {
					continue
				}
			} else {
				allChrome := true
				for k, bl := range below {
					if !isAgyBottomChromeLine(bl, len(below)-1-k, hasFooter) {
						allChrome = false
						break
					}
				}
				if !allChrome {
					continue
				}
			}
		}
		for j := top + 1; j < bot; j++ {
			t := strings.TrimSpace(lines[j])
			if t == ">" || strings.HasPrefix(t, "> ") {
				// Reject shell prompts like "> $ " while still allowing drafts like "> $HOME/run".
				if isShellPromptContent(strings.TrimSpace(strings.TrimPrefix(t, ">"))) {
					continue
				}
				return agyInputBox{topRule: top, botRule: bot}, true
			}
		}
	}
	return agyInputBox{}, false
}

func isShellPromptContent(s string) bool {
	return s == "$" || strings.HasPrefix(s, "$ ") || s == "#" || strings.HasPrefix(s, "# ")
}

func isAgyBottomChromeLine(line string, distFromBottom int, hasFooter bool) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, horizontalRule) || isSpinnerLine(trimmed) {
		return true
	}
	for _, prefix := range []string{"●", "○", "✓", "✗", "▸", "▾", "└", "├", "│", "↳", "↻", "┃"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	if hasModelIndicator([]string{trimmed}) || isAgyFeedbackSurveyLine(trimmed) {
		return true
	}
	if containsAnyFold(
		[]string{trimmed},
		"? for shortcuts",
		"esc to cancel",
		"esc to dismiss",
		"esc close",
		"esc to close",
		"esc back",
		"shift+tab",
		"ctrl+",
		"/tasks",
		"subagent(s)",
		"subagents",
		"task(s)",
		"queued",
	) {
		return true
	}
	// Narrow terminals can wrap the bottom status footer onto two lines.
	return distFromBottom <= 1 && hasFooter
}

func isAgyFeedbackSurveyLine(line string) bool {
	low := strings.ToLower(strings.TrimSpace(line))
	if strings.Contains(low, "how's the cli experience so far?") {
		return true
	}
	if strings.Contains(low, "[1] good") && (strings.Contains(low, "[0] skip") || strings.Contains(low, "[2] fine")) {
		return true
	}
	return strings.Contains(low, "[3] bad") && strings.Contains(low, "[0] skip")
}

func hasAgyFeedbackSurvey(lines []string) bool {
	for _, line := range lines {
		if isAgyFeedbackSurveyLine(line) {
			return true
		}
	}
	return false
}

func isAgyErrorIDLine(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "error id:")
}

func isAgyToastLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "┃") || strings.Contains(strings.ToLower(trimmed), "esc to dismiss")
}

func hasActiveAgySubagents(drawerLines, footerLines []string) bool {
	for _, line := range footerLines {
		if activeSubagentsRe.MatchString(line) {
			return true
		}
	}
	for _, line := range drawerLines {
		if strings.Contains(line, "● Agent(") {
			low := strings.ToLower(line)
			if !strings.Contains(low, "done") &&
				!strings.Contains(low, "completed") &&
				!strings.Contains(low, "finished") &&
				!strings.Contains(low, "failed") &&
				!strings.Contains(low, "stopped") &&
				!strings.Contains(low, "canceled") &&
				!strings.Contains(low, "cancelled") {
				return true
			}
		}
		if strings.Contains(line, "● Swarm(") {
			low := strings.ToLower(line)
			if strings.Contains(low, "running") && !strings.Contains(low, "done") {
				return true
			}
		}
	}
	return false
}

// extractAgyTrailingTurnLines returns the trailing content lines of the current turn
// immediately above the live input box, skipping feedback surveys, Error ID footers,
// startup toasts, and retry spinners while stopping at previous turn boundaries.
func extractAgyTrailingTurnLines(lines []string, box agyInputBox, hasBox bool) []string {
	if !hasBox {
		return appendWrappedWarningLines(tailSlice(lines, 10))
	}
	const maxScan = 36
	const maxContent = 14
	minIdx := box.topRule - maxScan
	if minIdx < 0 {
		minIdx = 0
	}
	var rev []string
	for i := box.topRule - 1; i >= minIdx && len(rev) < maxContent; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if strings.Contains(line, horizontalRule) || strings.Contains(line, "Antigravity CLI") {
			break
		}
		if line == ">" || strings.HasPrefix(line, "> ") {
			break
		}
		if isAgyFeedbackSurveyLine(line) || isAgyErrorIDLine(line) || isAgyToastLine(line) || hasRetryingSpinner([]string{line}) {
			continue
		}
		rev = append(rev, line)
	}
	out := make([]string, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return appendWrappedWarningLines(out)
}

func isWarningBannerStart(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "⚠") || strings.HasPrefix(trimmed, "△") || strings.HasPrefix(trimmed, "▲") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(trimmed), "error:")
}

// appendWrappedWarningLines joins soft-wrapped continuation lines following a warning/error
// banner so narrow terminals wrapping phrases like "Individual quota\nreached" still match.
func appendWrappedWarningLines(lines []string) []string {
	if len(lines) < 2 {
		return lines
	}
	out := make([]string, 0, len(lines)+2)
	out = append(out, lines...)
	for i := 0; i < len(lines); i++ {
		if !isWarningBannerStart(lines[i]) {
			continue
		}
		var b strings.Builder
		b.WriteString(strings.TrimSpace(lines[i]))
		joined := false
		for j := i + 1; j < len(lines); j++ {
			next := strings.TrimSpace(lines[j])
			if next == "" || isWarningBannerStart(next) || strings.HasPrefix(next, "●") || strings.HasPrefix(next, ">") {
				break
			}
			b.WriteByte(' ')
			b.WriteString(next)
			joined = true
		}
		if joined {
			out = append(out, b.String())
		}
	}
	return out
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

func matchesYouveReachedQuotaLimit(lines []string) bool {
	for _, line := range lines {
		if youveReachedQuotaLimitRe.MatchString(line) {
			return true
		}
	}
	return false
}

func isHardQuotaStalled(lines []string) bool {
	if matchesYouveReachedQuotaLimit(lines) {
		return true
	}
	return containsAnyFold(
		lines,
		"resource_exhausted",
		"model_capacity_exhausted",
		"exhausted your capacity",
		"capacity exhausted",
		"individual quota reached",
		"argon_insufficient_credits",
		"antigravity cli  quota limit reached",
		"antigravity cli quota limit reached",
		"error: quota exceeded",
		"quota exhausted",
		"out of quota",
		"no quota remaining",
	)
}

func isQuotaStalled(lines []string) bool {
	if matchesYouveReachedQuotaLimit(lines) {
		return true
	}
	return containsAnyFold(
		lines,
		"quota exceeded",
		"quota exhausted",
		"quota limit reached",
		"quota limit exceeded",
		"individual quota reached",
		"argon_insufficient_credits",
		"hit your quota",
		"model quota exceeded",
		"model quota exhausted",
		"usage limit reached",
		"usage limit exceeded",
		"hit your usage limit",
		"reached your usage limit",
		"exceeded your usage limit",
		"rate limit exceeded",
		"rate limit reached",
		"hit your rate limit",
		"resource_exhausted",
		"model_capacity_exhausted",
		"exhausted your capacity",
		"capacity exhausted",
		"reached your limit",
		"reached your quota",
		"reached your daily",
		"reached your weekly",
		"reached your 5-hour",
		"hit your limit",
		"out of quota",
		"out of credits",
		"no quota remaining",
		"weekly limit reached",
		"weekly limit exceeded",
		"5-hour limit reached",
		"5-hour limit exceeded",
		"credit limit reached",
		"credit limit exceeded",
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
	var (
		panes []Pane
		err   error
	)
	if opts.Panes != nil {
		panes = opts.Panes
	} else {
		panes, err = m.ListPanes(ctx, strings.TrimSpace(opts.Session))
		if err != nil {
			return Report{}, err
		}
	}

	selected, err := filterPanes(dedupePanes(panes), opts.PaneIDs)
	if err != nil {
		return Report{}, err
	}
	if len(opts.ExcludePaneIDs) > 0 {
		kept := make([]Pane, 0, len(selected))
		for _, p := range selected {
			if !opts.ExcludePaneIDs[p.ID] {
				kept = append(kept, p)
			}
		}
		selected = kept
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

	scanSem := make(chan struct{}, maxScanConcurrency)
	reloadSem := make(chan struct{}, maxReloadConcurrency)
	var wg sync.WaitGroup
	for i, p := range selected {
		wg.Add(1)
		go func(idx int, pane Pane) {
			defer wg.Done()
			scanSem <- struct{}{}
			defer func() { <-scanSem }()
			report.Results[idx] = reloadPane(ctx, m, pane, opts, reloadSem)
		}(i, p)
	}
	wg.Wait()

	report.Summary.TotalPanes = len(report.Results)
	for _, res := range report.Results {
		if res.State != StateOther || res.Status == StatusReloaded || res.Status == StatusWouldReload {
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

func isPaneNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return (strings.Contains(low, "block target") && strings.Contains(low, "not found")) ||
		strings.Contains(low, "can't find pane")
}

// ReloadPane runs the safe agy reload state machine on a single pane.
func ReloadPane(ctx context.Context, m Multiplexer, pane Pane, opts ReloadOptions) PaneResult {
	return reloadPane(ctx, m, pane, opts, nil)
}

func reloadPane(ctx context.Context, m Multiplexer, pane Pane, opts ReloadOptions, reloadSem chan struct{}) (res PaneResult) {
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
		if isPaneNotFoundError(err) {
			res.Status = StatusSkipped
			res.Reason = "pane closed before capture"
			return res
		}
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("capture pane: %v", err)
		return res
	}

	analysis := classifyPaneForProvider(opts.Provider, pane, initialCap)
	res.State = analysis.State

	if analysis.ScreenState == StateOther {
		hint, hasHint := opts.RecoveryHints[pane.ID]
		if (hasHint || opts.ResumeExited) && (!pane.IsSelf || opts.IncludeSelf) {
			if reloadSem != nil {
				select {
				case reloadSem <- struct{}{}:
					defer func() { <-reloadSem }()
				case <-ctx.Done():
					res.Status = StatusFailed
					res.Error = ctx.Err().Error()
					return res
				}
			}
			if recovered, ok := tryRecoverExitedPane(ctx, m, pane, initialCap, analysis, hint, opts); ok {
				return recovered
			}
		}
		res.Status = StatusSkipped
		res.Reason = analysis.Reason
		return res
	}
	if opts.RecoverOnly {
		res.Status = StatusSkipped
		res.Reason = opts.Provider + " pane is still running (recover-only mode)"
		return res
	}
	if analysis.State == StateSelf && !opts.IncludeSelf {
		res.Status = StatusSkipped
		res.Reason = "self pane (pass --include-self to include)"
		return res
	}
	allowIdle := opts.IncludeIdle || opts.IncludeIdlePaneIDs[pane.ID]
	if analysis.ScreenState == StateIdle && !allowIdle {
		res.Status = StatusSkipped
		res.Reason = opts.Provider + " pane is idle (not currently working; pass --include-idle or --all to reload)"
		return res
	}
	if analysis.ScreenState == StateBusy && !opts.Force {
		res.Status = StatusSkipped
		res.Reason = opts.Provider + " pane is busy (pass --force or --all to interrupt and reload)"
		return res
	}
	// Bound concurrent process inspections and terminal reload mutations to maxReloadConcurrency
	// while read-only capture scanning runs at higher concurrency.
	if reloadSem != nil {
		select {
		case reloadSem <- struct{}{}:
			defer func() { <-reloadSem }()
		case <-ctx.Done():
			res.Status = StatusFailed
			res.Error = ctx.Err().Error()
			return res
		}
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
	origPID := procInfo.PID
	switch opts.Provider {
	case "codex":
		if verr := ValidateCodexReloadArgv(origArgv); verr != nil {
			res.Status = StatusSkipped
			res.Reason = verr.Error()
			return res
		}
	case "grok":
		if verr := ValidateGrokReloadArgv(origArgv); verr != nil {
			res.Status = StatusSkipped
			res.Reason = verr.Error()
			return res
		}
	}
	origConvID, _ := extractArgvConversationIDForProvider(opts.Provider, origArgv)
	if origConvID == "" && opts.Provider == "grok" && origPID > 0 {
		if sid, ok := LookupGrokActiveSessionByPID(origPID); ok {
			origConvID = sid
		}
	}
	var previewCmd string
	var preservedFlags []string
	var origBin string
	switch opts.Provider {
	case "codex":
		origBin, _ = PreserveCodexArgs(origArgv)
		previewCmd, preservedFlags = PreviewCodexRelaunchCommand(origArgv)
	case "grok":
		origBin, _ = PreserveGrokArgs(origArgv)
		previewCmd, preservedFlags = PreviewGrokRelaunchCommand(origArgv)
	default:
		origBin, _ = PreserveAgyArgs(origArgv)
		previewCmd, preservedFlags = PreviewRelaunchCommand(origArgv)
	}
	res.Executable = origBin
	res.PreservedFlags = preservedFlags
	if origConvID != "" {
		res.ConversationID = origConvID
	}

	if opts.DryRun {
		res.RelaunchCommand = previewCmd
		res.Status = StatusWouldReload
		res.Reason = analysis.Reason
		return res
	}

	// Step 1: If busy and --force is set, interrupt cleanly before exiting.
	// Skip interrupt wait when busy is solely due to background subagents (prompt is already ready).
	curCap := initialCap
	curAnalysis := analysis
	if curAnalysis.ScreenState == StateBusy && !curAnalysis.BackgroundBusy {
		var intErr error
		curCap, curAnalysis, intErr = interruptBusyPane(ctx, m, pane, opts)
		if intErr != nil {
			res.Status = StatusFailed
			res.Error = intErr.Error()
			return res
		}
	}

	// Step 2: Dismiss any open modal, toast, or feedback survey before typing /exit.
	// Wait briefly for the first Escape to render before considering a second Escape
	// (so slow TUI redraws never trigger agy's double-Escape Rewind modal), and refuse
	// to send /exit into an un-dismissed strict blocking modal (such as the quota modal).
	if curAnalysis.ModalOpen || curAnalysis.SurveyOpen {
		dismissedCap, derr := dismissOpenModal(ctx, m, pane, curCap, opts)
		if derr != nil {
			res.Status = StatusFailed
			res.Error = derr.Error()
			return res
		}
		curCap = dismissedCap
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

	// Precompute a validated recovery command before sending /exit so any timeout or
	// interrupted relaunch leaves durable recovery metadata for catch-up ticks.
	fallbackCmd, fallbackFlags := buildFallbackRelaunchCommand(opts.Provider, origArgv, origConvID)

	if err := m.SendText(ctx, pane.ID, "/exit"); err != nil {
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("send /exit: %v", err)
		return res
	}
	res.ExitSent = true
	res.PreservedFlags = fallbackFlags
	res.RelaunchCommand = fallbackCmd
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
	convID, exitCap, exitCleanNoUUID, err := waitForExitAndConversationID(ctx, m, pane, origPID, len(preMatches), preTail, opts)
	var relaunchCmd string
	var preserved []string
	usedFallbackContinue := false
	if err != nil {
		if !exitCleanNoUUID {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res
		}
		if IsValidUUID(origConvID) && !hasGoodbyeEmptyExit(exitCap) {
			// Process exited cleanly without printing a parseable stdout UUID, but we captured
			// the authoritative conversation UUID from its pre-exit argv or active_sessions.json.
			res.ConversationID = origConvID
			var berr error
			switch opts.Provider {
			case "codex":
				relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(origArgv, origConvID)
			case "grok":
				relaunchCmd, preserved, berr = BuildGrokRelaunchCommand(origArgv, origConvID)
			default:
				relaunchCmd, preserved, berr = BuildRelaunchCommand(origArgv, origConvID)
			}
			if berr != nil {
				res.Status = StatusFailed
				res.Error = berr.Error()
				return res
			}
		} else if opts.Provider == "codex" {
			// Codex exited cleanly without printing a session UUID: resume most recent session.
			var berr error
			relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(origArgv, "")
			if berr != nil {
				res.Status = StatusFailed
				res.Error = berr.Error()
				return res
			}
		} else if opts.Provider == "grok" {
			var berr error
			relaunchCmd, preserved, berr = BuildGrokRelaunchCommand(origArgv, "")
			if berr != nil {
				res.Status = StatusFailed
				res.Error = berr.Error()
				return res
			}
			usedFallbackContinue = true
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
		switch opts.Provider {
		case "codex":
			relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(origArgv, convID)
		case "grok":
			relaunchCmd, preserved, berr = BuildGrokRelaunchCommand(origArgv, convID)
		default:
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

	// Step 5 & 6: Relaunch with preserved flags and verify the TUI prompt returns,
	// retrying cleanly if the shell swallowed input during prompt initialization.
	res.PreservedFlags = preserved
	res.RelaunchCommand = relaunchCmd
	resumedAnalysis, err := relaunchAndWaitForPrompt(ctx, m, pane, relaunchCmd, tailFingerprint(exitCap), opts)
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
		if an.ScreenState == StateIdle || an.ScreenState == StateStalled {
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

func hasBlockingAgyModal(prov, capture string) bool {
	if normalizeMuxProvider(prov) != "agy" {
		return false
	}
	lines := nonEmptyLines(capture)
	if hasAgyStrictModalFooter(filterAgyFooterLines(tailSlice(lines, 4))) {
		return true
	}
	box, hasBox := findAgyInputBox(lines)
	modalWindow := tailSlice(lines, 16)
	if hasBox {
		modalWindow = lines[box.botRule+1:]
	}
	return isAgyQuotaModal(modalWindow)
}

func isAgyPromptReady(prov, capture string) bool {
	if normalizeMuxProvider(prov) != "agy" {
		return false
	}
	return containsAnyFold(filterAgyFooterLines(tailSlice(nonEmptyLines(capture), 3)), "? for shortcuts")
}

func dismissOpenModal(ctx context.Context, m Multiplexer, pane Pane, curCap string, opts ReloadOptions) (string, error) {
	modalWait := opts.ExitTimeout / 4
	if modalWait > 2*time.Second {
		modalWait = 2 * time.Second
	}
	if minWait := 2 * opts.SettleDelay; modalWait < minWait {
		modalWait = minWait
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 25 * time.Millisecond
	}

	waitForModalClear := func(capText string) (string, PaneAnalysis, bool, error) {
		deadline := time.Now().Add(modalWait)
		latest := capText
		for {
			if refreshed, rerr := m.Capture(ctx, pane.ID); rerr == nil {
				latest = refreshed
			}
			an := classifyPaneForProvider(opts.Provider, pane, latest)
			promptActive := isAgyPromptReady(opts.Provider, latest)
			if (!an.ModalOpen || promptActive) && !hasBlockingAgyModal(opts.Provider, latest) {
				return latest, an, promptActive, nil
			}
			if !time.Now().Before(deadline) {
				return latest, an, promptActive, nil
			}
			step := pollInterval
			if rem := time.Until(deadline); rem < step {
				step = rem
			}
			if step > 0 {
				if err := sleepCtx(ctx, step); err != nil {
					return latest, an, promptActive, err
				}
			}
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		if err := m.SendKey(ctx, pane.ID, KeyEscape); err != nil {
			return curCap, fmt.Errorf("dismiss modal: %w", err)
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			return curCap, err
		}
		var afterEsc PaneAnalysis
		var promptActive bool
		var err error
		curCap, afterEsc, promptActive, err = waitForModalClear(curCap)
		if err != nil {
			return curCap, err
		}
		if (!afterEsc.ModalOpen || promptActive) && !hasBlockingAgyModal(opts.Provider, curCap) {
			return curCap, nil
		}
	}

	if hasBlockingAgyModal(opts.Provider, curCap) {
		return curCap, fmt.Errorf("blocking modal remained open after Escape; refusing to send /exit into modal")
	}
	return curCap, nil
}

var agyModePlaceholders = []string{
	"auto mode: edits & safe commands auto-approved (shift+tab to cycle)",
	"accept-edits mode: file edits auto-approved (shift+tab to cycle)",
	"plan mode: research & plan only (shift+tab to cycle)",
	"best-of-n mode: parallel arms, /model to pick models (shift+tab to cycle)",
}

func isAgyModeToken(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isAgyInputPlaceholder(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || isShellPromptContent(trimmed) {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "type your message") ||
		strings.HasPrefix(low, "ask anything") ||
		strings.HasPrefix(low, "send a message") ||
		strings.HasPrefix(low, `try "`) {
		return true
	}
	// agy >= 1.5 renders a mode hint placeholder inside the empty input box,
	// e.g. "Auto mode: edits & safe commands auto-approved (shift+tab to cycle)".
	if strings.HasSuffix(low, "(shift+tab to cycle)") {
		if idx := strings.Index(low, " mode: "); idx > 0 && isAgyModeToken(low[:idx]) {
			return true
		}
	}
	// Handle narrow terminals where the known placeholder is horizontally
	// truncated (with or without ellipsis) before "(shift+tab to cycle)".
	clipped := strings.TrimRight(low, ".… ")
	if len(clipped) >= 24 {
		for _, p := range agyModePlaceholders {
			if strings.HasPrefix(p, clipped) {
				return true
			}
		}
	}
	return false
}

func extractAgyInputDraft(capture string) (string, bool) {
	lines := nonEmptyLines(capture)
	box, ok := findAgyInputBox(lines)
	if !ok {
		return "", false
	}
	for j := box.topRule + 1; j < box.botRule; j++ {
		t := strings.TrimSpace(lines[j])
		if strings.HasPrefix(t, "> ") {
			draft := strings.TrimSpace(strings.TrimPrefix(t, ">"))
			full := draft
			for k := j + 1; k < box.botRule; k++ {
				cont := strings.TrimSpace(lines[k])
				if cont == "" || strings.HasPrefix(cont, "> ") {
					break
				}
				if full != "" {
					full += " "
				}
				full += cont
			}
			if isAgyInputPlaceholder(full) {
				continue
			}
			return draft, true
		}
	}
	return "", false
}

func hasUnsentDraftInput(capture string) bool {
	_, ok := extractAgyInputDraft(capture)
	return ok
}

func extractInputDraftForProvider(prov, capture string) (string, bool) {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return extractCodexInputDraft(capture)
	case "grok":
		return extractGrokInputDraft(capture)
	default:
		return extractAgyInputDraft(capture)
	}
}

// isPartialExitCommand reports whether draft looks like a truncated or unsubmitted `/exit`
// command left in the input box after we sent `/exit` (for example `> it`, `> xit`, `> /ex`, `> /exit`).
func isPartialExitCommand(draft string) bool {
	switch strings.ToLower(strings.TrimSpace(draft)) {
	case "/", "/e", "/ex", "/exi", "/exit", "exit", "xit", "it", "t":
		return true
	default:
		return false
	}
}

func hasMalformedConversationLine(capture string) bool {
	lines := nonEmptyLines(capture)
	tail := tailSlice(lines, 25)
	for idx := 0; idx < len(tail); idx++ {
		line := tail[idx]
		if !agyResumePrefixRe.MatchString(line) {
			continue
		}
		if convLinePattern.MatchString(line) {
			continue
		}
		// Allow narrow-pane wrapped valid `agy --conversation=<uuid>` pairs.
		if idx+1 < len(tail) && len(line) < 56 && convLinePattern.MatchString(line+tail[idx+1]) {
			idx++
			continue
		}
		return true
	}
	return false
}

func extractArgvConversationIDForProvider(prov string, origArgv []string) (string, bool) {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return ExtractCodexArgvConversationID(origArgv)
	case "grok":
		return ExtractGrokArgvConversationID(origArgv)
	default:
		return ExtractArgvConversationID(origArgv)
	}
}

func buildFallbackRelaunchCommand(prov string, origArgv []string, origConvID string) (string, []string) {
	switch normalizeMuxProvider(prov) {
	case "codex":
		if IsValidUUID(origConvID) {
			if cmd, flags, err := BuildCodexRelaunchCommand(origArgv, origConvID); err == nil {
				return cmd, flags
			}
		}
		cmd, flags, _ := BuildCodexRelaunchCommand(origArgv, "")
		return cmd, flags
	case "grok":
		if IsValidUUID(origConvID) {
			if cmd, flags, err := BuildGrokRelaunchCommand(origArgv, origConvID); err == nil {
				return cmd, flags
			}
		}
		cmd, flags, _ := BuildGrokRelaunchCommand(origArgv, "")
		return cmd, flags
	}
	if IsValidUUID(origConvID) {
		if cmd, flags, err := BuildRelaunchCommand(origArgv, origConvID); err == nil {
			return cmd, flags
		}
	}
	bin, flags := PreserveAgyArgs(origArgv)
	return formatRelaunchCommand(bin, flags, "-c"), flags
}

func hasGoodbyeEmptyExit(capture string) bool {
	lines := nonEmptyLines(capture)
	for _, l := range tailSlice(lines, 6) {
		if strings.EqualFold(strings.TrimSpace(l), "goodbye!") {
			return true
		}
	}
	return false
}

func isExitedAgentCapture(prov, capture string, analysis PaneAnalysis) bool {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return analysis.Reason == "codex exited to shell"
	case "grok":
		return analysis.Reason == "grok exited to shell"
	}
	if analysis.Reason == "agy exited to shell" {
		return true
	}
	if hasGoodbyeEmptyExit(capture) {
		return true
	}
	return containsAnyFold(tailSlice(nonEmptyLines(capture), 6), "resume with -c")
}

// hasPendingShellCommand reports whether the bottom shell prompt line already contains
// typed user input (e.g. `user@host:~/ws$ rm -rf build`) so recovery never appends a
// relaunch command to or submits an in-progress shell command. Right-aligned shell
// prompts (RPROMPT / Starship separated by 4+ spaces) are stripped before inspection.
func hasPendingShellCommand(capture string) bool {
	lines := nonEmptyLines(capture)
	if len(lines) == 0 {
		return false
	}
	left := strings.TrimSpace(lines[len(lines)-1])
	if pad := strings.Index(left, "    "); pad >= 0 {
		left = strings.TrimRight(left[:pad], " \t")
	}
	for _, marker := range []string{"> $ ", "$ ", "# ", "% ", "❯ ", "➜ "} {
		if idx := strings.LastIndex(left, marker); idx >= 0 {
			after := strings.TrimSpace(left[idx+len(marker):])
			if after != "" {
				return true
			}
		}
	}
	return false
}

func canRecoverExitedPane(
	ctx context.Context,
	m Multiplexer,
	pane Pane,
	prov string,
	capture string,
	analysis PaneAnalysis,
) bool {
	// Require visible exited-agent context on screen so we never hijack a shell the user
	// has moved on to, and never inject into a shell prompt with typed user input.
	if !isExitedAgentCapture(prov, capture, analysis) {
		return false
	}
	if hasPendingShellCommand(capture) {
		return false
	}
	// Never inject a relaunch command into a pane that is running another foreground program
	// (e.g. vim, claude, or a trust/onboarding prompt).
	if strings.Contains(analysis.Reason, "trust prompt") ||
		strings.Contains(analysis.Reason, "onboarding/terms prompt") ||
		strings.Contains(analysis.Reason, "claude code pane") ||
		strings.Contains(analysis.Reason, "not codex") {
		return false
	}
	if psc, ok := m.(PaneShellChecker); ok {
		if atShell, confirmed := psc.IsPaneIdleAtShell(ctx, pane.ID); confirmed && !atShell {
			return false
		}
	} else if bpi, ok := m.(BlockProcessInspector); ok {
		shellPID, fgPID := bpi.InspectBlockPIDs(ctx, pane.ID)
		if shellPID > 0 && fgPID > 0 && fgPID != shellPID {
			return false
		}
	}
	if cmd := strings.ToLower(strings.TrimSpace(pane.CurrentCommand)); cmd != "" && !isInteractiveShellName(cmd) {
		return false
	}
	return true
}

func isInteractiveShellName(cmd string) bool {
	cmd = strings.TrimPrefix(cmd, "-")
	switch cmd {
	case "sh", "bash", "zsh", "fish", "dash", "ash", "ksh", "tcsh", "csh", "nu", "elvish", "pwsh", "powershell", "cmd", "cmd.exe":
		return true
	default:
		return false
	}
}

func tryRecoverExitedPane(
	ctx context.Context,
	m Multiplexer,
	pane Pane,
	initialCap string,
	analysis PaneAnalysis,
	hint RecoveryHint,
	opts ReloadOptions,
) (PaneResult, bool) {
	if !canRecoverExitedPane(ctx, m, pane, opts.Provider, initialCap, analysis) {
		return PaneResult{}, false
	}

	res := PaneResult{
		PaneID:     pane.ID,
		Session:    pane.Session,
		Window:     pane.Window,
		Label:      pane.Label,
		State:      analysis.State,
		Executable: hint.Executable,
		ExitSent:   true,
	}

	if hasMalformedConversationLineForProvider(opts.Provider, initialCap) && !IsValidUUID(hint.ConversationID) {
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("refused malformed or injected %s resume line in exited pane", opts.Provider)
		return res, true
	}

	// Extract the most recent valid conversation UUID from the bottom 25 lines, falling back to hint.ConversationID.
	convID := ""
	lines := nonEmptyLines(initialCap)
	matches := extractAllMatchesForProvider(opts.Provider, initialCap)
	if len(matches) > 0 {
		last := matches[len(matches)-1]
		if len(lines)-last.lineIndex <= 25 && IsValidUUID(last.id) {
			convID = last.id
		}
	}
	if convID == "" && IsValidUUID(hint.ConversationID) && !hasGoodbyeEmptyExit(initialCap) {
		convID = hint.ConversationID
	}

	execBin := strings.TrimSpace(hint.Executable)
	if execBin == "" {
		switch opts.Provider {
		case "codex":
			execBin = "codex"
		case "grok":
			execBin = "grok"
		default:
			execBin = "agy"
		}
	}
	syntheticArgv := make([]string, 0, len(hint.PreservedFlags)+1)
	syntheticArgv = append(syntheticArgv, execBin)
	syntheticArgv = append(syntheticArgv, hint.PreservedFlags...)
	switch opts.Provider {
	case "codex":
		if verr := ValidateCodexReloadArgv(syntheticArgv); verr != nil {
			res.Status = StatusFailed
			res.Error = verr.Error()
			return res, true
		}
	case "grok":
		if verr := ValidateGrokReloadArgv(syntheticArgv); verr != nil {
			res.Status = StatusFailed
			res.Error = verr.Error()
			return res, true
		}
	}

	var relaunchCmd string
	var preserved []string
	usedFallbackContinue := false
	if convID != "" {
		res.ConversationID = convID
		var berr error
		switch opts.Provider {
		case "codex":
			relaunchCmd, preserved, berr = BuildCodexRelaunchCommand(syntheticArgv, convID)
		case "grok":
			relaunchCmd, preserved, berr = BuildGrokRelaunchCommand(syntheticArgv, convID)
		default:
			relaunchCmd, preserved, berr = BuildRelaunchCommand(syntheticArgv, convID)
		}
		if berr != nil {
			res.Status = StatusFailed
			res.Error = berr.Error()
			return res, true
		}
	} else {
		relaunchCmd, preserved = buildFallbackRelaunchCommand(opts.Provider, syntheticArgv, "")
		usedFallbackContinue = opts.Provider != "codex"
	}

	res.PreservedFlags = preserved
	res.RelaunchCommand = relaunchCmd

	if opts.DryRun {
		res.Status = StatusWouldReload
		res.Reason = opts.Provider + " exited to shell (recoverable)"
		return res, true
	}

	if opts.BeforeRelaunch != nil {
		if serr := opts.BeforeRelaunch(ctx); serr != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("wait for active switch before relaunch: %v", serr)
			return res, true
		}
	}

	resumedAnalysis, err := relaunchAndWaitForPrompt(ctx, m, pane, relaunchCmd, tailFingerprint(initialCap), opts)
	if err != nil {
		res.Status = StatusFailed
		res.Error = err.Error()
		return res, true
	}
	if resumedAnalysis.ModalOpen {
		if err := m.SendKey(ctx, pane.ID, KeyEscape); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("dismiss startup toast: %v", err)
			return res, true
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res, true
		}
	}

	if !opts.NoPrompt && !usedFallbackContinue {
		prompt := sanitizePrompt(opts.Prompt)
		if prompt == "" {
			prompt = DefaultContinuationPrompt
		}
		if err := sleepCtx(ctx, opts.SettleDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res, true
		}
		if err := m.SendText(ctx, pane.ID, prompt); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("send continuation prompt: %v", err)
			return res, true
		}
		if err := sleepCtx(ctx, opts.SendDelay); err != nil {
			res.Status = StatusFailed
			res.Error = err.Error()
			return res, true
		}
		if err := m.SendKey(ctx, pane.ID, KeyEnter); err != nil {
			res.Status = StatusFailed
			res.Error = fmt.Sprintf("submit continuation prompt: %v", err)
			return res, true
		}
		res.PromptSent = true
	}

	res.Status = StatusReloaded
	res.Reason = "recovered exited " + opts.Provider + " pane"
	return res, true
}

func tailFingerprint(capture string) string {
	lines := nonEmptyLines(capture)
	return strings.Join(tailSlice(lines, 10), "\n")
}

func waitForExitAndConversationID(
	ctx context.Context,
	m Multiplexer,
	pane Pane,
	origPID int,
	preMatchCount int,
	preTail string,
	opts ReloadOptions,
) (string, string, bool, error) {
	deadline := time.Now().Add(opts.ExitTimeout)
	var shellReturnAt time.Time
	var pendingConvID string
	var pendingSeenAt time.Time
	var lastCap string

	exitAttempts := 1
	lastExitSentAt := time.Now()
	retryAfter := opts.SettleDelay * 4
	if opts.SettleDelay >= 100*time.Millisecond && retryAfter < 1200*time.Millisecond {
		retryAfter = 1200 * time.Millisecond
	}
	if maxRetry := opts.ExitTimeout / 3; maxRetry > 0 && retryAfter > maxRetry {
		retryAfter = maxRetry
	}
	if retryAfter < opts.PollInterval {
		retryAfter = opts.PollInterval
	}

	bpi, hasBPI := m.(BlockProcessInspector)

	for {
		if err := sleepCtx(ctx, opts.PollInterval); err != nil {
			return "", lastCap, false, err
		}
		capText, err := m.Capture(ctx, pane.ID)
		if err != nil {
			return "", lastCap, false, fmt.Errorf("capture pane while waiting for /exit: %w", err)
		}
		lastCap = capText
		an := classifyPaneForProvider(opts.Provider, pane, capText)
		if an.ScreenState == StateOther {
			// If we know the exact pre-exit PID and the multiplexer confirms it is still
			// foreground, wait for it to finish exiting before sending the relaunch command.
			if origPID > 0 && hasBPI {
				_, fgPID := bpi.InspectBlockPIDs(ctx, pane.ID)
				if fgPID == origPID {
					if time.Now().After(deadline) {
						return "", lastCap, false, fmt.Errorf("timed out after %s waiting for %s process %d to exit", opts.ExitTimeout, opts.Provider, origPID)
					}
					continue
				}
			}
			if shellReturnAt.IsZero() {
				shellReturnAt = time.Now()
			}
			convID, hasPromptLine := extractNewPostExitConversationIDForProvider(opts.Provider, capText, preMatchCount, preTail)
			if convID != "" {
				if hasPromptLine {
					// Allow multi-line async shell prompts to finish initializing before typing relaunchCmd.
					_ = sleepCtx(ctx, opts.SettleDelay)
					return convID, lastCap, false, nil
				}
				if pendingConvID == "" {
					pendingConvID = convID
					pendingSeenAt = time.Now()
				} else if time.Since(pendingSeenAt) >= opts.SettleDelay*3 {
					_ = sleepCtx(ctx, opts.SettleDelay)
					return pendingConvID, lastCap, false, nil
				}
			} else if time.Since(shellReturnAt) >= opts.SettleDelay*8 && time.Since(shellReturnAt) >= 1500*time.Millisecond {
				if hasMalformedConversationLineForProvider(opts.Provider, capText) {
					return "", lastCap, false, fmt.Errorf("refused malformed or injected %s resume line after /exit", opts.Provider)
				}
				return "", lastCap, true, fmt.Errorf("%s exited without printing a valid conversation UUID (empty session or invalid output)", opts.Provider)
			}
		} else if exitAttempts < 3 && time.Since(lastExitSentAt) >= retryAfter {
			// Detect dropped/truncated `/exit` characters (e.g. `> it` or unsubmitted `> /exit`)
			// sitting in the input box; clear with Escape + Ctrl+U and retry cleanly.
			if draft, hasDraft := extractInputDraftForProvider(opts.Provider, capText); hasDraft && isPartialExitCommand(draft) {
				_ = m.SendKey(ctx, pane.ID, KeyEscape)
				_ = sleepCtx(ctx, opts.SendDelay)
				_ = m.SendKey(ctx, pane.ID, KeyCtrlU)
				if serr := sleepCtx(ctx, opts.SettleDelay); serr != nil {
					return "", lastCap, false, serr
				}
				if serr := m.SendText(ctx, pane.ID, "/exit"); serr != nil {
					return "", lastCap, false, fmt.Errorf("retry /exit: %w", serr)
				}
				if serr := sleepCtx(ctx, opts.SendDelay); serr != nil {
					return "", lastCap, false, serr
				}
				if serr := m.SendKey(ctx, pane.ID, KeyEnter); serr != nil {
					return "", lastCap, false, fmt.Errorf("retry submit /exit: %w", serr)
				}
				exitAttempts++
				lastExitSentAt = time.Now()
			}
		}
		if time.Now().After(deadline) {
			if pendingConvID != "" {
				return pendingConvID, lastCap, false, nil
			}
			if !shellReturnAt.IsZero() {
				if hasMalformedConversationLineForProvider(opts.Provider, lastCap) {
					return "", lastCap, false, fmt.Errorf("refused malformed or injected %s resume line after /exit", opts.Provider)
				}
				return "", lastCap, true, fmt.Errorf("timed out waiting for valid %s resume UUID after /exit", opts.Provider)
			}
			// Never leave a leftover `/exit` fragment (`> it`) poisoning the input box on timeout.
			if draft, hasDraft := extractInputDraftForProvider(opts.Provider, lastCap); hasDraft && isPartialExitCommand(draft) {
				_ = m.SendKey(ctx, pane.ID, KeyEscape)
				_ = sleepCtx(ctx, opts.SendDelay)
				_ = m.SendKey(ctx, pane.ID, KeyCtrlU)
			}
			return "", lastCap, false, fmt.Errorf("timed out after %s waiting for %s to exit", opts.ExitTimeout, opts.Provider)
		}
	}
}

func normalizeMuxProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "codex":
		return "codex"
	case "grok":
		return "grok"
	default:
		return "agy"
	}
}

func classifyPaneForProvider(prov string, pane Pane, capture string) PaneAnalysis {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return ClassifyCodexPane(pane, capture)
	case "grok":
		return ClassifyGrokPane(pane, capture)
	default:
		return ClassifyPane(pane, capture)
	}
}

func extractAllMatchesForProvider(prov, capture string) []convMatch {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return extractAllCodexConversationMatches(capture)
	case "grok":
		return extractAllGrokConversationMatches(capture)
	default:
		return extractAllConversationMatches(capture)
	}
}

func hasUnsentDraftForProvider(prov, capture string) bool {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return hasUnsentCodexDraftInput(capture)
	case "grok":
		return hasUnsentGrokDraftInput(capture)
	default:
		return hasUnsentDraftInput(capture)
	}
}

func hasMalformedConversationLineForProvider(prov, capture string) bool {
	switch normalizeMuxProvider(prov) {
	case "codex":
		return hasMalformedCodexConversationLine(capture)
	case "grok":
		return hasMalformedGrokConversationLine(capture)
	default:
		return hasMalformedConversationLine(capture)
	}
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
		if normalizeMuxProvider(prov) == "codex" || normalizeMuxProvider(prov) == "grok" {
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

func sendRelaunchCommand(ctx context.Context, m Multiplexer, pane Pane, relaunchCmd string, opts ReloadOptions) error {
	var sendErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := m.SendText(ctx, pane.ID, relaunchCmd); err != nil {
			sendErr = fmt.Errorf("send relaunch command: %w", err)
			_ = sleepCtx(ctx, opts.SettleDelay)
			continue
		}
		if err := sleepCtx(ctx, opts.SendDelay); err != nil {
			return err
		}
		if err := m.SendKey(ctx, pane.ID, KeyEnter); err != nil {
			sendErr = fmt.Errorf("submit relaunch command: %w", err)
			_ = sleepCtx(ctx, opts.SettleDelay)
			continue
		}
		return nil
	}
	return sendErr
}

// relaunchAndWaitForPrompt sends relaunchCmd and polls until the resumed TUI prompt appears.
// If the shell silently swallowed input or dropped Enter during prompt initialization,
// it verifies the pane is still at the pre-relaunch shell (never a booting TUI or trust prompt)
// and retries cleanly once.
func relaunchAndWaitForPrompt(ctx context.Context, m Multiplexer, pane Pane, relaunchCmd string, preRelaunchTail string, opts ReloadOptions) (PaneAnalysis, error) {
	overallDeadline := time.Now().Add(opts.ResumeTimeout)
	swallowCheckAfter := opts.SettleDelay * 12
	if maxCheck := opts.ResumeTimeout / 2; maxCheck > 0 && swallowCheckAfter > maxCheck {
		swallowCheckAfter = maxCheck
	}
	if swallowCheckAfter < opts.PollInterval*3 {
		swallowCheckAfter = opts.PollInterval * 3
	}

	psc, hasPSC := m.(PaneShellChecker)
	bpi, hasBPI := m.(BlockProcessInspector)

	if err := sendRelaunchCommand(ctx, m, pane, relaunchCmd, opts); err != nil {
		return PaneAnalysis{}, err
	}
	sentAt := time.Now()
	retriedSwallow := false
	var lastAnalysis PaneAnalysis

	for {
		if err := sleepCtx(ctx, opts.PollInterval); err != nil {
			return PaneAnalysis{}, err
		}
		capText, err := m.Capture(ctx, pane.ID)
		if err != nil {
			return PaneAnalysis{}, fmt.Errorf("capture pane while waiting for %s resume: %w", opts.Provider, err)
		}
		an := classifyPaneForProvider(opts.Provider, pane, capText)
		lastAnalysis = an
		if an.ScreenState == StateIdle || an.ScreenState == StateStalled {
			return an, nil
		}
		if an.ScreenState == StateOther && !retriedSwallow && time.Since(sentAt) >= swallowCheckAfter && time.Now().Before(overallDeadline) {
			// Never resend into a trust prompt, onboarding/ToS screen, login screen, or booting TUI.
			if strings.Contains(an.Reason, "trust prompt") ||
				strings.Contains(an.Reason, "onboarding/terms prompt") ||
				containsAnyFold(tailSlice(nonEmptyLines(capText), 10), "sign in", "authenticating", "loading conversation") {
				continue
			}

			stillAtShell := true
			if hasPSC {
				if atShell, confirmed := psc.IsPaneIdleAtShell(ctx, pane.ID); confirmed {
					stillAtShell = atShell
				}
			} else if hasBPI {
				shellPID, fgPID := bpi.InspectBlockPIDs(ctx, pane.ID)
				if shellPID > 0 && fgPID > 0 && fgPID != shellPID {
					stillAtShell = false
				}
			}
			if !stillAtShell {
				continue
			}

			lines := nonEmptyLines(capText)
			tail2 := tailSlice(lines, 2)
			joinedSpaced := strings.Join(tail2, " ")
			joinedTight := strings.Join(tail2, "")
			// Only assume the command was swallowed when the screen still matches the pre-relaunch
			// shell; only assume Enter was dropped when the shell prompt line itself changed to show
			// the typed relaunch command. If the screen changed to anything else (e.g. a booting TUI),
			// do not inject duplicate input.
			screenUnchanged := preRelaunchTail != "" && tailFingerprint(capText) == preRelaunchTail
			cmdTypedWithoutEnter := !screenUnchanged && hasPendingShellCommand(capText) &&
				(strings.Contains(joinedSpaced, relaunchCmd) || strings.Contains(joinedTight, relaunchCmd))
			if !cmdTypedWithoutEnter && !screenUnchanged {
				continue
			}

			retriedSwallow = true
			if cmdTypedWithoutEnter {
				// Command text reached the shell prompt, only Enter was dropped.
				_ = m.SendKey(ctx, pane.ID, KeyEnter)
			} else {
				// Shell prompt initialization swallowed or truncated the command; clear line and resend.
				_ = m.SendKey(ctx, pane.ID, KeyCtrlU)
				_ = sleepCtx(ctx, opts.SettleDelay)
				if rerr := sendRelaunchCommand(ctx, m, pane, relaunchCmd, opts); rerr != nil {
					return PaneAnalysis{}, rerr
				}
			}
			sentAt = time.Now()
			continue
		}
		if time.Now().After(overallDeadline) {
			if strings.Contains(lastAnalysis.Reason, "onboarding/terms prompt") || strings.Contains(lastAnalysis.Reason, "trust prompt") {
				return PaneAnalysis{}, fmt.Errorf("timed out after %s waiting for resumed %s prompt (blocked on %s)", opts.ResumeTimeout, opts.Provider, lastAnalysis.Reason)
			}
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
