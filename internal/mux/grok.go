package mux

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// Grok prints resume guidance such as:
	//   Resume this session with: grok --resume <uuid>
	//   grok --resume <uuid>
	//   grok -r <uuid>
	grokResumeLinePattern = regexp.MustCompile(`(?i)^\s*(?:Resume this session with:\s*)?(?:Run\s+` + "`?" + `)?grok\s+(?:--resume|-r)(?:=|\s+)([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})` + "`?" + `\s*$`)
	grokResumePrefixRe    = regexp.MustCompile(`(?i)(?:Resume this session with:\s*)?(?:Run\s+` + "`?" + `)?grok\s+(?:--resume|-r)(?:=|\s+|$)`)

	nonInteractiveGrokSubcommands = map[string]bool{
		"about":         true,
		"agent":         true,
		"agent-host":    true,
		"ah":            true,
		"automations":   true,
		"bedrock":       true,
		"clone":         true,
		"cloud":         true,
		"completions":   true,
		"config":        true,
		"disk-usage":    true,
		"doctor":        true,
		"du":            true,
		"env":           true,
		"export":        true,
		"generate-rule": true,
		"help":          true,
		"inspect":       true,
		"leader":        true,
		"login":         true,
		"logout":        true,
		"mcp":           true,
		"memory":        true,
		"models":        true,
		"persist":       true,
		"plugin":        true,
		"plugins":       true,
		"rule":          true,
		"sessions":      true,
		"setup":         true,
		"skills":        true,
		"team":          true,
		"trace":         true,
		"update":        true,
		"usage":         true,
		"v":             true,
		"version":       true,
		"whoami":        true,
		"worker":        true,
		"worktree":      true,
		"wrap":          true,
	}

	grokNonInteractiveFlags = map[string]bool{
		"-p":            true,
		"--print":       true,
		"--single":      true,
		"--prompt-file": true,
		"--prompt-json": true,
		"-h":            true,
		"--help":        true,
		"-v":            true,
		"--version":     true,
	}

	// Allowlisted non-secret Grok startup boolean flags safe to replay on reload.
	grokSafeBoolFlags = map[string]bool{
		"--always-approve":     true,
		"--fullscreen":         true,
		"--minimal":            true,
		"--no-alt-screen":      true,
		"--no-memory":          true,
		"--no-plan":            true,
		"--no-subagents":       true,
		"--disable-web-search": true,
	}

	// Allowlisted non-secret Grok startup value flags safe to replay on reload.
	grokSafeValueFlags = map[string]bool{
		"--permission-mode":  true,
		"-m":                 true,
		"--model":            true,
		"--reasoning-effort": true,
		"--effort":           true,
		"--sandbox":          true,
		"--add-dir":          true,
		"--cwd":              true,
		"--agent":            true,
		"--max-turns":        true,
		"--allow":            true,
		"--allowedTools":     true,
		"--allowed-tools":    true,
		"--deny":             true,
		"--disallowedTools":  true,
		"--disallowed-tools": true,
		"--tools":            true,
		"-w":                 true,
		"--worktree":         true,
		"--worktree-ref":     true,
		"--ref":              true,
	}

	grokStrippedBoolFlags = map[string]bool{
		"-c":             true,
		"--continue":     true,
		"--fork-session": true,
		"--oauth":        true,
		"--debug":        true,
		"--restore-code": true,
	}

	grokStrippedValueFlags = map[string]bool{
		"-r":              true,
		"--resume":        true,
		"-s":              true,
		"--session-id":    true,
		"--fork":          true,
		"--leader-socket": true,
		"--debug-file":    true,
	}

	grokAllValueFlags = map[string]bool{
		"--permission-mode":        true,
		"-m":                       true,
		"--model":                  true,
		"--reasoning-effort":       true,
		"--effort":                 true,
		"--sandbox":                true,
		"--add-dir":                true,
		"--cwd":                    true,
		"--agent":                  true,
		"--agents":                 true,
		"--max-turns":              true,
		"--allow":                  true,
		"--allowedTools":           true,
		"--allowed-tools":          true,
		"--deny":                   true,
		"--disallowedTools":        true,
		"--disallowed-tools":       true,
		"--tools":                  true,
		"-w":                       true,
		"--worktree":               true,
		"--worktree-ref":           true,
		"--ref":                    true,
		"-r":                       true,
		"--resume":                 true,
		"-s":                       true,
		"--session-id":             true,
		"--fork":                   true,
		"--leader-socket":          true,
		"--debug-file":             true,
		"--json-schema":            true,
		"--output-format":          true,
		"--rules":                  true,
		"--system-prompt":          true,
		"--system-prompt-file":     true,
		"--system-prompt-override": true,
		"--print":                  true,
		"--prompt-file":            true,
		"--prompt-json":            true,
	}
)

// IsInteractiveGrokArgv reports whether argv represents a live interactive Grok TUI
// process, excluding non-interactive subcommands and headless -p/--single runs.
func IsInteractiveGrokArgv(argv []string) bool {
	unwrapped, ok := unwrapGrokArgv(argv)
	if !ok || len(unwrapped) == 0 {
		return false
	}
	args := unwrapped[1:]
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			flagName := a
			if eqIdx := strings.IndexByte(a, '='); eqIdx > 0 {
				flagName = a[:eqIdx]
			}
			if grokNonInteractiveFlags[flagName] {
				return false
			}
			if !strings.Contains(a, "=") && grokAllValueFlags[flagName] && i+1 < len(args) {
				if !isFlagLikeToken(args[i+1]) {
					i++
				}
			}
			continue
		}
		if nonInteractiveGrokSubcommands[strings.ToLower(a)] {
			return false
		}
		// Positional initial prompt starts here; interactive TUI.
		return true
	}
	return true
}

func isGrokExecutable(arg0 string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg0)))
	return base == "grok" || base == "grok.exe"
}

func unwrapGrokArgv(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	if isGrokExecutable(argv[0]) {
		return argv, true
	}
	base0 := strings.ToLower(filepath.Base(strings.TrimSpace(argv[0])))
	if base0 == "env" {
		for i := 1; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if a == "" || strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
				continue
			}
			return unwrapGrokArgv(argv[i:])
		}
	}
	return nil, false
}

func isFlagLikeToken(tok string) bool {
	t := strings.TrimSpace(tok)
	return strings.HasPrefix(t, "-") && t != "-"
}

func isKnownGrokFlagToken(tok string) bool {
	if !isFlagLikeToken(tok) {
		return false
	}
	if tok == "--" {
		return true
	}
	name := tok
	if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
		name = tok[:eqIdx]
	}
	return grokNonInteractiveFlags[name] || grokSafeBoolFlags[name] || grokSafeValueFlags[name] || grokStrippedBoolFlags[name] || grokStrippedValueFlags[name] || grokAllValueFlags[name]
}

// ValidateGrokReloadArgv verifies that origArgv contains only non-secret allowlisted
// startup flags (plus stripped resume/debug flags) before replaying into a terminal.
func ValidateGrokReloadArgv(origArgv []string) error {
	if len(origArgv) == 0 {
		return nil
	}
	effective := origArgv
	if unwrapped, ok := unwrapGrokArgv(origArgv); ok {
		effective = unwrapped
	}
	args := effective[1:]
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			// Stop at prompt boundary.
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			if grokStrippedBoolFlags[flagName] || grokStrippedValueFlags[flagName] || grokSafeValueFlags[flagName] {
				continue
			}
			return errors.New("grok argv contains non-allowlisted or potentially secret flag (" + flagName + "); refusing unsafe replay")
		}
		if grokStrippedBoolFlags[arg] || grokSafeBoolFlags[arg] {
			continue
		}
		if grokStrippedValueFlags[arg] || grokSafeValueFlags[arg] {
			if i+1 < len(args) && !isFlagLikeToken(args[i+1]) {
				i++
			}
			continue
		}
		return errors.New("grok argv contains non-allowlisted or potentially secret flag (" + arg + "); refusing unsafe replay")
	}
	return nil
}

// PreserveGrokArgs extracts the grok executable and allowlisted non-secret startup flags,
// stripping resume/session/prompt tokens and stopping at the positional prompt boundary.
func PreserveGrokArgs(origArgv []string) (bin string, preserved []string) {
	bin = "grok"
	if len(origArgv) == 0 {
		return bin, nil
	}
	effective := origArgv
	wasWrapped := false
	if unwrapped, ok := unwrapGrokArgv(origArgv); ok {
		wasWrapped = len(unwrapped) != len(origArgv)
		effective = unwrapped
	}
	if cand := sanitizeArgControlChars(strings.TrimSpace(effective[0])); cand != "" && isGrokExecutable(cand) {
		if wasWrapped {
			bin = "grok"
		} else {
			bin = cand
		}
	}

	args := effective[1:]
	for i := 0; i < len(args); i++ {
		arg := sanitizeArgControlChars(strings.TrimSpace(args[i]))
		if arg == "" {
			continue
		}
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			// Positional prompt starts here; drop prompt and stop scanning.
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			if grokSafeValueFlags[flagName] {
				preserved = append(preserved, arg)
			}
			continue
		}
		if grokSafeBoolFlags[arg] {
			preserved = append(preserved, arg)
			continue
		}
		if grokSafeValueFlags[arg] {
			if i+1 >= len(args) {
				if arg == "-w" || arg == "--worktree" {
					preserved = append(preserved, arg)
				}
				continue
			}
			next := sanitizeArgControlChars(args[i+1])
			if isFlagLikeToken(next) {
				if arg == "-w" || arg == "--worktree" {
					preserved = append(preserved, arg)
				}
				continue
			}
			preserved = append(preserved, arg, next)
			i++
			continue
		}
		if grokStrippedBoolFlags[arg] {
			continue
		}
		if (grokStrippedValueFlags[arg] || grokAllValueFlags[arg]) && i+1 < len(args) {
			if !isFlagLikeToken(args[i+1]) {
				i++
			}
			continue
		}
	}
	return bin, preserved
}

// ExtractGrokArgvConversationID extracts a strict UUID from -r/--resume/-s/--session-id in origArgv.
func ExtractGrokArgvConversationID(origArgv []string) (string, bool) {
	if len(origArgv) == 0 {
		return "", false
	}
	effective := origArgv
	if unwrapped, ok := unwrapGrokArgv(origArgv); ok {
		effective = unwrapped
	}
	args := effective[1:]
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			val := strings.TrimSpace(arg[eqIdx+1:])
			if (flagName == "--resume" || flagName == "-r" || flagName == "--session-id" || flagName == "-s") && IsValidUUID(val) {
				return val, true
			}
			continue
		}
		if arg == "--resume" || arg == "-r" || arg == "--session-id" || arg == "-s" {
			if i+1 < len(args) {
				val := strings.TrimSpace(args[i+1])
				if IsValidUUID(val) {
					return val, true
				}
				if !isFlagLikeToken(val) {
					i++
				}
			}
			continue
		}
		if grokAllValueFlags[arg] && i+1 < len(args) && !isFlagLikeToken(args[i+1]) {
			i++
		}
	}
	return "", false
}

type grokActiveSessionRow struct {
	SessionID string `json:"session_id"`
	PID       int    `json:"pid"`
}

// LookupGrokActiveSessionByPID resolves the active Grok session UUID for pid
// from $GROK_HOME/active_sessions.json (or ~/.grok/active_sessions.json).
func LookupGrokActiveSessionByPID(pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	grokHome := strings.TrimSpace(os.Getenv("GROK_HOME"))
	if grokHome == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			grokHome = filepath.Join(home, ".grok")
		}
	}
	if grokHome == "" {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(grokHome, "active_sessions.json"))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	var rows []grokActiveSessionRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return "", false
	}
	for _, r := range rows {
		if r.PID == pid && IsValidUUID(strings.TrimSpace(r.SessionID)) {
			return strings.TrimSpace(r.SessionID), true
		}
	}
	return "", false
}

// BuildGrokRelaunchCommand constructs a POSIX-safe Grok resume command preserving
// allowlisted startup flags. Uses `--resume <uuid>` when sessionID is a valid UUID,
// or `-c` when sessionID is empty.
func BuildGrokRelaunchCommand(origArgv []string, sessionID string) (string, []string, error) {
	if sessionID != "" && !IsValidUUID(sessionID) {
		return "", nil, errors.New("refused non-UUID grok session ID")
	}
	bin, preserved := PreserveGrokArgs(origArgv)
	var parts []string
	parts = append(parts, ShellQuote(bin))
	for _, f := range preserved {
		parts = append(parts, ShellQuote(f))
	}
	if sessionID != "" {
		parts = append(parts, "--resume", ShellQuote(sessionID))
	} else {
		parts = append(parts, "-c")
	}
	return strings.Join(parts, " "), preserved, nil
}

// PreviewGrokRelaunchCommand builds a dry-run preview of the Grok relaunch command.
func PreviewGrokRelaunchCommand(origArgv []string) (string, []string) {
	bin, preserved := PreserveGrokArgs(origArgv)
	var parts []string
	parts = append(parts, ShellQuote(bin))
	for _, f := range preserved {
		parts = append(parts, ShellQuote(f))
	}
	parts = append(parts, "--resume", "<session-id>")
	return strings.Join(parts, " "), preserved
}

func extractAllGrokConversationMatches(capture string) []convMatch {
	lines := nonEmptyLines(capture)
	var matches []convMatch
	for idx := 0; idx < len(lines); idx++ {
		line := lines[idx]
		if m := grokResumeLinePattern.FindStringSubmatch(line); len(m) == 2 && IsValidUUID(m[1]) {
			matches = append(matches, convMatch{id: m[1], lineIndex: idx})
			continue
		}
		if idx+1 < len(lines) && len(line) < 72 && grokResumePrefixRe.MatchString(line) {
			if m := grokResumeLinePattern.FindStringSubmatch(line + lines[idx+1]); len(m) == 2 && IsValidUUID(m[1]) {
				matches = append(matches, convMatch{id: m[1], lineIndex: idx + 1})
				idx++
				continue
			}
			if m := grokResumeLinePattern.FindStringSubmatch(line + " " + lines[idx+1]); len(m) == 2 && IsValidUUID(m[1]) {
				matches = append(matches, convMatch{id: m[1], lineIndex: idx + 1})
				idx++
			}
		}
	}
	return matches
}

func hasMalformedGrokConversationLine(capture string) bool {
	lines := nonEmptyLines(capture)
	tail := tailSlice(lines, 25)
	for idx := 0; idx < len(tail); idx++ {
		line := tail[idx]
		if !grokResumePrefixRe.MatchString(line) {
			continue
		}
		if grokResumeLinePattern.MatchString(line) {
			continue
		}
		if idx+1 < len(tail) && len(line) < 72 {
			if grokResumeLinePattern.MatchString(line+tail[idx+1]) || grokResumeLinePattern.MatchString(line+" "+tail[idx+1]) {
				idx++
				continue
			}
		}
		return true
	}
	return false
}

func extractGrokInputDraft(capture string) (string, bool) {
	lines := nonEmptyLines(capture)
	tail := tailSlice(lines, 6)
	for i := len(tail) - 1; i >= 0; i-- {
		line := strings.TrimSpace(tail[i])
		if line == ">" || line == "›" {
			return "", false
		}
		var draft string
		switch {
		case strings.HasPrefix(line, "› "):
			draft = strings.TrimSpace(strings.TrimPrefix(line, "›"))
		case strings.HasPrefix(line, "> "):
			draft = strings.TrimSpace(strings.TrimPrefix(line, ">"))
		default:
			continue
		}
		if draft == "" {
			return "", false
		}
		low := strings.ToLower(draft)
		if strings.HasPrefix(low, "ask ") || strings.HasPrefix(low, "type ") || strings.HasPrefix(low, "use @") || strings.HasPrefix(low, "send ") {
			return "", false
		}
		return draft, true
	}
	return "", false
}

func hasUnsentGrokDraftInput(capture string) bool {
	_, ok := extractGrokInputDraft(capture)
	return ok
}

// extractGrokTrailingTurnLines returns up to 6 lines immediately above Grok's live
// `>` / `›` prompt (stopping at any earlier user prompt), falling back to the last
// 10 lines when no prompt is visible.
func extractGrokTrailingTurnLines(lines []string) []string {
	start := len(lines) - 6
	if start < 0 {
		start = 0
	}
	promptIdx := -1
	for i := len(lines) - 1; i >= start; i-- {
		t := strings.TrimSpace(lines[i])
		if t == ">" || strings.HasPrefix(t, "> ") || t == "›" || strings.HasPrefix(t, "› ") {
			promptIdx = i
			break
		}
	}
	if promptIdx < 0 {
		return appendWrappedWarningLines(tailSlice(lines, 10))
	}
	minIdx := promptIdx - 8
	if minIdx < 0 {
		minIdx = 0
	}
	var rev []string
	for i := promptIdx - 1; i >= minIdx && len(rev) < 6; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if t == ">" || strings.HasPrefix(t, "> ") || t == "›" || strings.HasPrefix(t, "› ") {
			break
		}
		rev = append(rev, t)
	}
	out := make([]string, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return appendWrappedWarningLines(out)
}

// ClassifyGrokPane classifies a live multiplexer pane running Grok CLI.
func ClassifyGrokPane(pane Pane, capture string) PaneAnalysis {
	lines := nonEmptyLines(capture)
	if len(lines) == 0 {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "empty pane"}
	}

	tail20 := tailSlice(lines, 20)
	tail8 := tailSlice(lines, 8)
	last6 := tailSlice(lines, 6)
	last4 := tailSlice(lines, 4)

	// Reject folder trust / approval prompts before any session starts.
	if containsAnyFold(tail20, "do you trust", "trust this folder", "trust the contents") {
		return PaneAnalysis{
			State:       StateOther,
			ScreenState: StateOther,
			ModalOpen:   true,
			Reason:      "grok folder trust prompt open",
		}
	}

	// Detect exited grok session back at shell prompt.
	for _, l := range last6 {
		if grokResumeLinePattern.MatchString(l) {
			return PaneAnalysis{
				State:       StateOther,
				ScreenState: StateOther,
				Reason:      "grok exited to shell",
			}
		}
	}

	// Reject Antigravity CLI, Codex CLI, and Claude Code panes explicitly.
	if hasAgyHeader(tail20) || hasAgyModelIndicator(tailSlice(lines, 3)) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy pane (not grok)"}
	}
	if hasCodexChrome(tail20) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "codex pane (not grok)"}
	}
	if isClaudeCodeOnlyScreen(tail20) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "claude code pane (not grok)"}
	}

	hasGrokChrome := containsAnyFold(tail20, "grok build", "grok-build", "supergrok", "ctrl+o to toggle") ||
		containsAnyFold(last4, "grok.com", "/dashboard")
	if !hasGrokChrome {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not a grok pane"}
	}

	hasInterrupt := containsAnyFold(tail8, "esc to cancel", "esc to interrupt")
	hasActiveWork := hasInterrupt || hasActiveWorkSpinner(tail8) || containsAnyFold(tail8, "thinking...", "working...", "running tool")
	grokQuotaWindow := extractGrokTrailingTurnLines(lines)
	hasQuotaStall := isQuotaStalled(grokQuotaWindow) || containsAnyFold(grokQuotaWindow, "plan limit reached", "upgrade to supergrok")

	var screenState PaneState
	var reason string
	switch {
	case !hasActiveWork && hasQuotaStall:
		screenState = StateStalled
		reason = "grok quota-stalled (reloadable)"
	case hasActiveWork:
		screenState = StateBusy
		reason = "grok actively generating or executing tools"
	default:
		screenState = StateIdle
		reason = "grok idle at prompt"
	}

	state := screenState
	if pane.IsSelf {
		state = StateSelf
		reason = "self grok pane (" + string(screenState) + ")"
	}
	return PaneAnalysis{
		State:       state,
		ScreenState: screenState,
		Reason:      reason,
	}
}
