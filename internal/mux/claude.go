package mux

import (
	"path/filepath"
	"regexp"
	"strings"
)

const claudeLimitMenuPhrase = "stop and wait for limit to reset"

var (
	// Matches Claude Code's usage-limit modal option line, e.g.:
	//   ❯ 1. Stop and wait for limit to reset
	//     1. Stop and wait for limit to reset
	//   > 1. Stop and wait for limit to reset
	//   ❯ Stop and wait for limit to reset
	claudeLimitMenuOptionRe = regexp.MustCompile(`(?i)^(?:[❯>›]\s*)?(?:\d+\.\s*)?stop and wait for limit to reset(?:\s*\([^)]*\))?$`)

	// Matches a leading selector cursor or numbered menu prefix on a Claude Code option line.
	claudeMenuOptionPrefixRe = regexp.MustCompile(`^(?:[❯>›]\s*)?(?:\d+\.\s*)`)

	// Matches a numbered menu option line (with or without selection cursor), used so
	// highlighted sibling options like "❯ 2. Switch to extra usage" are never mistaken
	// for an active composer prompt below the menu.
	claudeNumberedOptionRe = regexp.MustCompile(`^(?:[❯>›]\s*)?\d+\.\s+`)

	nonInteractiveClaudeSubcommands = map[string]bool{
		"auth":              true,
		"config":            true,
		"doctor":            true,
		"help":              true,
		"install":           true,
		"mcp":               true,
		"migrate-installer": true,
		"plugin":            true,
		"plugins":           true,
		"setup-token":       true,
		"update":            true,
		"upgrade":           true,
	}

	// Claude flags that consume a following value token (used for argv scanning).
	claudeValueFlags = map[string]bool{
		"-r":                     true,
		"--resume":               true,
		"--model":                true,
		"--fallback-model":       true,
		"--effort":               true,
		"--permission-mode":      true,
		"--settings":             true,
		"--add-dir":              true,
		"--agent":                true,
		"--agents":               true,
		"--mcp-config":           true,
		"--system-prompt":        true,
		"--append-system-prompt": true,
		"--output-format":        true,
		"--input-format":         true,
		"--allowedtools":         true,
		"--disallowedtools":      true,
		"--tools":                true,
		"--max-turns":            true,
		"--session-id":           true,
		"-w":                     true,
		"--worktree":             true,
		"--cwd":                  true,
	}
)

// IsInteractiveClaudeArgv reports whether argv represents a live interactive Claude Code TUI
// process, excluding print mode (-p/--print), version/help checks, and non-interactive subcommands.
func IsInteractiveClaudeArgv(argv []string) bool {
	unwrapped, ok := unwrapClaudeArgv(argv)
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
			lowFlag := strings.ToLower(a)
			flagName := lowFlag
			hasEq := false
			if eqIdx := strings.IndexByte(lowFlag, '='); eqIdx > 0 {
				flagName = lowFlag[:eqIdx]
				hasEq = true
			}
			switch flagName {
			case "-p", "--print", "-v", "--version", "-h", "--help":
				return false
			}
			if !hasEq && claudeValueFlags[flagName] && i+1 < len(args) {
				i++
			}
			continue
		}
		if nonInteractiveClaudeSubcommands[strings.ToLower(a)] {
			return false
		}
		// First non-flag token is an initial prompt for an interactive session.
		return true
	}
	return true
}

func isClaudeExecutable(arg0 string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg0)))
	return base == "claude" || base == "claude.exe" ||
		base == "claude-code" || base == "claude-code.exe"
}

func isClaudeScriptPath(arg string) bool {
	if isClaudeExecutable(arg) {
		return true
	}
	slashed := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(arg), `\`, "/"))
	return strings.HasSuffix(slashed, "/claude.js") ||
		strings.HasSuffix(slashed, "/claude-code/cli.js") ||
		strings.HasSuffix(slashed, "/@anthropic-ai/claude-code/cli.js")
}

func unwrapClaudeArgv(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	if isClaudeExecutable(argv[0]) {
		return argv, true
	}
	base0 := strings.ToLower(filepath.Base(strings.TrimSpace(argv[0])))
	switch base0 {
	case "env":
		for i := 1; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if a == "" || strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
				continue
			}
			return unwrapClaudeArgv(argv[i:])
		}
	case "node", "node.exe", "bun", "bun.exe", "deno", "deno.exe":
		for i := 1; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if a == "" {
				continue
			}
			if a == "--" {
				if i+1 < len(argv) && isClaudeScriptPath(argv[i+1]) {
					return argv[i+1:], true
				}
				return nil, false
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isClaudeScriptPath(a) {
				return argv[i:], true
			}
			return nil, false
		}
	}
	return nil, false
}

// ClassifyClaudePane inspects a terminal screen capture for a live interactive Claude Code
// session and detects whether it is blocked on Claude Code's interactive usage-limit modal
// ("Stop and wait for limit to reset"), running normally (idle/busy), or another program.
func ClassifyClaudePane(pane Pane, capture string) PaneAnalysis {
	lines := nonEmptyLines(capture)
	if len(lines) == 0 {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "empty pane"}
	}

	tail := tailSlice(lines, 30)
	bottom := tailSlice(lines, 12)
	last6 := tailSlice(lines, 6)
	last3 := tailSlice(lines, 3)

	// Reject Antigravity CLI and Codex CLI panes explicitly.
	if hasAgyHeader(tail) || hasAgyModelIndicator(last3) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy pane (not claude)"}
	}
	if hasCodexChrome(tail) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "codex pane (not claude)"}
	}

	// If Claude Code printed its exit resume banner near the bottom, it has exited to shell.
	for _, l := range last6 {
		if strings.Contains(strings.ToLower(l), "claude --resume ") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "claude exited to shell"}
		}
	}

	// Check for an active Claude Code usage-limit modal in the bottom 20 non-empty lines.
	if menuIdx, hasSelector, ok := findClaudeLimitMenuOption(lines); ok {
		below := lines[menuIdx+1:]
		menuStillBlocking := !containsAnyFold(below, "esc to interrupt") &&
			!hasActiveWorkSpinner(below) &&
			!hasClaudeInputBoxBelow(below) &&
			(len(below) == 0 || !isClaudeShellPromptLine(below[len(below)-1]))

		ctxStart := menuIdx - 6
		if ctxStart < 0 {
			ctxStart = 0
		}
		menuWindow := lines[ctxStart:]
		hasMenuContext := hasSelector || hasClaudeLimitMenuContext(menuWindow)

		if menuStillBlocking && hasMenuContext {
			state := StateStalled
			reason := "claude usage-limit menu open"
			if pane.IsSelf {
				state = StateSelf
				reason = "self claude pane (stalled)"
			}
			return PaneAnalysis{
				State:       state,
				ScreenState: StateStalled,
				ModalOpen:   true,
				Reason:      reason,
			}
		}
	}

	if isClaudeShellPromptLine(lines[len(lines)-1]) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not a claude pane"}
	}

	hasClaudeBrand := isClaudeCodeOnlyScreen(bottom) ||
		(hasClaudeComposer(lines) && containsAnyFold(last3, "? for shortcuts", "esc to interrupt"))
	if !hasClaudeBrand {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not a claude pane"}
	}

	var screenState PaneState
	var reason string
	if containsAnyFold(bottom, "esc to interrupt") || hasBusySpinner(tailSlice(bottom, 10)) {
		screenState = StateBusy
		reason = "claude busy (no usage-limit menu open)"
	} else {
		screenState = StateIdle
		reason = "claude idle (no usage-limit menu open)"
	}

	state := screenState
	if pane.IsSelf {
		state = StateSelf
		reason = "self claude pane (" + string(screenState) + ")"
	}
	return PaneAnalysis{
		State:       state,
		ScreenState: screenState,
		Reason:      reason,
	}
}

// findClaudeLimitMenuOption scans the last 20 non-empty lines for Claude Code's standalone
// "Stop and wait for limit to reset" option line (supporting 2-line wraps on narrow panes)
// while rejecting code snippets, diffs, quoted strings, and task-drawer rows.
// Returns the last line index of the matched option and whether it had a selector/number prefix.
func findClaudeLimitMenuOption(lines []string) (idx int, hasSelector bool, ok bool) {
	start := len(lines) - 20
	if start < 0 {
		start = 0
	}
	foundIdx := -1
	foundSelector := false
	for i := start; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if isDisqualifiedClaudeMenuLine(line) {
			continue
		}
		if claudeLimitMenuOptionRe.MatchString(line) {
			foundIdx = i
			foundSelector = claudeMenuOptionPrefixRe.MatchString(line)
			continue
		}
		// Support narrow terminals where the option wraps across two consecutive lines.
		if i+1 < len(lines) {
			next := strings.TrimSpace(lines[i+1])
			if isDisqualifiedClaudeMenuLine(next) {
				continue
			}
			body := stripClaudeMenuPrefix(line)
			if len(body) >= 4 && strings.HasPrefix(claudeLimitMenuPhrase, strings.ToLower(body)) {
				if claudeLimitMenuOptionRe.MatchString(line+" "+next) || claudeLimitMenuOptionRe.MatchString(line+next) {
					foundIdx = i + 1
					foundSelector = claudeMenuOptionPrefixRe.MatchString(line)
					i++
				}
			}
		}
	}
	if foundIdx < 0 {
		return -1, false, false
	}
	return foundIdx, foundSelector, true
}

func isDisqualifiedClaudeMenuLine(line string) bool {
	if line == "" || isAgyDrawerItemLine(line) {
		return true
	}
	for _, prefix := range []string{"+", "-", "//", "#", "\"", "'", "`", "⎿"} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func stripClaudeMenuPrefix(line string) string {
	loc := claudeMenuOptionPrefixRe.FindStringIndex(line)
	if loc == nil {
		return strings.TrimSpace(line)
	}
	return strings.TrimSpace(line[loc[1]:])
}

func hasClaudeLimitMenuContext(lines []string) bool {
	return containsAnyFold(
		lines,
		"esc to cancel",
		"enter to confirm",
		"enter to select",
		"what do you want to do?",
		"hit your limit",
		"usage limit",
		"rate limit",
		"switch to extra usage",
		"extra usage",
		"upgrade your plan",
		"claude code",
		"bypass permissions on",
		"shift+tab to cycle",
		"accept edits on",
		"plan mode on",
	)
}

func isClaudeComposerPromptLine(line string) bool {
	t := strings.TrimSpace(line)
	if claudeNumberedOptionRe.MatchString(t) {
		return false
	}
	if t == "❯" || strings.HasPrefix(t, "❯ ") {
		return true
	}
	if t == ">" || strings.HasPrefix(t, "> ") {
		return !isShellPromptContent(strings.TrimSpace(strings.TrimPrefix(t, ">")))
	}
	return false
}

// hasClaudeInputBoxBelow reports whether a live Claude Code composer prompt appears below
// a previously printed limit-menu line, proving the modal is historical scrollback rather
// than currently blocking the pane.
func hasClaudeInputBoxBelow(below []string) bool {
	if len(below) == 0 {
		return false
	}
	for i, line := range below {
		if strings.Contains(line, horizontalRule) {
			end := i + 5
			if end > len(below) {
				end = len(below)
			}
			for j := i + 1; j < end; j++ {
				if isClaudeComposerPromptLine(below[j]) {
					return true
				}
			}
		}
	}
	hasPrompt := false
	for _, line := range below {
		if isClaudeComposerPromptLine(line) {
			hasPrompt = true
			break
		}
	}
	if hasPrompt && containsAnyFold(
		below,
		"? for shortcuts",
		"bypass permissions on",
		"shift+tab to cycle",
		"accept edits on",
		"plan mode on",
	) {
		return true
	}
	return false
}

func hasClaudeComposer(lines []string) bool {
	return hasClaudeInputBoxBelow(tailSlice(lines, 12))
}

func isClaudeShellPromptLine(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" {
		return false
	}
	if pad := strings.Index(t, "    "); pad >= 0 {
		t = strings.TrimRight(t[:pad], " \t")
	}
	if t == "$" || t == "#" || t == "%" || t == "> $" || t == "> #" {
		return true
	}
	last := t[len(t)-1]
	if last == '$' || last == '#' || last == '%' {
		before := t[:len(t)-1]
		if before != "" {
			prev := before[len(before)-1]
			if prev == ' ' || prev == ':' || prev == '~' || prev == '/' || prev == ']' || prev == ')' {
				return true
			}
			if strings.Contains(before, "@") || strings.HasPrefix(before, "~/") || strings.HasPrefix(before, "/") {
				return true
			}
		}
	}
	for _, sep := range []string{"$ ", "# "} {
		if idx := strings.Index(t, sep); idx >= 0 {
			before := strings.TrimSpace(t[:idx])
			if before == "" || before == ">" || strings.Contains(before, "@") || strings.HasPrefix(before, "~") || strings.HasPrefix(before, "/") {
				return true
			}
		}
	}
	return false
}
