package mux

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// Codex prints either:
	//   codex resume <uuid>
	// or:
	//   To continue this session, run codex resume <uuid>
	codexResumeLinePattern = regexp.MustCompile(`^\s*(?:To continue this session,\s+run\s+)?codex\s+resume\s+([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*$`)

	nonInteractiveCodexSubcommands = map[string]bool{
		"a":                true,
		"apply":            true,
		"app-server":       true,
		"archive":          true,
		"cloud":            true,
		"completion":       true,
		"debug":            true,
		"delete":           true,
		"doctor":           true,
		"e":                true,
		"exec":             true,
		"exec-server":      true,
		"features":         true,
		"help":             true,
		"login":            true,
		"logout":           true,
		"mcp":              true,
		"migrate-nfs-db":   true,
		"migrate-rollouts": true,
		"plugin":           true,
		"queue":            true,
		"remote-control":   true,
		"review":           true,
		"sandbox":          true,
		"unarchive":        true,
		"update":           true,
	}

	// Allowlisted non-secret Codex startup boolean flags safe to replay on reload.
	codexSafeBoolFlags = map[string]bool{
		"--dangerously-bypass-approvals-and-sandbox": true,
		"--dangerously-bypass-hook-trust":            true,
		"--full-auto":                                true,
		"--approve-for-me":                           true,
		"--strict-config":                            true,
		"--cloud":                                    true,
		"--oss":                                      true,
		"--worktree":                                 true,
		"--search":                                   true,
		"--no-alt-screen":                            true,
		"--no-daemon":                                true,
	}

	// Allowlisted non-secret Codex startup value flags safe to replay on reload.
	// Explicitly excludes -c/--config (which may contain inline bearer tokens or
	// API headers) and --remote (which may contain URL credentials).
	codexSafeValueFlags = map[string]bool{
		"--enable":                true,
		"--disable":               true,
		"--remote-auth-token-env": true,
		"--env":                   true,
		"-m":                      true,
		"--model":                 true,
		"--local-provider":        true,
		"-p":                      true,
		"--profile":               true,
		"-s":                      true,
		"--sandbox":               true,
		"-C":                      true,
		"--cd":                    true,
		"--add-dir":               true,
		"-a":                      true,
		"--ask-for-approval":      true,
	}

	// All Codex flags that consume a following value token (used for argv parsing).
	codexValueFlags = map[string]bool{
		"-c":                      true,
		"--config":                true,
		"--enable":                true,
		"--disable":               true,
		"--remote":                true,
		"--remote-auth-token-env": true,
		"--env":                   true,
		"-m":                      true,
		"--model":                 true,
		"--local-provider":        true,
		"-p":                      true,
		"--profile":               true,
		"-s":                      true,
		"--sandbox":               true,
		"-C":                      true,
		"--cd":                    true,
		"--add-dir":               true,
		"-a":                      true,
		"--ask-for-approval":      true,
	}

	codexStrippedBoolFlags = map[string]bool{
		"--last":                    true,
		"--all":                     true,
		"--include-non-interactive": true,
	}

	codexStrippedValueFlags = map[string]bool{
		"-i":      true,
		"--image": true,
	}
)

// IsInteractiveCodexArgv reports whether argv represents a live interactive Codex TUI
// process (bare `codex [flags]` or `codex [flags] resume ...`), excluding non-interactive
// subcommands like `codex exec`, `codex app-server`, or `codex login`.
func IsInteractiveCodexArgv(argv []string) bool {
	unwrapped, ok := unwrapCodexArgv(argv)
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
			if !strings.Contains(a, "=") && (codexValueFlags[a] || codexStrippedValueFlags[a]) && i+1 < len(args) {
				i++
			}
			continue
		}
		low := strings.ToLower(a)
		if nonInteractiveCodexSubcommands[low] {
			return false
		}
		// First non-flag token is either "resume"/"fork"/"agents" or an initial prompt.
		return true
	}
	return true
}

func isCodexExecutable(arg0 string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg0)))
	return base == "codex" || base == "codex.exe" ||
		base == "codex-cli" || base == "codex-cli.exe"
}

func unwrapCodexArgv(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	if isCodexExecutable(argv[0]) {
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
			return unwrapCodexArgv(argv[i:])
		}
	case "node", "node.exe", "bun", "bun.exe", "deno", "deno.exe":
		for i := 1; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if a == "" {
				continue
			}
			if a == "--" {
				if i+1 < len(argv) && isCodexExecutable(argv[i+1]) {
					return argv[i+1:], true
				}
				return nil, false
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isCodexExecutable(a) || strings.HasSuffix(strings.ToLower(a), "/codex.js") || strings.HasSuffix(strings.ToLower(a), `\codex.js`) {
				return argv[i:], true
			}
			return nil, false
		}
	}
	return nil, false
}

// ValidateCodexReloadArgv verifies that origArgv contains only non-secret allowlisted
// startup flags (plus stripped resume/image flags and positionals) that can be safely
// reported and replayed into a terminal without exposing credentials such as `-c`
// bearer token overrides or `--remote` URLs.
func ValidateCodexReloadArgv(origArgv []string) error {
	if len(origArgv) == 0 {
		return nil
	}
	effective := origArgv
	if unwrapped, ok := unwrapCodexArgv(origArgv); ok {
		effective = unwrapped
	}
	args := effective[1:]
	sawSubcmd := false
	sawSessionID := false
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			if !sawSubcmd && (strings.EqualFold(arg, "resume") || strings.EqualFold(arg, "fork")) {
				sawSubcmd = true
				continue
			}
			if sawSubcmd && !sawSessionID && IsValidUUID(arg) {
				sawSessionID = true
				continue
			}
			// First non-subcommand positional begins the user prompt; stop scanning
			// so flag-like words inside an unquoted ps prompt are never validated as CLI flags.
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			if codexStrippedBoolFlags[flagName] || codexStrippedValueFlags[flagName] || codexSafeValueFlags[flagName] {
				continue
			}
			return errors.New("codex argv contains non-allowlisted or potentially secret flag (" + flagName + "); refusing unsafe replay")
		}
		if codexStrippedBoolFlags[arg] || codexSafeBoolFlags[arg] {
			continue
		}
		if codexStrippedValueFlags[arg] || codexSafeValueFlags[arg] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		return errors.New("codex argv contains non-allowlisted or potentially secret flag (" + arg + "); refusing unsafe replay")
	}
	return nil
}

func isKnownCodexFlagToken(tok string) bool {
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return false
	}
	if tok == "--" {
		return true
	}
	name := tok
	if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
		name = tok[:eqIdx]
	}
	return codexSafeBoolFlags[name] || codexSafeValueFlags[name] || codexValueFlags[name] || codexStrippedBoolFlags[name] || codexStrippedValueFlags[name]
}

// PreserveCodexArgs extracts the codex executable and allowlisted non-secret startup flags
// (--dangerously-bypass-approvals-and-sandbox, --full-auto, --model, --sandbox, etc.),
// stripping resume subcommand tokens, resume-only flags, non-allowlisted flags, and prompts.
func PreserveCodexArgs(origArgv []string) (bin string, preserved []string) {
	bin = "codex"
	if len(origArgv) == 0 {
		return bin, nil
	}
	effective := origArgv
	wasWrapped := false
	if unwrapped, ok := unwrapCodexArgv(origArgv); ok {
		wasWrapped = len(unwrapped) != len(origArgv)
		effective = unwrapped
	}
	if cand := sanitizeArgControlChars(strings.TrimSpace(effective[0])); cand != "" && isCodexExecutable(cand) {
		base := strings.ToLower(filepath.Base(cand))
		if wasWrapped || base == "codex-cli" || base == "codex-cli.exe" {
			bin = "codex"
		} else {
			bin = cand
		}
	}

	args := effective[1:]
	sawSubcmd := false
	sawSessionID := false
	for i := 0; i < len(args); i++ {
		arg := sanitizeArgControlChars(strings.TrimSpace(args[i]))
		if arg == "" {
			continue
		}
		if arg == "--" {
			// Positional prompt after -- is intentionally dropped on resume.
			break
		}
		if strings.HasPrefix(arg, "-") {
			if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
				flagName := arg[:eqIdx]
				if codexSafeValueFlags[flagName] {
					preserved = append(preserved, arg)
				}
				continue
			}
			if codexSafeBoolFlags[arg] {
				preserved = append(preserved, arg)
				continue
			}
			if codexSafeValueFlags[arg] {
				if i+1 >= len(args) {
					continue
				}
				next := sanitizeArgControlChars(args[i+1])
				if isKnownCodexFlagToken(strings.TrimSpace(next)) {
					continue
				}
				preserved = append(preserved, arg, next)
				i++
				continue
			}
			if codexStrippedBoolFlags[arg] {
				continue
			}
			// Skip stripped or non-allowlisted value flags along with their argument so values never leak.
			if (codexStrippedValueFlags[arg] || codexValueFlags[arg]) && i+1 < len(args) {
				i++
				continue
			}
			// Unknown flag without '=': consume a single non-flag value token if present
			// so unknown value flags do not truncate subsequent allowlisted flags.
			if i+1 < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
				i++
			}
			continue
		}
		// Allow resume/fork subcommand and optional session UUID; any other positional
		// token starts the user prompt so stop scanning to block prompt-to-flag injection.
		if !sawSubcmd && (strings.EqualFold(arg, "resume") || strings.EqualFold(arg, "fork")) {
			sawSubcmd = true
			continue
		}
		if sawSubcmd && !sawSessionID && IsValidUUID(arg) {
			sawSessionID = true
			continue
		}
		break
	}
	return bin, preserved
}

// ExtractCodexArgvConversationID extracts a strict UUID session ID from an interactive
// `codex [flags] resume <uuid>` argv before `--`.
func ExtractCodexArgvConversationID(origArgv []string) (string, bool) {
	if len(origArgv) == 0 {
		return "", false
	}
	effective := origArgv
	if unwrapped, ok := unwrapCodexArgv(origArgv); ok {
		effective = unwrapped
	}
	args := effective[1:]
	sawResume := false
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && (codexValueFlags[arg] || codexStrippedValueFlags[arg]) && i+1 < len(args) {
				i++
			}
			continue
		}
		if !sawResume {
			if strings.EqualFold(arg, "resume") {
				sawResume = true
				continue
			}
			// First positional token is a prompt or another subcommand, not `resume`.
			return "", false
		}
		if IsValidUUID(arg) {
			return arg, true
		}
		return "", false
	}
	return "", false
}

// ExtractCodexConversationID extracts the last strict `codex resume <uuid>` line
// printed by Codex on exit. Rejects non-UUID values and shell metacharacters.
func ExtractCodexConversationID(capture string) (string, bool) {
	matches := extractAllCodexConversationMatches(capture)
	if len(matches) == 0 {
		return "", false
	}
	return matches[len(matches)-1].id, true
}

func extractAllCodexConversationMatches(capture string) []convMatch {
	lines := nonEmptyLines(capture)
	var matches []convMatch
	for idx := 0; idx < len(lines); idx++ {
		line := lines[idx]
		m := codexResumeLinePattern.FindStringSubmatch(line)
		if len(m) == 2 && IsValidUUID(m[1]) {
			matches = append(matches, convMatch{id: m[1], lineIndex: idx})
			continue
		}
		// Handle narrow panes where `codex resume <uuid>` wraps across two lines.
		if strings.Contains(line, "codex resume") && idx+1 < len(lines) && len(line) < 72 {
			joined := line + lines[idx+1]
			if jm := codexResumeLinePattern.FindStringSubmatch(joined); len(jm) == 2 && IsValidUUID(jm[1]) {
				matches = append(matches, convMatch{id: jm[1], lineIndex: idx + 1})
				idx++
				continue
			}
			joinedSpace := line + " " + lines[idx+1]
			if jm := codexResumeLinePattern.FindStringSubmatch(joinedSpace); len(jm) == 2 && IsValidUUID(jm[1]) {
				matches = append(matches, convMatch{id: jm[1], lineIndex: idx + 1})
				idx++
			}
		}
	}
	return matches
}

var codexResumeLinePrefix = regexp.MustCompile(`(?i)^\s*(?:To continue this session,\s+run\s+)?codex\s+resume\s+`)

func hasMalformedCodexConversationLine(capture string) bool {
	lines := nonEmptyLines(capture)
	tail := tailSlice(lines, 25)
	for idx := 0; idx < len(tail); idx++ {
		line := tail[idx]
		if !codexResumeLinePrefix.MatchString(line) {
			continue
		}
		if codexResumeLinePattern.MatchString(line) {
			continue
		}
		// Ignore generic help text like "codex resume [OPTIONS]".
		if strings.Contains(line, "[OPTIONS]") || strings.Contains(line, "[SESSION_ID]") || strings.Contains(line, "--last") {
			continue
		}
		// Allow narrow-pane wrapped valid `codex resume <uuid>` pairs.
		if idx+1 < len(tail) && len(line) < 72 {
			if codexResumeLinePattern.MatchString(line+tail[idx+1]) || codexResumeLinePattern.MatchString(line+" "+tail[idx+1]) {
				idx++
				continue
			}
		}
		return true
	}
	return false
}

// BuildCodexRelaunchCommand builds a POSIX-safe shell command preserving startup flags
// from origArgv and resuming either conversationID (strict UUID) or `--last` when empty.
func BuildCodexRelaunchCommand(origArgv []string, conversationID string) (string, []string, error) {
	if conversationID != "" && !IsValidUUID(conversationID) {
		return "", nil, errors.New("refused non-UUID codex conversation ID")
	}
	bin, preserved := PreserveCodexArgs(origArgv)
	return formatCodexRelaunchCommand(bin, preserved, conversationID), preserved, nil
}

// PreviewCodexRelaunchCommand builds a dry-run preview command showing preserved flags.
func PreviewCodexRelaunchCommand(origArgv []string) (string, []string) {
	bin, preserved := PreserveCodexArgs(origArgv)
	parts := make([]string, 0, len(preserved)+3)
	parts = append(parts, ShellQuote(bin))
	for _, arg := range preserved {
		parts = append(parts, ShellQuote(arg))
	}
	parts = append(parts, "resume", "<session-id|--last>")
	return strings.Join(parts, " "), preserved
}

func formatCodexRelaunchCommand(bin string, preserved []string, conversationID string) string {
	parts := make([]string, 0, len(preserved)+3)
	parts = append(parts, ShellQuote(bin))
	for _, arg := range preserved {
		parts = append(parts, ShellQuote(arg))
	}
	parts = append(parts, "resume")
	if conversationID != "" {
		parts = append(parts, conversationID)
	} else {
		parts = append(parts, "--last")
	}
	return strings.Join(parts, " ")
}

// ClassifyCodexPane inspects a terminal capture and determines whether the pane
// is running OpenAI Codex CLI (idle or busy), is the caller's own pane, or is another program.
func ClassifyCodexPane(pane Pane, capture string) PaneAnalysis {
	lines := nonEmptyLines(capture)
	if len(lines) == 0 {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "empty pane"}
	}

	tail := tailSlice(lines, 30)
	bottom := tailSlice(lines, 12)
	last6 := tailSlice(lines, 6)
	last3 := tailSlice(lines, 3)

	// Reject folder trust / approval prompts before any session starts.
	for _, l := range bottom {
		if strings.Contains(l, "Do you trust the contents of this directory?") ||
			strings.Contains(l, "Do you trust the contents of this project?") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "codex trust prompt"}
		}
	}

	// If Codex printed its exit summary at the bottom, it has exited to shell.
	for _, l := range last6 {
		if codexResumeLinePattern.MatchString(l) ||
			strings.Contains(l, "To continue this session, run") ||
			strings.HasPrefix(l, "Token usage: total=") {
			return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "codex exited to shell"}
		}
	}

	// Reject Antigravity CLI and Claude Code panes explicitly.
	hasCodexBrand := hasCodexChrome(tail)
	if hasAgyHeader(tail) || hasAgyModelIndicator(last3) {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "agy pane (not codex)"}
	}
	if isClaudeCodeOnlyScreen(bottom) && !hasCodexBrand {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "claude code pane (not codex)"}
	}

	hasShortcuts := containsAnyFold(last3, "? for shortcuts")
	hasContextLeft := containsAnyFold(last3, "% context left", "context left")
	hasInterrupt := containsAnyFold(last3, "esc to interrupt")
	hasModalClose := containsAnyFold(last3, "esc to close", "esc close", "esc to cancel")
	hasCodexPrompt := hasCodexInputPrompt(last6)
	hasSpinner := hasBusySpinner(tailSlice(bottom, 10))
	hasActiveWork := hasActiveWorkSpinner(tailSlice(bottom, 10)) || containsAnyFold(tailSlice(bottom, 6), "working (", "thinking")
	hasRetrySpin := hasRetryingSpinner(tailSlice(bottom, 10))
	codexQuotaWindow := extractCodexTrailingTurnLines(lines)
	hasQuotaStall := isQuotaStalled(codexQuotaWindow)
	hasHardQuotaStall := isHardQuotaStalled(codexQuotaWindow) || containsAnyFold(codexQuotaWindow, "you've hit your usage limit", "out of credits")

	isCodex := hasCodexBrand ||
		hasContextLeft ||
		(hasCodexPrompt && (hasShortcuts || hasInterrupt || hasModalClose || hasQuotaStall)) ||
		(hasShortcuts && containsAnyFold(last3, "gpt-", "o3", "o4", "codex"))

	if !isCodex {
		return PaneAnalysis{State: StateOther, ScreenState: StateOther, Reason: "not a codex pane"}
	}

	var screenState PaneState
	var reason string
	modalOpen := hasModalClose

	// Never treat an actively working or interruptible codex pane as quota-stalled just
	// because recent scrollback still displays a prior usage-limit message.
	quotaStalledReloadable := false
	switch {
	case hasActiveWork || hasInterrupt:
		quotaStalledReloadable = false
	case hasRetrySpin && hasQuotaStall:
		quotaStalledReloadable = true
	case hasHardQuotaStall:
		quotaStalledReloadable = true
	case hasQuotaStall && !hasSpinner:
		quotaStalledReloadable = true
	}

	switch {
	case quotaStalledReloadable:
		screenState = StateStalled
		reason = "codex quota-stalled (reloadable)"
	case hasInterrupt || hasSpinner || hasActiveWork:
		screenState = StateBusy
		reason = "codex actively streaming or running tools"
	case hasModalClose:
		screenState = StateIdle
		reason = "codex modal open"
	case hasShortcuts || hasContextLeft || hasCodexPrompt:
		screenState = StateIdle
		reason = "codex idle at prompt"
	default:
		screenState = StateBusy
		reason = "codex state indeterminate"
	}

	state := screenState
	if pane.IsSelf {
		state = StateSelf
		reason = "self codex pane (" + string(screenState) + ")"
	}
	return PaneAnalysis{
		State:       state,
		ScreenState: screenState,
		ModalOpen:   modalOpen,
		Reason:      reason,
	}
}

func hasCodexChrome(lines []string) bool {
	return containsAnyFold(
		lines,
		"openai codex",
		"codex cli",
		"% context left",
	)
}

func isClaudeCodeOnlyScreen(lines []string) bool {
	return containsAnyFold(
		lines,
		"claude code",
		"bypass permissions on",
		"shift+tab to cycle",
		"accept edits on",
		"plan mode on",
	)
}

func hasCodexInputPrompt(lines []string) bool {
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "›" || strings.HasPrefix(t, "› ") {
			return true
		}
	}
	return false
}

// extractCodexTrailingTurnLines returns up to 6 lines immediately above Codex's live `›`
// prompt (stopping at any earlier user prompt), falling back to the last 10 lines when
// no prompt is visible.
func extractCodexTrailingTurnLines(lines []string) []string {
	start := len(lines) - 6
	if start < 0 {
		start = 0
	}
	promptIdx := -1
	for i := len(lines) - 1; i >= start; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "›" || strings.HasPrefix(t, "› ") {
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
		if t == "›" || strings.HasPrefix(t, "› ") {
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

func extractCodexInputDraft(capture string) (string, bool) {
	lines := nonEmptyLines(capture)
	for _, line := range tailSlice(lines, 6) {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "› ") {
			continue
		}
		draft := strings.TrimSpace(strings.TrimPrefix(t, "›"))
		low := strings.ToLower(draft)
		if draft == "" ||
			strings.HasPrefix(low, "ask codex") ||
			strings.HasPrefix(low, "try \"") {
			continue
		}
		return draft, true
	}
	return "", false
}

func hasUnsentCodexDraftInput(capture string) bool {
	_, ok := extractCodexInputDraft(capture)
	return ok
}
