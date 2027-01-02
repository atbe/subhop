package mux

import (
	"errors"
	"path/filepath"
	"strings"
)

var (
	// Allowlisted non-secret agy startup boolean flags safe to replay and persist.
	agySafeBoolFlags = map[string]bool{
		"--dangerously-skip-permissions": true,
		"--yolo":                         true,
		"--worktree":                     true,
		"--no-alt-screen":                true,
		"--verbose":                      true,
		"-v":                             true,
		"--sandbox":                      true,
		"--no-server":                    true,
		"--server":                       true,
		"--remote-agent":                 true,
		"--remote-control":               true,
	}

	// Allowlisted non-secret agy startup value flags safe to replay and persist.
	agySafeValueFlags = map[string]bool{
		"--model":    true,
		"-m":         true,
		"--mode":     true,
		"--effort":   true,
		"--add-dir":  true,
		"--project":  true,
		"--agent":    true,
		"--cd":       true,
		"-C":         true,
		"--log-file": true,
	}

	// Live-only agy value flags preserved during in-place relaunch but excluded
	// from persisted recovery hints on disk (may contain inline session settings).
	agyLiveOnlyValueFlags = map[string]bool{
		"--settings": true,
	}

	// Prompt flags that accept an initial prompt value; in unquoted ps output
	// their text may split across many space-separated tokens.
	agyPromptValueFlags = map[string]bool{
		"-i":                   true,
		"--prompt-interactive": true,
		"-prompt-interactive":  true,
		"-p":                   true,
		"--print":              true,
		"-print":               true,
		"--prompt":             true,
		"-prompt":              true,
	}

	// Resume/mode boolean flags stripped before relaunching with --conversation=<uuid>.
	strippedBoolFlags = map[string]bool{
		"-c":                       true,
		"--continue":               true,
		"-continue":                true,
		"--new-project":            true,
		"--disable-slash-commands": true,
		"--hub":                    true,
	}

	// Non-prompt resume/print value flags stripped along with their value argument.
	strippedValueFlags = map[string]bool{
		"-r":              true,
		"--resume":        true,
		"-resume":         true,
		"--conversation":  true,
		"-conversation":   true,
		"--hub-port":      true,
		"--input-format":  true,
		"--output-format": true,
		"--json-schema":   true,
		"--print-timeout": true,
	}

	// Allowlisted non-secret Claude Code startup boolean flags.
	claudeSafeBoolFlags = map[string]bool{
		"--dangerously-skip-permissions":       true,
		"--allow-dangerously-skip-permissions": true,
		"--verbose":                            true,
		"--chrome":                             true,
		"--no-chrome":                          true,
		"--ide":                                true,
		"--bare":                               true,
		"--brief":                              true,
		"--restricted":                         true,
		"--safe-mode":                          true,
		"--strict-mcp-config":                  true,
		"--ax-screen-reader":                   true,
		"--disable-slash-commands":             true,
		"--tmux":                               true,
		"-w":                                   true,
		"--worktree":                           true,
	}

	// Allowlisted non-secret Claude Code startup value flags.
	claudeSafeValueFlags = map[string]bool{
		"--model":            true,
		"--effort":           true,
		"--permission-mode":  true,
		"--fallback-model":   true,
		"--add-dir":          true,
		"--agent":            true,
		"--plugin-dir":       true,
		"--autocompact":      true,
		"--allowedTools":     true,
		"--allowed-tools":    true,
		"--disallowedTools":  true,
		"--disallowed-tools": true,
		"--tools":            true,
		"--setting-sources":  true,
		"--debug-file":       true,
		"-n":                 true,
		"--name":             true,
		"--cd":               true,
		"-C":                 true,
	}

	claudePromptFlags = map[string]bool{
		"-p":                     true,
		"--print":                true,
		"-print":                 true,
		"-i":                     true,
		"--prompt-interactive":   true,
		"--prompt":               true,
		"--system-prompt":        true,
		"--append-system-prompt": true,
	}

	claudeStrippedBoolFlags = map[string]bool{
		"-c":                         true,
		"--continue":                 true,
		"-continue":                  true,
		"--fork-session":             true,
		"--bg":                       true,
		"--background":               true,
		"--desktop":                  true,
		"--no-session-persistence":   true,
		"--include-partial-messages": true,
		"--include-hook-events":      true,
		"--replay-user-messages":     true,
		"--forward-subagent-text":    true,
		"--exclude-dynamic-system-prompt-sections": true,
	}

	claudeStrippedValueFlags = map[string]bool{
		"-r":                                   true,
		"--resume":                             true,
		"-resume":                              true,
		"--session-id":                         true,
		"--from-pr":                            true,
		"--teleport":                           true,
		"--cloud":                              true,
		"--settings":                           true,
		"--mcp-config":                         true,
		"--agents":                             true,
		"--betas":                              true,
		"--plugin-url":                         true,
		"--file":                               true,
		"--environment":                        true,
		"--input-format":                       true,
		"--output-format":                      true,
		"--json-schema":                        true,
		"--max-budget-usd":                     true,
		"--permission-prompts":                 true,
		"--prompt-suggestions":                 true,
		"--remote-control":                     true,
		"--remote-control-session-name-prefix": true,
		"--system-prompt-snapshot":             true,
		"-d":                                   true,
		"--debug":                              true,
	}

	nonInteractiveAgySubcommands = map[string]bool{
		"acp":            true,
		"agent":          true,
		"agents":         true,
		"changelog":      true,
		"conversations":  true,
		"help":           true,
		"install":        true,
		"mcp":            true,
		"mic-serve":      true,
		"models":         true,
		"plugin":         true,
		"plugins":        true,
		"remote-control": true,
		"update":         true,
		"usage":          true,
	}
)

// IsInteractiveAgyArgv reports whether argv represents a live interactive agy TUI process
// (excluding non-interactive subcommands and --hub background processes).
// Unwraps common interpreter/launcher prefixes (env, node, bun, deno).
func IsInteractiveAgyArgv(argv []string) bool {
	unwrapped, ok := unwrapAgyArgv(argv)
	if !ok || len(unwrapped) == 0 {
		return false
	}
	for _, a := range unwrapped[1:] {
		if a == "--hub" || strings.HasPrefix(a, "--hub=") || a == "-hub" {
			return false
		}
	}
	if len(unwrapped) >= 2 && !strings.HasPrefix(unwrapped[1], "-") {
		if nonInteractiveAgySubcommands[strings.ToLower(strings.TrimSpace(unwrapped[1]))] {
			return false
		}
	}
	return true
}

func isAgyExecutable(arg0 string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg0)))
	return base == "agy" || base == "agy.exe" ||
		base == "antigravity" || base == "antigravity.exe" ||
		base == "antigravity-cli" || base == "antigravity-cli.exe"
}

func unwrapAgyArgv(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	if isAgyExecutable(argv[0]) {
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
			return unwrapAgyArgv(argv[i:])
		}
	case "node", "node.exe", "bun", "bun.exe", "deno", "deno.exe":
		for i := 1; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if a == "" {
				continue
			}
			if a == "--" {
				if i+1 < len(argv) && isAgyExecutable(argv[i+1]) {
					return argv[i+1:], true
				}
				return nil, false
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isAgyExecutable(a) {
				return argv[i:], true
			}
			return nil, false
		}
	}
	return nil, false
}

// isBoundedPromptValue reports whether val is unambiguously a complete single
// argv element (e.g. from NUL-delimited /proc/cmdline) followed by flag tokens,
// rather than the first word of an unquoted ps-split multi-word prompt.
func isBoundedPromptValue(val string, rest []string) bool {
	if len(rest) == 0 {
		return false
	}
	if !strings.ContainsAny(val, " \t\r\n") {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(rest[0]), "-")
}

func isKnownAgyFlagToken(tok string) bool {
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
	return agySafeBoolFlags[name] || agySafeValueFlags[name] || agyLiveOnlyValueFlags[name] ||
		agyPromptValueFlags[name] || strippedBoolFlags[name] || strippedValueFlags[name]
}

func preserveAgyFlags(args []string, includeLiveOnly bool) []string {
	var preserved []string
	allowedValue := func(name string) bool {
		return agySafeValueFlags[name] || (includeLiveOnly && agyLiveOnlyValueFlags[name])
	}
	for i := 0; i < len(args); i++ {
		arg := sanitizeArgControlChars(strings.TrimSpace(args[i]))
		if arg == "" {
			continue
		}
		if arg == "--" {
			// Everything after -- is non-flag/positional tail; agy rejects positional args.
			break
		}
		if !strings.HasPrefix(arg, "-") {
			// Interactive agy accepts no bare positional arguments. Any bare token
			// indicates unquoted ps-split prompt text or stray tail; stop scanning so
			// flag-like words inside prompt text cannot inject flags on relaunch.
			break
		}

		// Check flag=value forms.
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			val := arg[eqIdx+1:]
			if agyPromptValueFlags[flagName] {
				if !isBoundedPromptValue(val, args[i+1:]) {
					break
				}
				continue
			}
			if strippedBoolFlags[flagName] || strippedValueFlags[flagName] {
				continue
			}
			if allowedValue(flagName) {
				preserved = append(preserved, arg)
			}
			continue
		}

		if agyPromptValueFlags[arg] {
			if i+1 >= len(args) {
				break
			}
			val := args[i+1]
			i++
			if !isBoundedPromptValue(val, args[i+1:]) {
				break
			}
			continue
		}
		if strippedBoolFlags[arg] {
			continue
		}
		if strippedValueFlags[arg] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if agySafeBoolFlags[arg] {
			preserved = append(preserved, arg)
			continue
		}
		if allowedValue(arg) {
			if i+1 >= len(args) {
				continue
			}
			next := sanitizeArgControlChars(args[i+1])
			if isKnownAgyFlagToken(strings.TrimSpace(next)) {
				continue
			}
			preserved = append(preserved, arg, next)
			i++
			continue
		}
		// Unknown flag without '=': skip a single following non-flag value token so
		// non-allowlisted flags (e.g. --api-key secret) do not break scanning before
		// valid flags, while multiple bare words still terminate on the next token.
		if i+1 < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
			i++
		}
	}
	return preserved
}

// PreserveAgyArgs extracts the executable and allowlisted non-resume, non-initial-prompt
// startup flags from origArgv. Unquoted ps prompt remnants, unknown flags, and `--` tails
// are never passed through.
func PreserveAgyArgs(origArgv []string) (bin string, preserved []string) {
	bin = "agy"
	if len(origArgv) == 0 {
		return bin, nil
	}
	effective := origArgv
	wasWrapped := false
	if unwrapped, ok := unwrapAgyArgv(origArgv); ok {
		wasWrapped = len(unwrapped) != len(origArgv)
		effective = unwrapped
	}
	if cand := sanitizeArgControlChars(strings.TrimSpace(effective[0])); cand != "" && isAgyExecutable(cand) {
		base := strings.ToLower(filepath.Base(cand))
		if wasWrapped || base == "antigravity" || base == "antigravity.exe" || base == "antigravity-cli" || base == "antigravity-cli.exe" {
			bin = "agy"
		} else {
			bin = cand
		}
	}
	return bin, preserveAgyFlags(effective[1:], true)
}

func isClaudeExecutable(arg0 string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg0)))
	return base == "claude" || base == "claude.exe"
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
				if i+1 < len(argv) && isClaudeExecutable(argv[i+1]) {
					return argv[i+1:], true
				}
				return nil, false
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isClaudeExecutable(a) {
				return argv[i:], true
			}
			return nil, false
		}
	}
	return nil, false
}

func isKnownClaudeFlagToken(tok string) bool {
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
	return claudeSafeBoolFlags[name] || claudeSafeValueFlags[name] ||
		claudePromptFlags[name] || claudeStrippedBoolFlags[name] || claudeStrippedValueFlags[name]
}

func preserveClaudeFlags(args []string) []string {
	var preserved []string
	for i := 0; i < len(args); i++ {
		arg := sanitizeArgControlChars(strings.TrimSpace(args[i]))
		if arg == "" {
			continue
		}
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			// Positional prompt starts here; stop scanning so flag-like words
			// inside an unquoted ps prompt never leak into preserved flags.
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 {
			flagName := arg[:eqIdx]
			val := arg[eqIdx+1:]
			if claudePromptFlags[flagName] {
				if !isBoundedPromptValue(val, args[i+1:]) {
					break
				}
				continue
			}
			if claudeStrippedBoolFlags[flagName] || claudeStrippedValueFlags[flagName] {
				continue
			}
			if claudeSafeValueFlags[flagName] {
				preserved = append(preserved, arg)
			}
			continue
		}
		if claudePromptFlags[arg] {
			if i+1 >= len(args) {
				break
			}
			// In Claude Code, -p/--print can act as a boolean flag before other flags
			// (e.g. `claude -p --model opus "prompt"`) or directly precede the prompt.
			if (arg == "-p" || arg == "--print" || arg == "-print") && strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
				continue
			}
			val := args[i+1]
			i++
			if !isBoundedPromptValue(val, args[i+1:]) {
				break
			}
			continue
		}
		if claudeStrippedBoolFlags[arg] {
			continue
		}
		if claudeStrippedValueFlags[arg] {
			if i+1 < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
				i++
			}
			continue
		}
		if claudeSafeBoolFlags[arg] {
			preserved = append(preserved, arg)
			continue
		}
		if claudeSafeValueFlags[arg] {
			if i+1 >= len(args) {
				continue
			}
			next := sanitizeArgControlChars(args[i+1])
			if isKnownClaudeFlagToken(strings.TrimSpace(next)) {
				continue
			}
			preserved = append(preserved, arg, next)
			i++
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
			i++
		}
	}
	return preserved
}

// PreserveClaudeArgs extracts the claude executable and allowlisted non-secret startup
// flags from origArgv, stripping resume/print flags, secrets, unknown flags, and prompts.
func PreserveClaudeArgs(origArgv []string) (bin string, preserved []string) {
	bin = "claude"
	if len(origArgv) == 0 {
		return bin, nil
	}
	effective := origArgv
	wasWrapped := false
	if unwrapped, ok := unwrapClaudeArgv(origArgv); ok {
		wasWrapped = len(unwrapped) != len(origArgv)
		effective = unwrapped
	}
	if cand := sanitizeArgControlChars(strings.TrimSpace(effective[0])); cand != "" && isClaudeExecutable(cand) {
		if wasWrapped {
			bin = "claude"
		} else {
			bin = cand
		}
	}
	return bin, preserveClaudeFlags(effective[1:])
}

// ExtractArgvConversationID extracts the authoritative strict UUID conversation ID
// from an interactive agy process argv (--conversation, --resume, -r), returning the
// last valid UUID present before `--` or any prompt boundary.
func ExtractArgvConversationID(origArgv []string) (string, bool) {
	if len(origArgv) == 0 {
		return "", false
	}
	effective := origArgv
	if unwrapped, ok := unwrapAgyArgv(origArgv); ok {
		effective = unwrapped
	}
	args := effective[1:]
	var found string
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
			val := arg[eqIdx+1:]
			if agyPromptValueFlags[flagName] {
				if !isBoundedPromptValue(val, args[i+1:]) {
					break
				}
				continue
			}
			if isAgyConversationFlag(flagName) {
				trimmedVal := strings.TrimSpace(val)
				if IsValidUUID(trimmedVal) {
					found = trimmedVal
				}
			}
			continue
		}
		if agyPromptValueFlags[arg] {
			if i+1 >= len(args) {
				break
			}
			val := args[i+1]
			i++
			if !isBoundedPromptValue(val, args[i+1:]) {
				break
			}
			continue
		}
		if isAgyConversationFlag(arg) {
			if i+1 < len(args) {
				i++
				val := strings.TrimSpace(args[i])
				if IsValidUUID(val) {
					found = val
				}
			}
			continue
		}
		if agySafeBoolFlags[arg] || strippedBoolFlags[arg] {
			continue
		}
		if agySafeValueFlags[arg] || agyLiveOnlyValueFlags[arg] || strippedValueFlags[arg] {
			if i+1 < len(args) && !isKnownAgyFlagToken(strings.TrimSpace(args[i+1])) {
				i++
			}
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i+1]), "-") {
			i++
		}
	}
	if found == "" {
		return "", false
	}
	return found, true
}

func isAgyConversationFlag(flag string) bool {
	switch flag {
	case "--conversation", "-conversation", "--resume", "-resume", "-r":
		return true
	default:
		return false
	}
}

// SanitizePersistedFlags filters startup flags down to a strict non-secret allowlist
// before persisting recovery hints to disk (auto-state.json).
func SanitizePersistedFlags(prov string, flags []string) []string {
	if len(flags) == 0 {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "codex":
		_, preserved := PreserveCodexArgs(append([]string{"codex"}, flags...))
		return preserved
	case "grok":
		_, preserved := PreserveGrokArgs(append([]string{"grok"}, flags...))
		return preserved
	case "claude":
		return preserveClaudeFlags(flags)
	default:
		return preserveAgyFlags(flags, false)
	}
}

// BuildRelaunchCommand builds a POSIX-safe shell command preserving all non-resume flags
// from origArgv and appending --conversation=<conversationID>.
// conversationID MUST be a strict canonical UUID.
func BuildRelaunchCommand(origArgv []string, conversationID string) (string, []string, error) {
	if !IsValidUUID(conversationID) {
		return "", nil, errors.New("refused non-UUID conversation ID")
	}
	bin, preserved := PreserveAgyArgs(origArgv)
	return formatRelaunchCommand(bin, preserved, "--conversation="+conversationID), preserved, nil
}

// PreviewRelaunchCommand builds a dry-run preview of the relaunch command showing preserved flags.
func PreviewRelaunchCommand(origArgv []string) (string, []string) {
	bin, preserved := PreserveAgyArgs(origArgv)
	return formatRelaunchCommand(bin, preserved, "--conversation=<conversation-id>"), preserved
}

func formatRelaunchCommand(bin string, preserved []string, convFlag string) string {
	parts := make([]string, 0, len(preserved)+2)
	parts = append(parts, ShellQuote(bin))
	inserted := false
	for _, arg := range preserved {
		if !inserted && arg == "--" {
			parts = append(parts, convFlag)
			inserted = true
		}
		parts = append(parts, ShellQuote(arg))
	}
	if !inserted {
		parts = append(parts, convFlag)
	}
	return strings.Join(parts, " ")
}

// ShellQuote quotes arg safely for POSIX shells (sh, bash, zsh) and fish.
// Safe bare words are returned unquoted; all other values are single-quoted with
// '\” for single quotes and '\\' for backslashes so quoting is identical in POSIX sh and fish.
func ShellQuote(arg string) string {
	clean := sanitizeArgControlChars(arg)
	if clean == "" {
		return "''"
	}
	if isSafeBareShellWord(clean) {
		return clean
	}
	var b strings.Builder
	b.Grow(len(clean) + 4)
	b.WriteByte('\'')
	for i := 0; i < len(clean); i++ {
		switch clean[i] {
		case '\'':
			b.WriteString(`'\''`)
		case '\\':
			b.WriteString(`'\\'`)
		default:
			b.WriteByte(clean[i])
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func isSafeBareShellWord(s string) bool {
	if len(s) == 0 {
		return false
	}
	// Leading '=' triggers zsh EQUALS command-path expansion; '%' triggers fish process expansion.
	if s[0] == '=' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '+' || c == '=' || c == ',' || c == '-':
		default:
			return false
		}
	}
	return true
}

func sanitizeArgControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
