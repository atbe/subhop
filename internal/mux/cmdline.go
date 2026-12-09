package mux

import (
	"errors"
	"path/filepath"
	"strings"
)

var (
	// Resume/prompt boolean flags stripped before relaunching with --conversation=<uuid>.
	strippedBoolFlags = map[string]bool{
		"-c":         true,
		"--continue": true,
		"-continue":  true,
	}

	// Resume/prompt flags that take a value argument (stripped along with their value).
	strippedValueFlags = map[string]bool{
		"-r":                   true,
		"--resume":             true,
		"-resume":              true,
		"--conversation":       true,
		"-conversation":        true,
		"-i":                   true,
		"--prompt-interactive": true,
		"-prompt-interactive":  true,
		"-p":                   true,
		"--print":              true,
		"-print":               true,
		"--prompt":             true,
		"-prompt":              true,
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

// PreserveAgyArgs extracts the executable and all non-resume, non-initial-prompt flags from origArgv.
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

	args := effective[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			// Preserve anything after -- verbatim.
			for j := i; j < len(args); j++ {
				preserved = append(preserved, sanitizeArgControlChars(args[j]))
			}
			break
		}

		// Check flag=value forms.
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 && strings.HasPrefix(arg, "-") {
			flagName := arg[:eqIdx]
			if strippedBoolFlags[flagName] || strippedValueFlags[flagName] {
				continue
			}
			preserved = append(preserved, sanitizeArgControlChars(arg))
			continue
		}

		if strippedBoolFlags[arg] {
			continue
		}
		if strippedValueFlags[arg] {
			// Skip the following value token if present.
			if i+1 < len(args) {
				i++
			}
			continue
		}
		preserved = append(preserved, sanitizeArgControlChars(arg))
	}
	return bin, preserved
}

// ExtractArgvConversationID extracts the authoritative strict UUID conversation ID
// from an interactive agy process argv (--conversation, --resume, -r), returning the
// last valid UUID present before `--`.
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
		arg := args[i]
		if arg == "--" {
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 && strings.HasPrefix(arg, "-") {
			flagName := arg[:eqIdx]
			if isAgyConversationFlag(flagName) {
				val := strings.TrimSpace(arg[eqIdx+1:])
				if IsValidUUID(val) {
					found = val
				}
			}
			continue
		}
		if isAgyConversationFlag(arg) && i+1 < len(args) {
			i++
			val := strings.TrimSpace(args[i])
			if IsValidUUID(val) {
				found = val
			}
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

var (
	agyPersistSafeBoolFlags = map[string]bool{
		"--dangerously-skip-permissions": true,
		"--yolo":                         true,
		"--worktree":                     true,
		"--no-alt-screen":                true,
		"--verbose":                      true,
		"-v":                             true,
	}
	agyPersistSafeValueFlags = map[string]bool{
		"--model":   true,
		"-m":        true,
		"--mode":    true,
		"--effort":  true,
		"--add-dir": true,
		"--project": true,
		"--agent":   true,
		"--cd":      true,
		"-C":        true,
	}
)

// SanitizePersistedFlags filters startup flags down to a strict non-secret allowlist
// before persisting recovery hints to disk (auto-state.json).
func SanitizePersistedFlags(prov string, flags []string) []string {
	if len(flags) == 0 {
		return nil
	}
	if normalizeMuxProvider(prov) == "codex" {
		_, preserved := PreserveCodexArgs(append([]string{"codex"}, flags...))
		return preserved
	}
	var out []string
	for i := 0; i < len(flags); i++ {
		arg := sanitizeArgControlChars(strings.TrimSpace(flags[i]))
		if arg == "" || arg == "--" {
			break
		}
		if eqIdx := strings.IndexByte(arg, '='); eqIdx > 0 && strings.HasPrefix(arg, "-") {
			flagName := arg[:eqIdx]
			if agyPersistSafeValueFlags[flagName] {
				out = append(out, arg)
			}
			continue
		}
		if agyPersistSafeBoolFlags[arg] {
			out = append(out, arg)
			continue
		}
		if agyPersistSafeValueFlags[arg] {
			out = append(out, arg)
			if i+1 < len(flags) {
				i++
				out = append(out, sanitizeArgControlChars(flags[i]))
			}
		}
	}
	return out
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
