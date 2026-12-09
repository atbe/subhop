package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// ShellInitOptions controls optional shell helpers emitted by `subhop shell-init`.
type ShellInitOptions struct {
	WithAliases bool
	WithPrompt  bool
}

func (a *App) cmdShellInit(g GlobalFlags, args []string) int {
	if len(args) == 0 {
		printShellInitHelp(a.Stdout)
		return 0
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			printShellInitHelp(a.Stdout)
			return 0
		}
	}

	fs := a.newFlagSet("shell-init")
	withAliases := fs.Bool("with-aliases", false, "include short aliases (shb, shw, shs)")
	withPrompt := fs.Bool("with-prompt", false, "include 0ms cache-only _subhop_statusline prompt helper")
	jsonOut := fs.Bool("json", g.JSON, "output structured JSON")

	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printShellInitHelp(a.Stdout)
			return 0
		}
		return 2
	}
	g.JSON = *jsonOut

	if fs.NArg() != 1 {
		return a.fail(g, 2, errors.New("usage: subhop shell-init <bash|zsh|fish> [--with-aliases] [--with-prompt]"))
	}

	shell := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	opts := ShellInitOptions{
		WithAliases: *withAliases,
		WithPrompt:  *withPrompt,
	}
	script, err := ShellInitScript(shell, opts)
	if err != nil {
		return a.fail(g, 2, err)
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":           true,
			"shell":        shell,
			"with_aliases": opts.WithAliases,
			"with_prompt":  opts.WithPrompt,
			"script":       script,
		})
	}

	_, _ = fmt.Fprint(a.Stdout, script)
	return 0
}

func printShellInitHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: subhop shell-init <bash|zsh|fish> [--with-aliases] [--with-prompt] [--json]

Emit eval-ready shell initialization code for subhop:
  - Dynamic tab completions for providers, commands, and saved accounts
  - --with-aliases  Add short aliases: shb='subhop best', shw='subhop watch', shs='subhop status'
  - --with-prompt   Add 0ms cache-only _subhop_statusline prompt helper (zero network calls)

Examples:
  # Zsh (~/.zshrc)
  eval "$(subhop shell-init zsh)"
  eval "$(subhop shell-init zsh --with-aliases --with-prompt)"

  # Bash (~/.bashrc)
  eval "$(subhop shell-init bash --with-aliases --with-prompt)"

  # Fish (~/.config/fish/config.fish)
  subhop shell-init fish --with-aliases --with-prompt | source
`)
}

// ShellInitScript returns an eval-safe initialization script for bash, zsh, or fish.
func ShellInitScript(shell string, opts ShellInitOptions) (string, error) {
	sh := strings.ToLower(strings.TrimSpace(shell))
	comp, err := CompletionScript(sh)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	switch sh {
	case "bash":
		b.WriteString("# subhop shell-init (bash)\n")
		b.WriteString(strings.TrimSpace(comp))
		b.WriteByte('\n')
		if opts.WithAliases {
			b.WriteByte('\n')
			b.WriteString(bashAliasesSnippet)
		}
		if opts.WithPrompt {
			b.WriteByte('\n')
			b.WriteString(bashPromptSnippet)
		}
	case "zsh":
		b.WriteString("# subhop shell-init (zsh)\n")
		b.WriteString(zshEvalCompletion(comp))
		if opts.WithAliases {
			b.WriteByte('\n')
			b.WriteString(zshAliasesSnippet)
		}
		if opts.WithPrompt {
			b.WriteByte('\n')
			b.WriteString(zshPromptSnippet)
		}
	case "fish":
		b.WriteString("# subhop shell-init (fish)\n")
		b.WriteString(strings.TrimSpace(comp))
		b.WriteByte('\n')
		if opts.WithAliases {
			b.WriteByte('\n')
			b.WriteString(fishAliasesSnippet)
		}
		if opts.WithPrompt {
			b.WriteByte('\n')
			b.WriteString(fishPromptSnippet)
		}
	default:
		return "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", shell)
	}
	return b.String(), nil
}

// zshEvalCompletion converts the fpath-style #compdef script into an eval-safe
// snippet that registers `_subhop` via `compdef` when compinit is loaded.
func zshEvalCompletion(comp string) string {
	lines := strings.Split(strings.TrimSpace(comp), "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "#compdef subhop" || trimmed == `_subhop "$@"` {
			continue
		}
		filtered = append(filtered, line)
	}
	body := strings.TrimSpace(strings.Join(filtered, "\n"))
	return body + "\n\nif (( $+functions[compdef] )); then\n  compdef _subhop subhop\nfi\n"
}

const bashAliasesSnippet = `# subhop ergonomic aliases
alias shb='subhop best'
alias shw='subhop watch'
alias shs='subhop status'
`

const zshAliasesSnippet = `# subhop ergonomic aliases
alias shb='subhop best'
alias shw='subhop watch'
alias shs='subhop status'
`

const fishAliasesSnippet = `# subhop ergonomic aliases
alias shb 'subhop best'
alias shw 'subhop watch'
alias shs 'subhop status'
`

const bashPromptSnippet = `# 0ms cache-only quota prompt helper (add '$(_subhop_statusline)' to PS1)
_subhop_statusline() {
  local out
  out="$(subhop statusline --format compact "$@" 2>/dev/null)" || return 0
  if [[ -n "$out" ]]; then
    printf '%s' "$out"
  fi
}
`

const zshPromptSnippet = `# 0ms cache-only quota prompt helper (use: setopt PROMPT_SUBST; RPROMPT='$(_subhop_statusline)')
_subhop_statusline() {
  local out
  out="$(subhop statusline --format compact "$@" 2>/dev/null)" || return 0
  [[ -n "$out" ]] && printf '%s' "$out"
}
`

const fishPromptSnippet = `# 0ms cache-only quota prompt helper (call inside fish_prompt or fish_right_prompt)
function _subhop_statusline --description '0ms cache-only subhop quota statusline'
  set -l out (subhop statusline --format compact $argv 2>/dev/null)
  if test -n "$out"
    printf '%s' "$out"
  end
end
`
