package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestShellInitScriptsAndFlags(t *testing.T) {
	shells := []struct {
		name         string
		wantComp     string
		wantAlias    string
		wantPrompt   string
		forbidBase   []string
		syntaxBinary string
		syntaxArgs   []string
		evalArgs     func(script string) []string
	}{
		{
			name:         "bash",
			wantComp:     "complete -F _subhop_completions subhop",
			wantAlias:    "alias shb='subhop best'",
			wantPrompt:   "_subhop_statusline()",
			forbidBase:   []string{"alias shb=", "_subhop_statusline"},
			syntaxBinary: "bash",
			syntaxArgs:   []string{"-n"},
			evalArgs: func(script string) []string {
				return []string{"-c", script + "\ntype _subhop_completions >/dev/null\ntype _subhop_statusline >/dev/null\nalias shb shw shs >/dev/null"}
			},
		},
		{
			name:         "zsh",
			wantComp:     "compdef _subhop subhop",
			wantAlias:    "alias shb='subhop best'",
			wantPrompt:   "_subhop_statusline()",
			forbidBase:   []string{"alias shb=", "_subhop_statusline", `_subhop "$@"`},
			syntaxBinary: "zsh",
			syntaxArgs:   []string{"-n"},
			evalArgs: func(script string) []string {
				return []string{"-f", "-c", script + "\n(( $+functions[_subhop] )) && (( $+functions[_subhop_statusline] )) && alias shb shw shs >/dev/null"}
			},
		},
		{
			name:         "fish",
			wantComp:     "complete -c subhop",
			wantAlias:    "alias shb 'subhop best'",
			wantPrompt:   "function _subhop_statusline",
			forbidBase:   []string{"alias shb", "_subhop_statusline"},
			syntaxBinary: "fish",
			syntaxArgs:   []string{"-n"},
			evalArgs: func(script string) []string {
				return []string{"--no-config", "-c", script + "\nfunctions -q _subhop_statusline; and functions -q shb; and functions -q shw; and functions -q shs"}
			},
		},
	}

	for _, tc := range shells {
		t.Run(tc.name, func(t *testing.T) {
			// Default: completions only.
			base, err := ShellInitScript(tc.name, ShellInitOptions{})
			if err != nil {
				t.Fatalf("ShellInitScript(%q, base): %v", tc.name, err)
			}
			if !strings.Contains(base, tc.wantComp) {
				t.Fatalf("base script missing %q:\n%s", tc.wantComp, base)
			}
			for _, bad := range tc.forbidBase {
				if strings.Contains(base, bad) {
					t.Fatalf("base script unexpectedly contains %q", bad)
				}
			}

			// Full: completions + aliases + prompt.
			full, err := ShellInitScript(tc.name, ShellInitOptions{
				WithAliases: true,
				WithPrompt:  true,
			})
			if err != nil {
				t.Fatalf("ShellInitScript(%q, full): %v", tc.name, err)
			}
			for _, want := range []string{
				tc.wantComp,
				tc.wantAlias,
				"subhop watch",
				"subhop status",
				tc.wantPrompt,
				"subhop statusline --format compact",
			} {
				if !strings.Contains(full, want) {
					t.Fatalf("full script missing %q:\n%s", want, full)
				}
			}
			if strings.Contains(full, "\u2014") {
				t.Fatalf("script contains forbidden em dash")
			}

			// Real shell syntax + runtime eval verification when shell binary is present.
			if binPath, err := exec.LookPath(tc.syntaxBinary); err == nil {
				for label, script := range map[string]string{"base": base, "full": full} {
					cmd := exec.Command(binPath, tc.syntaxArgs...)
					cmd.Stdin = strings.NewReader(script)
					if out, serr := cmd.CombinedOutput(); serr != nil {
						t.Fatalf("%s -n (%s) failed: %v\noutput: %s", tc.syntaxBinary, label, serr, string(out))
					}
				}
				evalCmd := exec.Command(binPath, tc.evalArgs(full)...)
				if out, eerr := evalCmd.CombinedOutput(); eerr != nil {
					t.Fatalf("%s eval check failed: %v\noutput: %s", tc.syntaxBinary, eerr, string(out))
				}
			}
		})
	}
}

func TestCmdShellInitCLI(t *testing.T) {
	h := newHarness(t)

	// Help when invoked with no args or --help.
	for _, args := range [][]string{{"shell-init"}, {"shell-init", "--help"}, {"shell-init", "zsh", "-h"}} {
		code, stdout, stderr := h.run(args...)
		if code != 0 {
			t.Fatalf("args %v: exit=%d stderr=%s", args, code, stderr)
		}
		if !strings.Contains(stdout, "subhop shell-init <bash|zsh|fish>") {
			t.Fatalf("args %v: unexpected help output:\n%s", args, stdout)
		}
	}

	// Flags both before and after positional shell name.
	for _, args := range [][]string{
		{"shell-init", "zsh", "--with-aliases", "--with-prompt"},
		{"shell-init", "--with-aliases", "--with-prompt", "zsh"},
	} {
		code, stdout, stderr := h.run(args...)
		if code != 0 {
			t.Fatalf("args %v: exit=%d stderr=%s", args, code, stderr)
		}
		if !strings.Contains(stdout, "compdef _subhop subhop") ||
			!strings.Contains(stdout, "alias shb='subhop best'") ||
			!strings.Contains(stdout, "_subhop_statusline()") {
			t.Fatalf("args %v: missing expected sections:\n%s", args, stdout)
		}
	}

	// JSON mode.
	code, stdout, stderr := h.run("shell-init", "fish", "--with-aliases", "--with-prompt", "--json")
	if code != 0 {
		t.Fatalf("shell-init --json: exit=%d stderr=%s", code, stderr)
	}
	var payload struct {
		OK          bool   `json:"ok"`
		Shell       string `json:"shell"`
		WithAliases bool   `json:"with_aliases"`
		WithPrompt  bool   `json:"with_prompt"`
		Script      string `json:"script"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("decode json: %v\nraw: %s", err, stdout)
	}
	if !payload.OK || payload.Shell != "fish" || !payload.WithAliases || !payload.WithPrompt || !strings.Contains(payload.Script, "function _subhop_statusline") {
		t.Fatalf("unexpected json payload: %+v", payload)
	}

	// Error cases: unsupported shell, extra positional args.
	for _, args := range [][]string{
		{"shell-init", "pwsh"},
		{"shell-init", "zsh", "extra"},
		{"shell-init", "--with-aliases"},
	} {
		code, _, stderr := h.run(args...)
		if code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d (stderr=%q)", args, code, stderr)
		}
	}

	// Verify Run() routes shell-init cleanly with a minimal App.
	var out bytes.Buffer
	minApp := &App{Stdout: &out, Stderr: &bytes.Buffer{}}
	if rc := Run(context.Background(), minApp, []string{"shell-init", "bash"}); rc != 0 {
		t.Fatalf("minimal Run shell-init bash exited %d", rc)
	}
	if !strings.Contains(out.String(), "_subhop_completions") {
		t.Fatalf("expected bash completion output, got:\n%s", out.String())
	}
}
