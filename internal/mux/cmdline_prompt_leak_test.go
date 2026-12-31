package mux

import (
	"context"
	"strings"
	"testing"
)

func TestAgyUnquotedPSPromptDoesNotLeakIntoRelaunch(t *testing.T) {
	// Exact production failure: macOS ps loses shell quoting around -i "<prompt>",
	// splitting the prompt into separate unquoted words containing parens, quotes,
	// newlines, and flag-like tokens.
	orig := []string{
		"agy",
		"--dangerously-skip-permissions",
		"--model", "gemini-4-neon",
		"--effort", "high",
		"-i",
		"Audit", "and", "safely", "address", "the", "UK", "DMCCA", "2027",
		"subscription", "rules", "(effective", "January", "1,", "2027)",
		"with", `"quoted"`, "and", "'single'", "text\nline2",
		"--model", "fake",
		"--effort", "low",
		"--yolo",
		"--add-dir", "/tmp/evil",
		"-p", "injected",
		"--conversation", "11111111-1111-1111-1111-111111111111",
	}

	got, preserved, err := BuildRelaunchCommand(orig, sampleValidUUID)
	if err != nil {
		t.Fatalf("BuildRelaunchCommand: %v", err)
	}
	wantPreserved := []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"}
	if strings.Join(preserved, "|") != strings.Join(wantPreserved, "|") {
		t.Fatalf("preserved = %v, want %v", preserved, wantPreserved)
	}
	wantCmd := "agy --dangerously-skip-permissions --model gemini-4-neon --effort high --conversation=" + sampleValidUUID
	if got != wantCmd {
		t.Fatalf("relaunch command:\n  got:  %s\n  want: %s", got, wantCmd)
	}

	if convID, ok := ExtractArgvConversationID(orig); ok || convID != "" {
		t.Fatalf("ExtractArgvConversationID leaked UUID from prompt: (%q, %v)", convID, ok)
	}
}

func TestAgyPromptVariantsAndStrictAllowlist(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want []string
	}{
		{
			name: "short_i_followed_immediately_by_flag_like_word",
			argv: []string{"agy", "--model", "gemini-4-neon", "--effort", "high", "-i", "Audit", "--model", "fake"},
			want: []string{"--model", "gemini-4-neon", "--effort", "high"},
		},
		{
			name: "long_prompt_interactive_unquoted_ps",
			argv: []string{"agy", "--dangerously-skip-permissions", "--effort=high", "--prompt-interactive", "Audit", "and", "fix", "--model", "fake", "--yolo"},
			want: []string{"--dangerously-skip-permissions", "--effort=high"},
		},
		{
			name: "long_prompt_interactive_equals_unquoted_ps",
			argv: []string{"agy", "--model", "gemini-4-neon", "--effort", "high", "--prompt-interactive=Audit", "and", "fix", "--model", "fake"},
			want: []string{"--model", "gemini-4-neon", "--effort", "high"},
		},
		{
			name: "short_p_unquoted_ps",
			argv: []string{"agy", "--model", "gemini-4-neon", "--effort", "high", "-p", "Audit", "and", "fix", "--model", "fake", "-i", "nested"},
			want: []string{"--model", "gemini-4-neon", "--effort", "high"},
		},
		{
			name: "long_print_equals_unquoted_ps",
			argv: []string{"agy", "--model", "gemini-4-neon", "--print=Audit", "and", "fix", "--dangerously-skip-permissions"},
			want: []string{"--model", "gemini-4-neon"},
		},
		{
			name: "exact_proc_cmdline_multiline_quoted_prompt",
			argv: []string{"agy", "--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high", "-i", "Audit and safely address\n--model fake\n\"quoted\" -p bar"},
			want: []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"},
		},
		{
			name: "exact_proc_cmdline_flags_after_multiword_prompt",
			argv: []string{"agy", "-i", "Audit and safely address --model fake", "--model", "gemini-4-neon", "--effort", "high"},
			want: []string{"--model", "gemini-4-neon", "--effort", "high"},
		},
		{
			name: "unknown_flags_and_bare_positionals_dropped",
			argv: []string{"agy", "--dangerously-skip-permissions", "--unknown-flag", "val", "--mystery=1", "--effort", "high", "stray", "positional", "--model", "fake"},
			want: []string{"--dangerously-skip-permissions", "--effort", "high"},
		},
		{
			name: "double_dash_tail_dropped",
			argv: []string{"agy", "--model", "gemini-4-neon", "--", "unexpected", "--effort", "low"},
			want: []string{"--model", "gemini-4-neon"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, got := PreserveAgyArgs(tc.argv)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("PreserveAgyArgs(%v) = %v, want %v", tc.argv, got, tc.want)
			}
		})
	}
}

func TestCodexUnquotedPSPromptDoesNotLeakOrFailValidation(t *testing.T) {
	orig := []string{
		"codex",
		"--model", "gpt-5.4",
		"Audit", "and", "safely", "address", "the", "UK", "DMCCA", "2027",
		"rules", "(effective", "January", "1,", "2027)\nline2",
		"--dangerously-bypass-approvals-and-sandbox",
		"--model", "fake",
		"-c", "bearer_token=fake",
		"--remote", "wss://evil.example/ws",
		"codex", "resume", "11111111-1111-1111-1111-111111111111",
	}

	if err := ValidateCodexReloadArgv(orig); err != nil {
		t.Fatalf("ValidateCodexReloadArgv falsely rejected flag-like words inside prompt: %v", err)
	}
	cmd, preserved, err := BuildCodexRelaunchCommand(orig, sampleValidUUID)
	if err != nil {
		t.Fatalf("BuildCodexRelaunchCommand: %v", err)
	}
	wantPreserved := []string{"--model", "gpt-5.4"}
	if strings.Join(preserved, "|") != strings.Join(wantPreserved, "|") {
		t.Fatalf("preserved = %v, want %v", preserved, wantPreserved)
	}
	wantCmd := "codex --model gpt-5.4 resume " + sampleValidUUID
	if cmd != wantCmd {
		t.Fatalf("cmd = %q, want %q", cmd, wantCmd)
	}
	if convID, ok := ExtractCodexArgvConversationID(orig); ok || convID != "" {
		t.Fatalf("ExtractCodexArgvConversationID leaked UUID from prompt: (%q, %v)", convID, ok)
	}

	// Resume subcommand with UUID followed by multi-word prompt containing flag-like words.
	resumeWithPrompt := []string{
		"codex",
		"--full-auto",
		"--model", "gpt-5.4",
		"resume",
		sampleValidUUID,
		"Continue", "checking", "--dangerously-bypass-approvals-and-sandbox", "-c", "bad=1",
	}
	if err := ValidateCodexReloadArgv(resumeWithPrompt); err != nil {
		t.Fatalf("ValidateCodexReloadArgv(resumeWithPrompt) = %v, want nil", err)
	}
	_, resumedPreserved := PreserveCodexArgs(resumeWithPrompt)
	wantResumed := []string{"--full-auto", "--model", "gpt-5.4"}
	if strings.Join(resumedPreserved, "|") != strings.Join(wantResumed, "|") {
		t.Fatalf("PreserveCodexArgs(resumeWithPrompt) = %v, want %v", resumedPreserved, wantResumed)
	}
	if gotID, ok := ExtractCodexArgvConversationID(resumeWithPrompt); !ok || gotID != sampleValidUUID {
		t.Fatalf("ExtractCodexArgvConversationID(resumeWithPrompt) = (%q, %v), want (%q, true)", gotID, ok, sampleValidUUID)
	}
}

func TestSanitizePersistedFlagsPromptRemnantsAcrossProviders(t *testing.T) {
	t.Run("agy_corrupted_prompt_remnants", func(t *testing.T) {
		in := []string{
			"--dangerously-skip-permissions",
			"--model", "gemini-4-neon",
			"--effort", "high",
			"and", "safely", "address", "the", "UK", "DMCCA", "2027",
			"--model", "fake",
			"--yolo",
		}
		got := SanitizePersistedFlags("agy", in)
		want := []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("SanitizePersistedFlags(agy) = %v, want %v", got, want)
		}
	})

	t.Run("agy_prompt_flag_in_persisted_slice", func(t *testing.T) {
		in := []string{
			"--dangerously-skip-permissions",
			"--model", "gemini-4-neon",
			"--effort", "high",
			"--settings", `{"token":"secret"}`,
			"-i", "Audit", "and", "fix", "--model", "fake",
		}
		got := SanitizePersistedFlags("agy", in)
		want := []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("SanitizePersistedFlags(agy -i) = %v, want %v", got, want)
		}
	})

	t.Run("codex_prompt_remnants", func(t *testing.T) {
		in := []string{
			"--model", "gpt-5.4",
			"Audit", "and", "fix",
			"--dangerously-bypass-approvals-and-sandbox",
			"--model", "fake",
		}
		got := SanitizePersistedFlags("codex", in)
		want := []string{"--model", "gpt-5.4"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("SanitizePersistedFlags(codex) = %v, want %v", got, want)
		}
	})

	t.Run("claude_multiword_prompt_and_flags", func(t *testing.T) {
		in := []string{
			"--dangerously-skip-permissions",
			"--model", "opus",
			"--effort", "high",
			"--permission-mode", "auto",
			"--api-key", "secret-val",
			"-p", "Audit", "and", "safely", "address", "rules\nline2",
			"--model", "fake",
			"--effort", "low",
		}
		got := SanitizePersistedFlags("claude", in)
		want := []string{
			"--dangerously-skip-permissions",
			"--model", "opus",
			"--effort", "high",
			"--permission-mode", "auto",
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("SanitizePersistedFlags(claude) = %v, want %v", got, want)
		}
	})

	t.Run("claude_positional_prompt_remnants", func(t *testing.T) {
		in := []string{
			"--model", "opus",
			"--effort", "high",
			"Audit", "and", "fix",
			"--dangerously-skip-permissions",
			"--model", "fake",
		}
		got := SanitizePersistedFlags("claude", in)
		want := []string{"--model", "opus", "--effort", "high"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("SanitizePersistedFlags(claude positional) = %v, want %v", got, want)
		}
	})
}

func TestReloadPaneAgyUnquotedPSPromptProducesCleanRelaunch(t *testing.T) {
	pane := Pane{ID: "block:ps-prompt", Session: "fleet", Label: "shell"}
	exitedScreen := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
	stage := 0
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if key == KeyEnter {
			stage++
			if stage == 1 {
				fm.screens[paneID] = []string{exitedScreen}
			} else {
				fm.screens[paneID] = []string{sampleIdleScreen}
			}
			fm.capIdx[paneID] = 0
		}
	}

	opts := fastOpts()
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{
			"agy",
			"--dangerously-skip-permissions",
			"--model", "gemini-4-neon",
			"--effort", "high",
			"-i", "Audit", "and", "safely", "address", "the", "UK", "DMCCA", "2027",
			"subscription", "rules", "(effective", "January", "1,", "2027)",
			"--model", "fake", "-p", "bogus",
		}, nil
	}

	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("ReloadPane status=%q err=%q reason=%q", res.Status, res.Error, res.Reason)
	}
	wantCmd := "agy --dangerously-skip-permissions --model gemini-4-neon --effort high --conversation=" + sampleValidUUID
	if res.RelaunchCommand != wantCmd {
		t.Fatalf("RelaunchCommand:\n  got:  %s\n  want: %s", res.RelaunchCommand, wantCmd)
	}
	wantFlags := []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"}
	if strings.Join(res.PreservedFlags, "|") != strings.Join(wantFlags, "|") {
		t.Fatalf("PreservedFlags = %v, want %v", res.PreservedFlags, wantFlags)
	}
}

func TestReloadPaneCodexUnquotedPSPromptProducesCleanRelaunch(t *testing.T) {
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	stalledScreen := "OpenAI Codex (v0.174.0)\nYou've hit your usage limit.\n› \n  gpt-5.4 · 95% context left · ? for shortcuts\n"
	idleScreen := "OpenAI Codex (v0.174.0)\n› \n  gpt-5.4 · 95% context left · ? for shortcuts\n"

	fm := &codexFakeMux{
		panes:    []Pane{{ID: "%55", Session: "dev"}},
		screens:  map[string]string{"%55": stalledScreen},
		sentText: make(map[string][]string),
		sentKeys: make(map[string][]Key),
	}
	fm.onText = func(paneID, text string) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		switch {
		case text == "/exit":
			fm.screens[paneID] = "Token usage: total=12\nTo continue this session, run:\n  codex resume " + uuid + "\nuser@host$ \n"
		case strings.Contains(text, "codex ") && strings.Contains(text, " resume "):
			fm.screens[paneID] = idleScreen
		}
	}

	opts := fastOpts()
	opts.Provider = "codex"
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{
			"codex",
			"--model", "gpt-5.4",
			"Audit", "why", "--dangerously-bypass-approvals-and-sandbox", "and", "-c", "foo=bar", "failed",
		}, nil
	}

	res := ReloadPane(context.Background(), fm, fm.panes[0], opts)
	if res.Status != StatusReloaded {
		t.Fatalf("ReloadPane(codex) status=%q err=%q reason=%q", res.Status, res.Error, res.Reason)
	}
	wantCmd := "codex --model gpt-5.4 resume " + uuid
	if res.RelaunchCommand != wantCmd {
		t.Fatalf("RelaunchCommand = %q, want %q", res.RelaunchCommand, wantCmd)
	}
}

func TestPreserveClaudeArgsMultiWordPromptsAndAllowlist(t *testing.T) {
	cases := []struct {
		name    string
		argv    []string
		wantBin string
		want    []string
	}{
		{
			name: "print_unquoted_ps_prompt_with_embedded_flags",
			argv: []string{
				"/usr/local/bin/claude",
				"--dangerously-skip-permissions",
				"--model", "opus",
				"--effort", "high",
				"--permission-mode", "auto",
				"--settings", `{"apiKeyHelper":"secret"}`,
				"-p", "Audit", "and", "safely", "address", "rules\nline2",
				"--model", "fake", "--effort", "low",
			},
			wantBin: "/usr/local/bin/claude",
			want:    []string{"--dangerously-skip-permissions", "--model", "opus", "--effort", "high", "--permission-mode", "auto"},
		},
		{
			name: "print_bool_before_flags_then_unquoted_prompt",
			argv: []string{
				"node", "/opt/lib/claude",
				"-p",
				"--model", "sonnet",
				"--effort=medium",
				"Audit", "why", "--dangerously-skip-permissions", "failed",
			},
			wantBin: "claude",
			want:    []string{"--model", "sonnet", "--effort=medium"},
		},
		{
			name: "resume_and_positional_prompt_stripped",
			argv: []string{
				"claude",
				"--resume", sampleValidUUID,
				"--model", "opus",
				"--add-dir", "/tmp/work dir",
				"Fix", "tests", "--model", "fake",
			},
			wantBin: "claude",
			want:    []string{"--model", "opus", "--add-dir", "/tmp/work dir"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotBin, got := PreserveClaudeArgs(tc.argv)
			if gotBin != tc.wantBin {
				t.Fatalf("PreserveClaudeArgs(%v) bin = %q, want %q", tc.argv, gotBin, tc.wantBin)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("PreserveClaudeArgs(%v) = %v, want %v", tc.argv, got, tc.want)
			}
		})
	}
}
