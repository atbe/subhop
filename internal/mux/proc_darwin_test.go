//go:build darwin

package mux

import (
	"strings"
	"testing"
)

func TestSplitDarwinArgsWithPromptsAndPaths(t *testing.T) {
	t.Run("agy_production_ps_line_with_i_prompt", func(t *testing.T) {
		psArgs := `agy --dangerously-skip-permissions --model gemini-4-neon --effort high -i Audit and safely address the UK DMCCA 2027 subscription rules (effective January 1, 2027) --model fake -p extra`
		argv := splitDarwinArgs(psArgs)
		cmd, preserved, err := BuildRelaunchCommand(argv, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand: %v", err)
		}
		wantCmd := "agy --dangerously-skip-permissions --model gemini-4-neon --effort high --conversation=" + sampleValidUUID
		if cmd != wantCmd {
			t.Fatalf("cmd:\n  got:  %s\n  want: %s\n  argv: %v", cmd, wantCmd, argv)
		}
		wantPreserved := []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon", "--effort", "high"}
		if strings.Join(preserved, "|") != strings.Join(wantPreserved, "|") {
			t.Fatalf("preserved = %v, want %v", preserved, wantPreserved)
		}
	})

	t.Run("agy_ps_line_with_p_prompt_and_embedded_flag", func(t *testing.T) {
		psArgs := `agy --model gemini-4-neon --effort high -p Audit and safely address --model fake --yolo`
		argv := splitDarwinArgs(psArgs)
		cmd, _, err := BuildRelaunchCommand(argv, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand: %v", err)
		}
		wantCmd := "agy --model gemini-4-neon --effort high --conversation=" + sampleValidUUID
		if cmd != wantCmd {
			t.Fatalf("cmd = %q, want %q (argv=%v)", cmd, wantCmd, argv)
		}
	})

	t.Run("agy_ps_line_preserves_space_in_add_dir_before_prompt", func(t *testing.T) {
		psArgs := `agy --add-dir /Users/me/My Project --model gemini-4-neon --effort high -i Audit and fix --model fake`
		argv := splitDarwinArgs(psArgs)
		cmd, _, err := BuildRelaunchCommand(argv, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand: %v", err)
		}
		wantCmd := "agy --add-dir '/Users/me/My Project' --model gemini-4-neon --effort high --conversation=" + sampleValidUUID
		if cmd != wantCmd {
			t.Fatalf("cmd = %q, want %q (argv=%v)", cmd, wantCmd, argv)
		}
	})

	t.Run("codex_ps_line_model_does_not_swallow_prompt_or_resume", func(t *testing.T) {
		psArgs := `codex --model gpt-5.4 Audit and fix --dangerously-bypass-approvals-and-sandbox -c bad=1`
		argv := splitDarwinArgs(psArgs)
		if err := ValidateCodexReloadArgv(argv); err != nil {
			t.Fatalf("ValidateCodexReloadArgv(%v) = %v, want nil", argv, err)
		}
		cmd, _, err := BuildCodexRelaunchCommand(argv, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildCodexRelaunchCommand: %v", err)
		}
		wantCmd := "codex --model gpt-5.4 resume " + sampleValidUUID
		if cmd != wantCmd {
			t.Fatalf("cmd = %q, want %q (argv=%v)", cmd, wantCmd, argv)
		}

		psResume := `codex --model gpt-5.4 resume ` + sampleValidUUID
		argvResume := splitDarwinArgs(psResume)
		if id, ok := ExtractCodexArgvConversationID(argvResume); !ok || id != sampleValidUUID {
			t.Fatalf("ExtractCodexArgvConversationID(%v) = (%q, %v), want (%q, true)", argvResume, id, ok, sampleValidUUID)
		}
	})
}
