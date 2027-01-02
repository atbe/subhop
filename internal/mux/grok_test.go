package mux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsInteractiveGrokArgvAndPreserveArgs(t *testing.T) {
	interactive := [][]string{
		{"grok"},
		{"/Users/alice/.grok/bin/grok", "--permission-mode", "bypassPermissions", "--model", "grok-4"},
		{"env", "FOO=1", "grok", "--resume", "123e4567-e89b-12d3-a456-426614174000", "--max-turns", "25"},
		{"grok", "-c", "--sandbox", "workspace-write"},
	}
	for _, argv := range interactive {
		if !IsInteractiveGrokArgv(argv) {
			t.Fatalf("expected interactive grok argv: %v", argv)
		}
	}

	nonInteractive := [][]string{
		{"grok", "usage", "--json"},
		{"grok", "login"},
		{"grok", "logout"},
		{"grok", "whoami"},
		{"grok", "about"},
		{"grok", "-p", "explain this"},
		{"grok", "--print", "explain this"},
		{"codex"},
		{"agy"},
	}
	for _, argv := range nonInteractive {
		if IsInteractiveGrokArgv(argv) {
			t.Fatalf("expected non-interactive argv to be rejected: %v", argv)
		}
	}

	uuid := "123e4567-e89b-12d3-a456-426614174000"
	cmd, preserved, err := BuildGrokRelaunchCommand(
		[]string{"/Users/alice/.grok/bin/grok", "--permission-mode", "bypassPermissions", "--model", "grok-4", "--resume", uuid, "-c", "initial prompt --evil"},
		uuid,
	)
	if err != nil {
		t.Fatalf("BuildGrokRelaunchCommand: %v", err)
	}
	wantPreserved := []string{"--permission-mode", "bypassPermissions", "--model", "grok-4"}
	if strings.Join(preserved, "|") != strings.Join(wantPreserved, "|") {
		t.Fatalf("preserved = %v, want %v", preserved, wantPreserved)
	}
	wantCmd := "/Users/alice/.grok/bin/grok --permission-mode bypassPermissions --model grok-4 --resume " + uuid
	if cmd != wantCmd {
		t.Fatalf("cmd = %q, want %q", cmd, wantCmd)
	}

	// Fallback -c when sessionID is empty.
	lastCmd, _, err := BuildGrokRelaunchCommand([]string{"grok", "--model", "grok-4"}, "")
	if err != nil || lastCmd != "grok --model grok-4 -c" {
		t.Fatalf("fallback -c cmd = %q err=%v", lastCmd, err)
	}

	// Reject shell injection in UUID.
	if _, _, err := BuildGrokRelaunchCommand([]string{"grok"}, "bad; rm -rf /"); err == nil {
		t.Fatalf("expected non-UUID grok session ID to be rejected")
	}

	// Refuse secret/non-allowlisted flags.
	if err := ValidateGrokReloadArgv([]string{"grok", "--api-key", "xai-secret"}); err == nil {
		t.Fatalf("expected --api-key to be refused")
	}
	if err := ValidateGrokReloadArgv([]string{"grok", "--permission-mode", "bypassPermissions", "--model", "grok-4"}); err != nil {
		t.Fatalf("expected safe allowlisted flags to pass, got %v", err)
	}
}

func TestExtractGrokArgvAndActiveSessionLookup(t *testing.T) {
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	got, ok := ExtractGrokArgvConversationID([]string{"grok", "--model", "grok-4", "--resume", uuid})
	if !ok || got != uuid {
		t.Fatalf("ExtractGrokArgvConversationID --resume: got=%q ok=%v", got, ok)
	}
	gotEq, ok := ExtractGrokArgvConversationID([]string{"grok", "--resume=" + uuid})
	if !ok || gotEq != uuid {
		t.Fatalf("ExtractGrokArgvConversationID --resume=: got=%q ok=%v", gotEq, ok)
	}
	if _, ok := ExtractGrokArgvConversationID([]string{"grok", "--resume", "not-a-uuid"}); ok {
		t.Fatalf("expected non-UUID to be rejected")
	}

	grokHome := t.TempDir()
	t.Setenv("GROK_HOME", grokHome)
	activeFile := filepath.Join(grokHome, "active_sessions.json")
	if err := os.WriteFile(activeFile, []byte(`[{"pid":42424,"session_id":"`+uuid+`"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	sid, ok := LookupGrokActiveSessionByPID(42424)
	if !ok || sid != uuid {
		t.Fatalf("LookupGrokActiveSessionByPID: sid=%q ok=%v", sid, ok)
	}
	if _, ok := LookupGrokActiveSessionByPID(99999); ok {
		t.Fatalf("expected unknown PID lookup to return false")
	}
}

func TestClassifyGrokPane(t *testing.T) {
	idleCap := `
Grok Build v2.0.31
>
  ctrl+o to toggle · /dashboard
`
	if an := ClassifyGrokPane(Pane{ID: "%1"}, idleCap); an.State != StateIdle || an.ScreenState != StateIdle {
		t.Fatalf("expected idle grok pane, got %+v", an)
	}

	busyCap := `
Grok Build v2.0.31
Thinking... (esc to interrupt)
  ctrl+o to toggle
`
	if an := ClassifyGrokPane(Pane{ID: "%2"}, busyCap); an.State != StateBusy {
		t.Fatalf("expected busy grok pane, got %+v", an)
	}

	stalledCap := `
Grok Build v2.0.31
You have reached your usage limit. Upgrade to SuperGrok for higher limits.
>
  ctrl+o to toggle
`
	if an := ClassifyGrokPane(Pane{ID: "%3"}, stalledCap); an.State != StateStalled {
		t.Fatalf("expected stalled grok pane, got %+v", an)
	}

	trustCap := `
Grok Build v2.0.31
Do you trust the contents of this folder?
> Yes, I trust this folder
`
	if an := ClassifyGrokPane(Pane{ID: "%4"}, trustCap); an.State != StateOther || !an.ModalOpen {
		t.Fatalf("expected trust modal to classify as StateOther with ModalOpen, got %+v", an)
	}

	exitedCap := "Grok Build v2.0.31\ngrok --resume 123e4567-e89b-12d3-a456-426614174000\n$ "
	if an := ClassifyGrokPane(Pane{ID: "%5"}, exitedCap); an.State != StateOther {
		t.Fatalf("expected exited grok pane to classify as StateOther, got %+v", an)
	}

	selfAn := ClassifyGrokPane(Pane{ID: "%6", IsSelf: true}, idleCap)
	if selfAn.State != StateSelf || selfAn.ScreenState != StateIdle {
		t.Fatalf("expected self grok pane, got %+v", selfAn)
	}

	// Claude Code pane must be rejected even if scrollback mentions supergrok.
	claudeCap := "Claude Code v2.1\nbypass permissions on · shift+tab to cycle\nSuperGrok mentioned in prompt\n> \n"
	if an := ClassifyGrokPane(Pane{ID: "%7"}, claudeCap); an.State != StateOther {
		t.Fatalf("expected claude code pane to be rejected, got %+v", an)
	}

	// Assistant prose mentioning "thinking" or "usage limit" above live prompt must not trigger busy or stalled.
	proseCap := "Grok Build v2.0.31\nI was thinking about how the usage limit works.\n> \n  ctrl+o to toggle\n"
	if an := ClassifyGrokPane(Pane{ID: "%8"}, proseCap); an.State != StateIdle {
		t.Fatalf("expected idle pane for prose mentioning thinking/usage limit, got %+v", an)
	}

	// Scrollback-only grok.com outside recent chrome must not classify as Grok pane.
	var scrollLines []string
	scrollLines = append(scrollLines, "visited https://grok.com yesterday")
	for i := 0; i < 25; i++ {
		scrollLines = append(scrollLines, "plain shell output line")
	}
	if an := ClassifyGrokPane(Pane{ID: "%9"}, strings.Join(scrollLines, "\n")); an.State != StateOther {
		t.Fatalf("expected scrollback-only grok.com to classify as StateOther, got %+v", an)
	}
}

func TestGrokAdversarialRegressions(t *testing.T) {
	// 1. Flag swallowing cannot bypass secret-flag or non-interactive checks.
	if err := ValidateGrokReloadArgv([]string{"grok", "--model", "--api-key", "xai-secret"}); err == nil {
		t.Fatalf("expected --model followed by --api-key to be rejected")
	}
	if IsInteractiveGrokArgv([]string{"grok", "--model", "-p", "hello"}) {
		t.Fatalf("expected --model followed by -p to be rejected as non-interactive")
	}
	for _, sub := range []string{"plugin", "env", "export", "generate-rule", "rule", "memory", "persist", "setup", "trace", "v", "disk-usage", "wrap"} {
		if IsInteractiveGrokArgv([]string{"grok", sub}) {
			t.Fatalf("expected non-interactive subcommand %q to be rejected", sub)
		}
	}

	// 2. Anchored resume regex rejects trailing injection and supports wrapped UUIDs.
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	injected := "grok --resume " + uuid + "; rm -rf /"
	if ms := extractAllGrokConversationMatches(injected); len(ms) != 0 {
		t.Fatalf("expected injected resume line to be rejected, got %+v", ms)
	}
	if !hasMalformedGrokConversationLine(injected) {
		t.Fatalf("expected injected resume line to be flagged malformed")
	}
	wrapped := "Resume this session with:\ngrok --resume\n" + uuid + "\n"
	ms := extractAllGrokConversationMatches(wrapped)
	if len(ms) != 1 || ms[0].id != uuid {
		t.Fatalf("expected wrapped grok --resume UUID to match, got %+v", ms)
	}
	if hasMalformedGrokConversationLine(wrapped) {
		t.Fatalf("expected valid wrapped grok --resume UUID not to be malformed")
	}

	// 3. Empty bottom prompt stops draft scan from matching older user prompt lines.
	emptyLive := "Grok Build v2.0.31\n> previous sent prompt\nAssistant reply\n>\n  ctrl+o to toggle\n"
	if draft, ok := extractGrokInputDraft(emptyLive); ok || draft != "" {
		t.Fatalf("expected empty bottom prompt to report no draft, got %q (%v)", draft, ok)
	}
	activeDraft := "Grok Build v2.0.31\n> unsent draft text\n  ctrl+o to toggle\n"
	if draft, ok := extractGrokInputDraft(activeDraft); !ok || draft != "unsent draft text" {
		t.Fatalf("expected unsent draft text, got %q (%v)", draft, ok)
	}
}
