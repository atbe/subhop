package mux

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsInteractiveCodexArgvAndPreserveArgs(t *testing.T) {
	interactive := [][]string{
		{"codex"},
		{"/home/user/.bun/bin/codex", "--dangerously-bypass-approvals-and-sandbox", "--model", "gpt-5.4"},
		{"node", "/usr/local/lib/codex.js", "--full-auto"},
		{"env", "FOO=1", "codex", "resume", "--last", "-m", "o3"},
		{"codex", "--sandbox", "workspace-write", "fix tests"},
	}
	for _, argv := range interactive {
		if !IsInteractiveCodexArgv(argv) {
			t.Fatalf("expected interactive codex argv: %v", argv)
		}
	}

	nonInteractive := [][]string{
		{"codex", "exec", "run tests"},
		{"codex", "e", "run tests"},
		{"codex", "login"},
		{"codex", "app-server"},
		{"codex", "doctor"},
		{"codex", "-m", "gpt-5.4", "review"},
		{"claude", "--model", "opus"},
		{"agy"},
	}
	for _, argv := range nonInteractive {
		if IsInteractiveCodexArgv(argv) {
			t.Fatalf("expected non-interactive argv to be rejected: %v", argv)
		}
	}

	uuid := "123e4567-e89b-12d3-a456-426614174000"
	cmd, preserved, err := BuildCodexRelaunchCommand(
		[]string{"/home/user/.bun/bin/codex", "--dangerously-bypass-approvals-and-sandbox", "--model", "gpt-5.4", "--full-auto", "-i", "shot.png", "resume", "--last", "old prompt"},
		uuid,
	)
	if err != nil {
		t.Fatalf("BuildCodexRelaunchCommand: %v", err)
	}
	wantPreserved := []string{"--dangerously-bypass-approvals-and-sandbox", "--model", "gpt-5.4", "--full-auto"}
	if strings.Join(preserved, "|") != strings.Join(wantPreserved, "|") {
		t.Fatalf("preserved = %v, want %v", preserved, wantPreserved)
	}
	wantCmd := "/home/user/.bun/bin/codex --dangerously-bypass-approvals-and-sandbox --model gpt-5.4 --full-auto resume " + uuid
	if cmd != wantCmd {
		t.Fatalf("cmd = %q, want %q", cmd, wantCmd)
	}

	// Fallback --last when conversationID is empty.
	lastCmd, _, err := BuildCodexRelaunchCommand([]string{"codex", "--full-auto"}, "")
	if err != nil || lastCmd != "codex --full-auto resume --last" {
		t.Fatalf("fallback --last cmd = %q err=%v", lastCmd, err)
	}

	// Reject shell injection in UUID.
	if _, _, err := BuildCodexRelaunchCommand([]string{"codex"}, "abc; rm -rf /"); err == nil {
		t.Fatalf("expected non-UUID conversation ID to be rejected")
	}

	// Refuse -c/--config or --remote flags that could carry bearer tokens or credentials.
	if err := ValidateCodexReloadArgv([]string{"codex", "-c", "model_providers.custom.bearer_token=sk-secret-token"}); err == nil {
		t.Fatalf("expected -c config override to be refused")
	}
	if err := ValidateCodexReloadArgv([]string{"codex", "--remote", "wss://user:pass@example.com/ws"}); err == nil {
		t.Fatalf("expected --remote to be refused")
	}
	if err := ValidateCodexReloadArgv([]string{"codex", "--dangerously-bypass-approvals-and-sandbox", "--model", "gpt-5.4"}); err != nil {
		t.Fatalf("expected safe allowlisted flags to pass, got %v", err)
	}
	// PreserveCodexArgs strips -c and its value so secrets can never leak.
	_, safePreserved := PreserveCodexArgs([]string{"codex", "-c", "bearer_token=sk-secret-value", "--model", "gpt-5.4"})
	for _, tok := range safePreserved {
		if strings.Contains(tok, "sk-secret-value") || tok == "-c" {
			t.Fatalf("secret config value leaked into preserved flags: %v", safePreserved)
		}
	}
}

func TestExtractCodexConversationID(t *testing.T) {
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	capMulti := "Token usage: total=42 input=20 output=22\nTo continue this session, run:\n  codex resume " + uuid + "\n$ "
	got, ok := ExtractCodexConversationID(capMulti)
	if !ok || got != uuid {
		t.Fatalf("multi-line extract: got=%q ok=%v", got, ok)
	}

	capInline := "To continue this session, run codex resume " + uuid + "\n$ "
	got, ok = ExtractCodexConversationID(capInline)
	if !ok || got != uuid {
		t.Fatalf("inline extract: got=%q ok=%v", got, ok)
	}

	capWrapped := "To continue this session, run:\n  codex resume 123e4567-e89b-\n12d3-a456-426614174000\n$ "
	got, ok = ExtractCodexConversationID(capWrapped)
	if !ok || got != uuid {
		t.Fatalf("wrapped extract: got=%q ok=%v", got, ok)
	}

	capInjected := "  codex resume " + uuid + "; echo pwned\n$ "
	if _, ok := ExtractCodexConversationID(capInjected); ok {
		t.Fatalf("expected injected resume line to be rejected")
	}
}

func TestClassifyCodexPane(t *testing.T) {
	idleCap := `
OpenAI Codex (v0.174.0)
› Ask Codex to do anything
  gpt-5.4 · 92% context left · ? for shortcuts
`
	an := ClassifyCodexPane(Pane{ID: "%1"}, idleCap)
	if an.State != StateIdle || an.ScreenState != StateIdle {
		t.Fatalf("expected idle codex pane, got %+v", an)
	}

	busyCap := `
OpenAI Codex (v0.174.0)
⠋ Working (12s • esc to interrupt)
  gpt-5.4 · 88% context left
`
	anBusy := ClassifyCodexPane(Pane{ID: "%2"}, busyCap)
	if anBusy.State != StateBusy || anBusy.ScreenState != StateBusy {
		t.Fatalf("expected busy codex pane, got %+v", anBusy)
	}

	stalledCap := `
OpenAI Codex (v0.174.0)
You've hit your usage limit. Please try again later.
›
  gpt-5.4 · 90% context left · ? for shortcuts
`
	anStalled := ClassifyCodexPane(Pane{ID: "%2s"}, stalledCap)
	if anStalled.State != StateStalled || anStalled.ScreenState != StateStalled {
		t.Fatalf("expected quota-stalled codex pane, got %+v", anStalled)
	}

	outOfCreditsCap := `
OpenAI Codex (v0.174.0)
You are out of credits. Add credits to continue.
›
  gpt-5.4 · 90% context left · ? for shortcuts
`
	if anCred := ClassifyCodexPane(Pane{ID: "%2c"}, outOfCreditsCap); anCred.State != StateStalled {
		t.Fatalf("expected out-of-credits codex pane to classify as StateStalled, got %+v", anCred)
	}

	busyWithStaleQuotaCap := `
OpenAI Codex (v0.174.0)
Usage limit reached earlier on previous turn.
⠋ Working (12s • esc to interrupt)
  gpt-5.4 · 88% context left
`
	if anBusyStale := ClassifyCodexPane(Pane{ID: "%2b"}, busyWithStaleQuotaCap); anBusyStale.State != StateBusy || anBusyStale.ScreenState != StateBusy {
		t.Fatalf("busy codex pane with stale quota text must classify as StateBusy, got %+v", anBusyStale)
	}

	selfAn := ClassifyCodexPane(Pane{ID: "%3", IsSelf: true}, idleCap)
	if selfAn.State != StateSelf || selfAn.ScreenState != StateIdle {
		t.Fatalf("expected self codex pane, got %+v", selfAn)
	}

	agyCap := `
Antigravity CLI
──────────────
>
──────────────
gemini 2.5 pro · high · ? for shortcuts
`
	if a := ClassifyCodexPane(Pane{ID: "%4"}, agyCap); a.State != StateOther {
		t.Fatalf("expected agy pane rejected by ClassifyCodexPane, got %+v", a)
	}

	exitedCap := "Token usage: total=10\nTo continue this session, run:\n  codex resume 123e4567-e89b-12d3-a456-426614174000\n$ "
	if a := ClassifyCodexPane(Pane{ID: "%5"}, exitedCap); a.State != StateOther {
		t.Fatalf("expected exited codex pane to classify as StateOther, got %+v", a)
	}
}

type codexFakeMux struct {
	mu       sync.Mutex
	panes    []Pane
	screens  map[string]string
	sentText map[string][]string
	sentKeys map[string][]Key
	onText   func(paneID, text string)
}

func (f *codexFakeMux) Name() string { return "tmux" }
func (f *codexFakeMux) ListPanes(_ context.Context, _ string) ([]Pane, error) {
	return f.panes, nil
}
func (f *codexFakeMux) Capture(_ context.Context, paneID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.screens[paneID], nil
}
func (f *codexFakeMux) SendText(_ context.Context, paneID, text string) error {
	f.mu.Lock()
	f.sentText[paneID] = append(f.sentText[paneID], text)
	cb := f.onText
	f.mu.Unlock()
	if cb != nil {
		cb(paneID, text)
	}
	return nil
}
func (f *codexFakeMux) SendKey(_ context.Context, paneID string, key Key) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentKeys[paneID] = append(f.sentKeys[paneID], key)
	return nil
}

func TestReloadAllCodexWithUUIDAndLastFallback(t *testing.T) {
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	stalledScreen := "OpenAI Codex (v0.174.0)\nYou've hit your usage limit.\n› \n  gpt-5.4 · 95% context left · ? for shortcuts\n"
	idleScreen := "OpenAI Codex (v0.174.0)\n› \n  gpt-5.4 · 95% context left · ? for shortcuts\n"
	busyScreen := "OpenAI Codex (v0.174.0)\n⠋ Working (5s • esc to interrupt)\n  gpt-5.4 · 80% context left\n"

	fm := &codexFakeMux{
		panes: []Pane{
			{ID: "%1", Session: "dev"},
			{ID: "%2", Session: "dev"},
			{ID: "%3", Session: "dev"},
			{ID: "%4", Session: "dev"},
		},
		screens: map[string]string{
			"%1": stalledScreen,
			"%2": stalledScreen,
			"%3": busyScreen,
			"%4": idleScreen,
		},
		sentText: make(map[string][]string),
		sentKeys: make(map[string][]Key),
	}
	fm.onText = func(paneID, text string) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		switch {
		case text == "/exit" && paneID == "%1":
			fm.screens[paneID] = "Token usage: total=12\nTo continue this session, run:\n  codex resume " + uuid + "\nuser@host$ \n"
		case text == "/exit" && paneID == "%2":
			// Clean exit without printed UUID -> triggers resume --last fallback.
			fm.screens[paneID] = "user@host$ \n"
		case text == "/exit" && paneID == "%4":
			fm.screens[paneID] = "user@host$ \n"
		case strings.Contains(text, "codex ") && strings.Contains(text, " resume "):
			fm.screens[paneID] = idleScreen
		}
	}

	opts := ReloadOptions{
		Provider:      "codex",
		ExitTimeout:   3 * time.Second,
		ResumeTimeout: 2 * time.Second,
		PollInterval:  10 * time.Millisecond,
		SettleDelay:   10 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
		InspectArgv: func(_ context.Context, _ string, p Pane) ([]string, error) {
			if p.ID == "%1" {
				return []string{"codex", "--dangerously-bypass-approvals-and-sandbox", "--model", "gpt-5.4"}, nil
			}
			return []string{"codex", "--full-auto"}, nil
		},
	}

	rep, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll codex: %v", err)
	}
	if rep.Provider != "codex" || rep.Summary.MatchedPanes != 4 || rep.Summary.Reloaded != 2 || rep.Summary.Skipped != 2 || rep.Summary.Failed != 0 {
		t.Fatalf("unexpected codex reload summary: %+v results=%+v", rep.Summary, rep.Results)
	}
	if rep.Results[0].ConversationID != uuid || rep.Results[0].RelaunchCommand != "codex --dangerously-bypass-approvals-and-sandbox --model gpt-5.4 resume "+uuid || !rep.Results[0].PromptSent {
		t.Fatalf("unexpected pane %%1 result: %+v", rep.Results[0])
	}
	if rep.Results[1].ConversationID != "" || rep.Results[1].RelaunchCommand != "codex --full-auto resume --last" || !rep.Results[1].PromptSent {
		t.Fatalf("unexpected pane %%2 fallback result: %+v", rep.Results[1])
	}
	if rep.Results[2].Status != StatusSkipped || rep.Results[2].State != StateBusy {
		t.Fatalf("expected busy pane %%3 skipped, got %+v", rep.Results[2])
	}
	if rep.Results[3].Status != StatusSkipped || rep.Results[3].State != StateIdle {
		t.Fatalf("expected idle pane %%4 skipped by default, got %+v", rep.Results[3])
	}
	if len(fm.sentText["%4"]) != 0 {
		t.Fatalf("expected zero input sent to idle codex pane %%4, got %v", fm.sentText["%4"])
	}

	// With IncludeIdle=true, idle pane %4 is reloaded cleanly while busy pane %3 remains skipped.
	opts.IncludeIdle = true
	opts.PaneIDs = []string{"%4"}
	repIdle, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll codex include-idle: %v", err)
	}
	if repIdle.Summary.Reloaded != 1 {
		t.Fatalf("expected idle codex pane %%4 reloaded with IncludeIdle=true, got %+v", repIdle)
	}
}

func TestCodexUnsentNaturalLanguageDraftProtected(t *testing.T) {
	screen := "OpenAI Codex (v0.174.0)\n› write tests for oauth refresh\n  100% context left · ? for shortcuts\n"
	if !hasUnsentCodexDraftInput(screen) {
		t.Fatal("expected 'write tests for oauth refresh' to be protected as an unsent user draft")
	}
	screen2 := "OpenAI Codex (v0.174.0)\n› find and fix the memory leak in worker.go\n  100% context left · ? for shortcuts\n"
	if !hasUnsentCodexDraftInput(screen2) {
		t.Fatal("expected 'find and fix...' to be protected as an unsent user draft")
	}
	placeholder := "OpenAI Codex (v0.174.0)\n› Ask Codex anything\n  100% context left · ? for shortcuts\n"
	if hasUnsentCodexDraftInput(placeholder) {
		t.Fatal("expected 'Ask Codex anything' placeholder not to be treated as an unsent draft")
	}
}

func TestClassifyCodexPaneIgnoresPriorTurnQuotaMessage(t *testing.T) {
	recovered := strings.Join([]string{
		"OpenAI Codex (v0.174.0)",
		"You've hit your usage limit. Please try again later.",
		"› this session was restarted, please continue",
		"All tests passed cleanly.",
		"›",
		"  gpt-5.4 · 91% context left · ? for shortcuts",
	}, "\n")
	an := ClassifyCodexPane(Pane{ID: "%9"}, recovered)
	if an.State != StateIdle || an.ScreenState != StateIdle {
		t.Fatalf("recovered codex pane must classify as StateIdle, got %+v", an)
	}
}
