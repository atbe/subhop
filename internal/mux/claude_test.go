package mux

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsInteractiveClaudeArgv(t *testing.T) {
	interactive := [][]string{
		{"claude"},
		{"/usr/local/bin/claude", "--dangerously-skip-permissions"},
		{"claude", "--model", "opus", "--resume", "123e4567-e89b-12d3-a456-426614174000"},
		{"env", "CLAUDE_CODE_MAX_OUTPUT_TOKENS=32000", "claude", "--continue"},
		{"node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"},
		{"bun", "/home/user/.local/bin/claude", "fix failing tests"},
		{"claude", "--", "auth"},
	}
	for _, argv := range interactive {
		if !IsInteractiveClaudeArgv(argv) {
			t.Fatalf("expected interactive claude argv: %v", argv)
		}
	}

	nonInteractive := [][]string{
		{"claude", "-p", "summarize this"},
		{"claude", "--print", "summarize this"},
		{"claude", "--print=json"},
		{"claude", "auth", "login"},
		{"claude", "mcp", "serve"},
		{"claude", "--model", "sonnet", "doctor"},
		{"claude", "--version"},
		{"claude", "-v"},
		{"claude", "--help"},
		{"agy", "--model", "claude-opus"},
		{"codex"},
		{"vim", "claude.go"},
		{"node", "/tmp/other.js"},
	}
	for _, argv := range nonInteractive {
		if IsInteractiveClaudeArgv(argv) {
			t.Fatalf("expected non-interactive argv to be rejected: %v", argv)
		}
	}
}

func TestClassifyClaudePane(t *testing.T) {
	limitModal := strings.Join([]string{
		"────────────────────────────────────────────────────────────────",
		"You've hit your limit · resets 5pm (America/Los_Angeles)",
		"What do you want to do?",
		"❯ 1. Stop and wait for limit to reset",
		"  2. Switch to extra usage",
		"  3. Upgrade your plan",
		"Enter to confirm · Esc to cancel",
	}, "\n")
	an := ClassifyClaudePane(Pane{ID: "c1"}, limitModal)
	if an.State != StateStalled || an.ScreenState != StateStalled || !an.ModalOpen {
		t.Fatalf("expected limit modal to classify as StateStalled, got %+v", an)
	}

	// Highlighted sibling option (option 2 selected) must still match option 1.
	limitModalOption2 := strings.Join([]string{
		"You've hit your limit · resets 5pm (America/Los_Angeles)",
		"  1. Stop and wait for limit to reset",
		"❯ 2. Switch to extra usage",
		"Enter to confirm · Esc to cancel",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c2"}, limitModalOption2)
	if an.State != StateStalled || !an.ModalOpen {
		t.Fatalf("expected limit modal with option 2 highlighted to classify as StateStalled, got %+v", an)
	}

	// Statusline and background task indicator below the menu must still match.
	limitModalWithStatusline := strings.Join([]string{
		"You've hit your limit · resets 5pm (America/Los_Angeles)",
		"❯ 1. Stop and wait for limit to reset",
		"  2. Switch to extra usage",
		"Enter to confirm · Esc to cancel",
		"  ● 1 background task · ↓ to manage",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c3"}, limitModalWithStatusline)
	if an.State != StateStalled || !an.ModalOpen {
		t.Fatalf("expected limit modal with statusline/bg task to classify as StateStalled, got %+v", an)
	}

	// ANSI colors around the menu option must be stripped cleanly.
	limitModalANSI := "\x1b[33mYou've hit your limit · resets 5pm\x1b[0m\n\x1b[1;36m❯ 1. Stop and wait for limit to reset\x1b[0m\n  2. Upgrade your plan\nEnter to confirm · Esc to cancel\n"
	an = ClassifyClaudePane(Pane{ID: "c4"}, limitModalANSI)
	if an.State != StateStalled {
		t.Fatalf("expected ANSI limit modal to classify as StateStalled, got %+v", an)
	}

	// Narrow terminal wrapping "Stop and wait for limit to reset" across two lines.
	limitModalWrapped := strings.Join([]string{
		"You've hit your limit · resets 5pm",
		"❯ 1. Stop and wait for limit to",
		"reset",
		"  2. Switch to extra usage",
		"Enter to confirm · Esc to cancel",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c5"}, limitModalWrapped)
	if an.State != StateStalled {
		t.Fatalf("expected wrapped limit modal to classify as StateStalled, got %+v", an)
	}

	// Self pane preserves ScreenState=StateStalled and marks State=StateSelf.
	an = ClassifyClaudePane(Pane{ID: "c6", IsSelf: true}, limitModal)
	if an.State != StateSelf || an.ScreenState != StateStalled {
		t.Fatalf("expected self stalled claude pane, got %+v", an)
	}

	// Normal idle Claude Code pane must classify as StateIdle, never StateStalled.
	idleClaude := strings.Join([]string{
		"Done! All tests pass.",
		"────────────────────────────────────────────────────────────────",
		"❯",
		"────────────────────────────────────────────────────────────────",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c7"}, idleClaude)
	if an.State != StateIdle || an.ScreenState != StateIdle {
		t.Fatalf("expected idle claude pane, got %+v", an)
	}

	// Normal busy Claude Code pane must classify as StateBusy.
	busyClaude := strings.Join([]string{
		"✻ Running go test ./... (esc to interrupt · 8s)",
		"────────────────────────────────────────────────────────────────",
		"❯",
		"────────────────────────────────────────────────────────────────",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c8"}, busyClaude)
	if an.State != StateBusy || an.ScreenState != StateBusy {
		t.Fatalf("expected busy claude pane, got %+v", an)
	}

	// False positive: code/diff/grep/task drawer mentioning the phrase must NOT match StateStalled.
	drawerFalsePositive := strings.Join([]string{
		`  ● Bash(grep "Stop and wait for limit to reset" internal/mux/claude.go)`,
		`  ⎿  + "Stop and wait for limit to reset"`,
		`  ▸ Stop and wait for limit to reset`,
		"────────────────────────────────────────────────────────────────",
		"❯",
		"────────────────────────────────────────────────────────────────",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c9"}, drawerFalsePositive)
	if an.State != StateIdle {
		t.Fatalf("expected drawer/code mention to stay StateIdle, got %+v", an)
	}

	// False positive: previously dismissed limit menu sitting in scrollback above an active composer box.
	dismissedScrollback := strings.Join([]string{
		"You've hit your limit · resets 5pm",
		"❯ 1. Stop and wait for limit to reset",
		"  2. Switch to extra usage",
		"Interrupted · What should Claude do instead?",
		"────────────────────────────────────────────────────────────────",
		"❯",
		"────────────────────────────────────────────────────────────────",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c10"}, dismissedScrollback)
	if an.State != StateIdle {
		t.Fatalf("expected dismissed limit menu above composer box to be StateIdle, got %+v", an)
	}

	// False positive: limit menu in scrollback above actively streaming Claude turn.
	scrollbackAboveBusy := strings.Join([]string{
		"❯ 1. Stop and wait for limit to reset",
		"  2. Switch to extra usage",
		"✻ Continuing work… (esc to interrupt · 3s)",
		"  ⏵⏵ bypass permissions on (shift+tab to cycle)",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c11"}, scrollbackAboveBusy)
	if an.State != StateBusy {
		t.Fatalf("expected limit menu above busy turn to be StateBusy, got %+v", an)
	}

	// False positive: menu phrase older than the bottom 20 non-empty lines.
	oldLines := []string{"❯ 1. Stop and wait for limit to reset"}
	for i := 0; i < 22; i++ {
		oldLines = append(oldLines, "regular output line")
	}
	oldLines = append(oldLines, "  ⏵⏵ bypass permissions on (shift+tab to cycle)")
	an = ClassifyClaudePane(Pane{ID: "c12"}, strings.Join(oldLines, "\n"))
	if an.State != StateIdle {
		t.Fatalf("expected >20 lines old mention to not be StateStalled, got %+v", an)
	}

	// False positive: agy pane displaying Claude limit text.
	agyScreen := strings.Join([]string{
		"Antigravity CLI",
		"❯ 1. Stop and wait for limit to reset",
		"────────────────────────────────────",
		">",
		"────────────────────────────────────",
		"? for shortcuts        Gemini 4 Neon · high",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c13"}, agyScreen)
	if an.State != StateOther {
		t.Fatalf("expected agy pane to be StateOther for claude, got %+v", an)
	}

	// False positive: codex pane displaying Claude limit text.
	codexScreen := strings.Join([]string{
		"OpenAI Codex CLI",
		"❯ 1. Stop and wait for limit to reset",
		"› ",
		"? for shortcuts   98% context left",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c14"}, codexScreen)
	if an.State != StateOther {
		t.Fatalf("expected codex pane to be StateOther for claude, got %+v", an)
	}

	// False positive: bare shell prompt after printing the line.
	shellScreen := strings.Join([]string{
		"1. Stop and wait for limit to reset",
		"user@host:~/subhop$",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c15"}, shellScreen)
	if an.State != StateOther {
		t.Fatalf("expected bare shell pane to be StateOther, got %+v", an)
	}

	// False positive: Claude exited to shell banner.
	exitedClaude := strings.Join([]string{
		"❯ 1. Stop and wait for limit to reset",
		"Resume this session with:",
		"claude --resume 123e4567-e89b-12d3-a456-426614174000",
	}, "\n")
	an = ClassifyClaudePane(Pane{ID: "c16"}, exitedClaude)
	if an.State != StateOther {
		t.Fatalf("expected exited claude pane to be StateOther, got %+v", an)
	}
}

type fakeClaudeMux struct {
	mu      sync.Mutex
	panes   []Pane
	screens map[string]string
	sent    []string
	sendErr map[string]error
}

func (f *fakeClaudeMux) Name() string { return "rex" }

func (f *fakeClaudeMux) ListPanes(_ context.Context, sessionFilter string) ([]Pane, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Pane
	for _, p := range f.panes {
		if sessionFilter != "" && p.Session != sessionFilter {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeClaudeMux) Capture(_ context.Context, paneID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.screens[paneID], nil
}

func (f *fakeClaudeMux) SendText(_ context.Context, paneID string, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, paneID+":TEXT:"+text)
	return nil
}

func (f *fakeClaudeMux) SendKey(_ context.Context, paneID string, key Key) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.sendErr[paneID]; err != nil {
		return err
	}
	f.sent = append(f.sent, paneID+":KEY:"+string(key))
	return nil
}

func TestReloadAllClaudeWakeOnlyStuckPanes(t *testing.T) {
	limitScreen := strings.Join([]string{
		"You've hit your limit · resets 5pm (America/Los_Angeles)",
		"What do you want to do?",
		"❯ 1. Stop and wait for limit to reset",
		"  2. Switch to extra usage",
		"Enter to confirm · Esc to cancel",
	}, "\n")
	idleClaude := "Done.\n────────────────────────────────────\n❯\n────────────────────────────────────\n  ⏵⏵ bypass permissions on (shift+tab to cycle)\n"
	busyClaude := "✻ Working... (esc to interrupt)\n────────────────────────────────────\n❯\n────────────────────────────────────\n  ⏵⏵ bypass permissions on (shift+tab to cycle)\n"
	agyIdle := "────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n"
	shellScreen := "dev@host /tmp\n> $\n"

	fm := &fakeClaudeMux{
		panes: []Pane{
			{ID: "block:stuck-1", Session: "work", Label: "claude-stuck"},
			{ID: "block:idle-1", Session: "work", Label: "claude-idle"},
			{ID: "block:busy-1", Session: "work", Label: "claude-busy"},
			{ID: "block:self-1", Session: "work", Label: "claude-self", IsSelf: true},
			{ID: "block:agy-1", Session: "work", Label: "agy"},
			{ID: "block:shell-1", Session: "work", Label: "shell"},
		},
		screens: map[string]string{
			"block:stuck-1": limitScreen,
			"block:idle-1":  idleClaude,
			"block:busy-1":  busyClaude,
			"block:self-1":  limitScreen,
			"block:agy-1":   agyIdle,
			"block:shell-1": shellScreen,
		},
	}

	baseOpts := ReloadOptions{
		Provider:     "claude",
		PollInterval: 5 * time.Millisecond,
		SettleDelay:  5 * time.Millisecond,
		SendDelay:    5 * time.Millisecond,
	}

	// 1. Dry-run classifies accurately and sends zero keys/text.
	dryOpts := baseOpts
	dryOpts.DryRun = true
	dryRep, err := ReloadAll(context.Background(), fm, dryOpts)
	if err != nil {
		t.Fatalf("dry-run ReloadAll: %v", err)
	}
	if dryRep.Summary.MatchedPanes != 4 || dryRep.Summary.WouldReload != 1 || dryRep.Summary.Skipped != 5 || dryRep.Summary.Failed != 0 {
		t.Fatalf("unexpected dry-run summary: %+v", dryRep.Summary)
	}
	if len(fm.sent) != 0 {
		t.Fatalf("dry-run must not send any input, got %v", fm.sent)
	}

	// 2. Live run (even with Force/IncludeIdle/ResumeExited enabled) sends ONLY a single Escape
	// to block:stuck-1 and NEVER restarts, exits, or touches normal Claude/agy/shell/self panes.
	liveOpts := baseOpts
	liveOpts.Force = true
	liveOpts.IncludeIdle = true
	liveOpts.ResumeExited = true
	rep, err := ReloadAll(context.Background(), fm, liveOpts)
	if err != nil {
		t.Fatalf("live ReloadAll: %v", err)
	}
	if rep.Summary.Reloaded != 1 || rep.Summary.Skipped != 5 || rep.Summary.Failed != 0 {
		t.Fatalf("unexpected live summary: %+v", rep.Summary)
	}
	if len(fm.sent) != 1 || fm.sent[0] != "block:stuck-1:KEY:escape" {
		t.Fatalf("expected only single Escape to block:stuck-1, got %v", fm.sent)
	}
	if rep.Results[0].ExitSent || rep.Results[0].PromptSent || rep.Results[0].RelaunchCommand != "" {
		t.Fatalf("claude wake must never exit/relaunch/prompt, got %+v", rep.Results[0])
	}

	// 3. IncludeSelf wakes the self stuck pane too.
	fm.sent = nil
	selfOpts := baseOpts
	selfOpts.IncludeSelf = true
	selfOpts.PaneIDs = []string{"block:self-1"}
	selfRep, err := ReloadAll(context.Background(), fm, selfOpts)
	if err != nil {
		t.Fatalf("include-self ReloadAll: %v", err)
	}
	if selfRep.Summary.Reloaded != 1 || len(fm.sent) != 1 || fm.sent[0] != "block:self-1:KEY:escape" {
		t.Fatalf("expected single Escape to self pane, rep=%+v sent=%v", selfRep.Summary, fm.sent)
	}

	// 4. Non-claude foreground process showing limit-menu text is skipped without sending Escape.
	fm.sent = nil
	nonClaudeOpts := baseOpts
	nonClaudeOpts.PaneIDs = []string{"block:stuck-1"}
	nonClaudeOpts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"vim", "usage-limit.log"}, nil
	}
	nonClaudeRep, err := ReloadAll(context.Background(), fm, nonClaudeOpts)
	if err != nil {
		t.Fatalf("non-claude argv ReloadAll: %v", err)
	}
	if nonClaudeRep.Summary.Reloaded != 0 || nonClaudeRep.Summary.Skipped != 1 || len(fm.sent) != 0 {
		t.Fatalf("expected non-claude foreground process to be skipped without input, rep=%+v sent=%v", nonClaudeRep, fm.sent)
	}
	if nonClaudeRep.Results[0].State != StateOther {
		t.Fatalf("expected StateOther for non-claude foreground process, got %+v", nonClaudeRep.Results[0])
	}

	// 5. SendKey failure is reported as StatusFailed cleanly.
	fm.sent = nil
	fm.sendErr = map[string]error{"block:stuck-1": errors.New("mux disconnected")}
	failOpts := baseOpts
	failOpts.PaneIDs = []string{"block:stuck-1"}
	failRep, err := ReloadAll(context.Background(), fm, failOpts)
	if err != nil {
		t.Fatalf("fail ReloadAll: %v", err)
	}
	if failRep.Summary.Failed != 1 || failRep.Results[0].Status != StatusFailed || !strings.Contains(failRep.Results[0].Error, "mux disconnected") {
		t.Fatalf("expected StatusFailed with mux error, got %+v", failRep)
	}
}
