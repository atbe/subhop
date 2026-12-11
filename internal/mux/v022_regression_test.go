package mux

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyPaneNeverKillsBusyWithRateLimitTextAndRejectsClaudeCode(t *testing.T) {
	busyWithRateLimitText := `
────────────────────────────────────────────────────────────
> Implement rate limit backoff for usage limit errors
I added HTTP 429 rate limit handling and usage limit parsing in quota.go.
⡿  Generating...
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
esc to cancel                                               Gemini 4 Neon · high
`
	an := ClassifyPane(Pane{ID: "b1"}, busyWithRateLimitText)
	if an.State != StateBusy {
		t.Fatalf("actively streaming pane mentioning rate limit MUST classify as busy, got %+v", an)
	}

	claudeCodeScreen := `
  Claude Code v2.1.0
  ~/code/project
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                             Shift+Tab to cycle · bypass permissions on
`
	anClaude := ClassifyPane(Pane{ID: "c1"}, claudeCodeScreen)
	if anClaude.State != StateOther {
		t.Fatalf("Claude Code screen MUST classify as StateOther (not agy), got %+v", anClaude)
	}
}

func TestInterruptBusyPaneTimeoutReturnsError(t *testing.T) {
	pane := Pane{ID: "b-stuck-busy", Session: "s1"}
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleBusyScreen}})
	opts := fastOpts()
	opts.Force = true
	opts.ExitTimeout = 100 * time.Millisecond
	// Use a short deadline context so interruptBusyPane times out without waiting 2s.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	res := ReloadPane(ctx, fm, pane, opts)
	if res.Status != StatusFailed {
		t.Fatalf("expected failed status when busy pane never interrupts, got %+v", res)
	}
	for _, ev := range fm.EventsFor(pane.ID) {
		if ev.kind == "text" && ev.value == "/exit" {
			t.Fatalf("must NOT send /exit when busy pane failed to interrupt: %+v", ev)
		}
	}
}

func TestExtractConversationIDUnwrapsNarrowPane(t *testing.T) {
	// 42-column wrap splitting the UUID across two terminal lines.
	wrapped := "Resume with -c:\nagy --conversation=ba1f1cee-789f-4184-\naea3-e265bdbcfe96\n> $\n"
	id, ok := ExtractConversationID(wrapped)
	if !ok || id != sampleValidUUID {
		t.Fatalf("expected wrapped UUID %q, got (%q, %v)", sampleValidUUID, id, ok)
	}
}

func TestReloadPaneRecoversCleanEmptyExitWithoutOrphaning(t *testing.T) {
	pane := Pane{ID: "b-empty", Session: "s1"}
	cleanEmptyExit := "user@host /tmp\n> $\n"
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
	stage := 0
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if key == KeyEnter {
			stage++
			if stage == 1 {
				fm.screens[paneID] = []string{cleanEmptyExit}
				fm.capIdx[paneID] = 0
			} else {
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
			}
		}
	}

	opts := fastOpts()
	opts.ExitTimeout = 120 * time.Millisecond
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"agy", "--dangerously-skip-permissions"}, nil
	}
	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("expected fallback -c recovery instead of orphaned shell, got %+v", res)
	}
	if res.RelaunchCommand != "agy --dangerously-skip-permissions -c" {
		t.Fatalf("unexpected fallback relaunch command: %q", res.RelaunchCommand)
	}
	if res.PromptSent {
		t.Fatalf("empty-session fallback should not inject continuation prompt")
	}
}

func TestReloadPaneSkipsUnsentDraftAndCopyModeAndCallsBeforeRelaunch(t *testing.T) {
	t.Run("skips_unsent_draft", func(t *testing.T) {
		draftScreen := `
⚠ You have exhausted your capacity on this model.
────────────────────────────────────────────────────────────────────────────────
> please refactor auth middleware
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
		pane := Pane{ID: "b-draft", Session: "s1"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {draftScreen}})
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusSkipped || !strings.Contains(res.Reason, "draft") {
			t.Fatalf("expected skipped due to unsent draft, got %+v", res)
		}
		if len(fm.EventsFor(pane.ID)) != 0 {
			t.Fatalf("must send zero events to pane with unsent draft: %+v", fm.EventsFor(pane.ID))
		}
	})

	t.Run("skips_tmux_copy_mode", func(t *testing.T) {
		pane := Pane{ID: "%9", Session: "s1", InCopyMode: true}
		fm := newFakeMux("tmux", []Pane{pane}, map[string][]string{pane.ID: {sampleIdleScreen}})
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusSkipped || !strings.Contains(res.Reason, "copy-mode") {
			t.Fatalf("expected copy-mode skip, got %+v", res)
		}
	})

	t.Run("before_relaunch_hook_runs_before_relaunch_cmd", func(t *testing.T) {
		pane := Pane{ID: "b-sync", Session: "s1"}
		exited := "────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		var hookCalled atomic.Bool
		var relaunchSawHook atomic.Bool
		stage := 0
		fm.onText = func(_ string, text string) {
			if strings.Contains(text, "--conversation=") {
				relaunchSawHook.Store(hookCalled.Load())
			}
		}
		fm.onKey = func(paneID string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if key == KeyEnter {
				stage++
				if stage == 1 {
					fm.screens[paneID] = []string{exited}
				} else {
					fm.screens[paneID] = []string{sampleIdleScreen}
				}
				fm.capIdx[paneID] = 0
			}
		}
		opts := fastOpts()
		opts.BeforeRelaunch = func(context.Context) error {
			hookCalled.Store(true)
			return nil
		}
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded || !relaunchSawHook.Load() {
			t.Fatalf("expected BeforeRelaunch before relaunch text; res=%+v hook=%v saw=%v", res, hookCalled.Load(), relaunchSawHook.Load())
		}
	})
}

func TestWrapperArgvAndShellQuoteAndTmuxUnitSeparator(t *testing.T) {
	wrappers := [][]string{
		{"node", "/opt/lib/agy", "--dangerously-skip-permissions", "--model", "gemini-4-neon-high"},
		{"/usr/bin/env", "FOO=1", "agy", "--dangerously-skip-permissions"},
		{"/usr/local/bin/antigravity-cli", "--mode", "auto"},
	}
	for _, argv := range wrappers {
		if !IsInteractiveAgyArgv(argv) {
			t.Fatalf("expected wrapper argv %v recognized as interactive agy", argv)
		}
		cmd, _, err := BuildRelaunchCommand(argv, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand(%v): %v", argv, err)
		}
		if !strings.HasPrefix(cmd, "agy ") {
			t.Fatalf("expected normalized agy prefix for %v, got %q", argv, cmd)
		}
	}

	if got := ShellQuote("=foo"); got != "'=foo'" {
		t.Fatalf("leading '=' must be quoted for zsh EQUALS, got %q", got)
	}
	if got := ShellQuote("100%"); got != "'100%'" {
		t.Fatalf("'%%' must be quoted for fish process expansion, got %q", got)
	}

	// Verify tmux ListPanes parses unit-separator format with tabs in pane_title and pane_in_mode=1.
	dir := t.TempDir()
	fakeTmux := filepath.Join(dir, "tmux")
	script := "#!/bin/sh\nprintf 'customer payments\\0370\\0371\\037%%7\\037agy\\037/tmp/my work\\0374242\\037/dev/pts/5\\0371\\037title\\twith\\ttab\\n'\n"
	if err := os.WriteFile(fakeTmux, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	tm := NewTmux(fakeTmux, func(string) string { return "" })
	panes, err := tm.ListPanes(context.Background(), "customer payments")
	if err != nil || len(panes) != 1 {
		t.Fatalf("ListPanes: panes=%+v err=%v", panes, err)
	}
	p := panes[0]
	if p.ID != "%7" || p.PID != 4242 || p.TTY != "/dev/pts/5" || !p.InCopyMode || p.Label != "title\twith\ttab" {
		t.Fatalf("unexpected parsed tmux pane: %+v", p)
	}
}
