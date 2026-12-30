package mux

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractArgvConversationID(t *testing.T) {
	const u1 = "11111111-1111-1111-1111-111111111111"
	const u2 = "22222222-2222-2222-2222-222222222222"

	cases := []struct {
		name   string
		argv   []string
		wantID string
		wantOK bool
	}{
		{
			name:   "equals_flag",
			argv:   []string{"agy", "--dangerously-skip-permissions", "--conversation=" + u1},
			wantID: u1,
			wantOK: true,
		},
		{
			name:   "space_separated_resume_wrapped_node",
			argv:   []string{"node", "/opt/lib/agy", "--model", "pro", "--resume", u2},
			wantID: u2,
			wantOK: true,
		},
		{
			name:   "last_valid_uuid_wins",
			argv:   []string{"agy", "--conversation=" + u1, "-r", u2},
			wantID: u2,
			wantOK: true,
		},
		{
			name:   "rejects_non_uuid_and_post_double_dash",
			argv:   []string{"agy", "--conversation=not-a-uuid", "--", "--conversation=" + u1},
			wantID: "",
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ExtractArgvConversationID(tc.argv)
			if ok != tc.wantOK || got != tc.wantID {
				t.Fatalf("ExtractArgvConversationID(%v) = (%q, %v), want (%q, %v)", tc.argv, got, ok, tc.wantID, tc.wantOK)
			}
		})
	}

	gotCodex, okCodex := ExtractCodexArgvConversationID([]string{"codex", "--full-auto", "-m", "gpt-5", "resume", u2})
	if !okCodex || gotCodex != u2 {
		t.Fatalf("ExtractCodexArgvConversationID = (%q, %v), want (%q, true)", gotCodex, okCodex, u2)
	}
}

func TestHasMalformedConversationLineAllowsShellHistoryAndWrappedUUID(t *testing.T) {
	// Prior shell command + prose + wrapped valid UUID must NOT false-positive.
	safeCapture := strings.Join([]string{
		"user@host:~/ws",
		"> $ agy --dangerously-skip-permissions --conversation=11111111-1111-1111-1111-111111111111",
		"Note: pass --conversation=<id> to resume a previous session.",
		"Resume with -c or:",
		"agy --conversation=22222222-2222-2222-2222-",
		"222222222222",
		"user@host:~/ws$",
	}, "\n")
	if hasMalformedConversationLine(safeCapture) {
		t.Fatalf("expected shell history + prose + wrapped valid UUID NOT to be flagged as malformed")
	}

	// Actual shell injection on an `agy --conversation=...` exit line MUST still be flagged.
	injected := "$\nagy --conversation=33333333-3333-3333-3333-333333333333; touch /tmp/pwned\nuser@host:~/ws$\n"
	if !hasMalformedConversationLine(injected) {
		t.Fatalf("expected injected exit line to be flagged as malformed")
	}

	// Same for Codex: wrapped valid line is safe, injected line is rejected.
	safeCodex := "user@host:~/ws\n$ codex --full-auto resume 11111111-1111-1111-1111-111111111111\ncodex resume 22222222-2222-2222-2222-\n222222222222\n$\n"
	if hasMalformedCodexConversationLine(safeCodex) {
		t.Fatalf("expected safe codex history + wrapped UUID NOT to be flagged")
	}
	injectedCodex := "codex resume 33333333-3333-3333-3333-333333333333; id\n$\n"
	if !hasMalformedCodexConversationLine(injectedCodex) {
		t.Fatalf("expected injected codex resume line to be flagged")
	}
}

func TestReloadPanePreservesOrigArgvUUIDWhenExitPrintsNoUUID(t *testing.T) {
	const origUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	pane := Pane{ID: "b-orig-uuid", Session: "s1"}
	cleanShell := "user@host /tmp\n> $\n"
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})

	stage := 0
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if key == KeyEnter {
			stage++
			if stage == 1 {
				fm.screens[paneID] = []string{cleanShell}
			} else {
				fm.screens[paneID] = []string{sampleIdleScreen}
			}
			fm.capIdx[paneID] = 0
		}
	}

	opts := fastOpts()
	opts.ExitTimeout = 150 * time.Millisecond
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"agy", "--dangerously-skip-permissions", "--conversation=" + origUUID}, nil
	}
	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("expected StatusReloaded using origArgv UUID, got %+v", res)
	}
	if res.ConversationID != origUUID {
		t.Fatalf("expected preserved origArgv UUID %q, got %q", origUUID, res.ConversationID)
	}
	if res.RelaunchCommand != "agy --dangerously-skip-permissions --conversation="+origUUID {
		t.Fatalf("unexpected relaunch command: %q", res.RelaunchCommand)
	}
	if !res.PromptSent {
		t.Fatalf("expected continuation prompt sent when exact origArgv UUID was recovered")
	}
}

func TestReloadPaneRecoversPartialExitDropAndNeverPoisonsInputBox(t *testing.T) {
	t.Run("recovers_dropped_chars_by_ctrl_u_and_retry", func(t *testing.T) {
		pane := Pane{ID: "b-partial-exit", Session: "s1"}
		partialItScreen := `
────────────────────────────────────────────────────────────────────────────────
> it
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
		exited := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})

		var (
			mu       sync.Mutex
			exitSent int
			sawCtrlU bool
			lastText string
		)
		fm.onText = func(_ string, text string) {
			mu.Lock()
			defer mu.Unlock()
			lastText = text
			if text == "/exit" {
				exitSent++
			}
		}
		fm.onKey = func(paneID string, key Key) {
			mu.Lock()
			defer mu.Unlock()
			fm.mu.Lock()
			defer fm.mu.Unlock()
			switch key {
			case KeyCtrlU:
				sawCtrlU = true
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
			case KeyEnter:
				if lastText == "/exit" {
					if exitSent == 1 {
						// First /exit drops leading "/ex" and leaves "> it" in input box.
						fm.screens[paneID] = []string{partialItScreen}
					} else {
						fm.screens[paneID] = []string{exited}
					}
					fm.capIdx[paneID] = 0
				} else if strings.HasPrefix(lastText, "agy ") {
					fm.screens[paneID] = []string{sampleIdleScreen}
					fm.capIdx[paneID] = 0
				}
			}
		}

		opts := fastOpts()
		opts.ExitTimeout = 1500 * time.Millisecond
		opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions"}, nil
		}
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected recovery from partial `/exit` (`> it`), got %+v", res)
		}
		mu.Lock()
		gotCtrlU := sawCtrlU
		gotExitSent := exitSent
		mu.Unlock()
		if !gotCtrlU || gotExitSent < 2 {
			t.Fatalf("expected Ctrl+U cleanup and /exit retry (ctrlU=%v exitSent=%d)", gotCtrlU, gotExitSent)
		}
	})

	t.Run("cleans_up_partial_exit_on_timeout", func(t *testing.T) {
		pane := Pane{ID: "b-partial-timeout", Session: "s1"}
		partialItScreen := `
────────────────────────────────────────────────────────────────────────────────
> it
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		fm.onKey = func(paneID string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			switch key {
			case KeyEnter:
				fm.screens[paneID] = []string{partialItScreen}
				fm.capIdx[paneID] = 0
			case KeyCtrlU:
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
			}
		}

		opts := fastOpts()
		opts.ExitTimeout = 180 * time.Millisecond
		opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions", "--conversation=" + sampleValidUUID}, nil
		}
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed || !res.ExitSent {
			t.Fatalf("expected StatusFailed with ExitSent=true, got %+v", res)
		}
		if res.ConversationID != sampleValidUUID || !strings.Contains(res.RelaunchCommand, sampleValidUUID) {
			t.Fatalf("expected durable pre-exit recovery metadata on timeout result, got %+v", res)
		}
		finalScreen, _ := fm.Capture(context.Background(), pane.ID)
		if hasUnsentDraftInput(finalScreen) {
			t.Fatalf("NeverPoisonInputBox violated: leftover partial /exit remained in input box:\n%s", finalScreen)
		}
	})
}

func TestReloadPaneRetriesSwallowedRelaunchAndDroppedEnter(t *testing.T) {
	t.Run("swallowed_relaunch_retries_cleanly", func(t *testing.T) {
		pane := Pane{ID: "b-swallow", Session: "s1"}
		exited := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})

		var (
			mu            sync.Mutex
			relaunchSends int
			lastText      string
		)
		fm.onText = func(_ string, text string) {
			mu.Lock()
			defer mu.Unlock()
			lastText = text
			if strings.HasPrefix(text, "agy ") {
				relaunchSends++
			}
		}
		fm.onKey = func(paneID string, key Key) {
			mu.Lock()
			defer mu.Unlock()
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if key != KeyEnter {
				return
			}
			if lastText == "/exit" {
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
				return
			}
			if strings.HasPrefix(lastText, "agy ") {
				// First relaunch is silently swallowed by shell prompt init; second succeeds!
				if relaunchSends >= 2 {
					fm.screens[paneID] = []string{sampleIdleScreen}
					fm.capIdx[paneID] = 0
				}
			}
		}

		opts := fastOpts()
		opts.ResumeTimeout = 1500 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected swallowed relaunch retry to succeed, got %+v", res)
		}
		mu.Lock()
		gotSends := relaunchSends
		mu.Unlock()
		if gotSends != 2 {
			t.Fatalf("expected exactly 2 relaunch sends after shell swallow, got %d", gotSends)
		}
	})

	t.Run("typed_without_enter_only_sends_enter", func(t *testing.T) {
		pane := Pane{ID: "b-dropped-enter", Session: "s1"}
		exited := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})

		var (
			mu            sync.Mutex
			relaunchSends int
			enterAfterCmd int
			lastText      string
		)
		fm.onText = func(_ string, text string) {
			mu.Lock()
			defer mu.Unlock()
			lastText = text
			if strings.HasPrefix(text, "agy ") {
				relaunchSends++
			}
		}
		fm.onKey = func(paneID string, key Key) {
			mu.Lock()
			defer mu.Unlock()
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if key != KeyEnter {
				return
			}
			if lastText == "/exit" {
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
				return
			}
			if strings.HasPrefix(lastText, "agy ") {
				enterAfterCmd++
				if enterAfterCmd == 1 {
					// First Enter dropped: command text sits on the shell prompt line.
					fm.screens[paneID] = []string{exited + "> $ " + lastText + "\n"}
				} else {
					fm.screens[paneID] = []string{sampleIdleScreen}
				}
				fm.capIdx[paneID] = 0
			}
		}

		opts := fastOpts()
		opts.ResumeTimeout = 1500 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected dropped-Enter recovery to succeed, got %+v", res)
		}
		mu.Lock()
		gotSends := relaunchSends
		mu.Unlock()
		if gotSends != 1 {
			t.Fatalf("expected relaunch command NOT to be duplicated when already typed on shell line, got %d sends", gotSends)
		}
	})
}

func TestReloadPaneResumeExitedAndRecoveryHints(t *testing.T) {
	exitedScreen := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\nuser@host ~/ws\n> $\n"

	t.Run("default_skips_exited_pane", func(t *testing.T) {
		pane := Pane{ID: "b-exited", Session: "s1"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {exitedScreen}})
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusSkipped {
			t.Fatalf("default ReloadPane should skip exited pane, got %+v", res)
		}
	})

	t.Run("resume_exited_recovers_pane_and_skips_vim", func(t *testing.T) {
		pExited := Pane{ID: "b-exited", Session: "s1", CurrentCommand: "zsh"}
		pVim := Pane{ID: "b-vim", Session: "s1", CurrentCommand: "vim"}
		fm := newFakeMux("tmux", []Pane{pExited, pVim}, map[string][]string{
			pExited.ID: {exitedScreen},
			pVim.ID:    {exitedScreen},
		})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.ResumeExited = true
		rep, err := ReloadAll(context.Background(), fm, opts)
		if err != nil {
			t.Fatalf("ReloadAll: %v", err)
		}
		byID := map[string]PaneResult{}
		for _, r := range rep.Results {
			byID[r.PaneID] = r
		}
		if byID[pExited.ID].Status != StatusReloaded || byID[pExited.ID].ConversationID != sampleValidUUID {
			t.Fatalf("expected exited pane recovered, got %+v", byID[pExited.ID])
		}
		if byID[pVim.ID].Status != StatusSkipped {
			t.Fatalf("must NOT inject relaunch into pane running vim, got %+v", byID[pVim.ID])
		}
	})

	t.Run("recovery_hint_preserves_executable_flags_and_uuid_on_exit_banner", func(t *testing.T) {
		pane := Pane{ID: "b-hint", Session: "s1"}
		bannerOnly := "Resume with -c or:\nuser@host ~/ws\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {bannerOnly}})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.RecoveryHints = map[string]RecoveryHint{
			pane.ID: {
				Executable:     "/opt/custom/bin/agy",
				ConversationID: sampleValidUUID,
				PreservedFlags: []string{"--dangerously-skip-permissions", "--model", "gemini-4-neon-high"},
			},
		}
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected hint recovery to succeed, got %+v", res)
		}
		wantCmd := "/opt/custom/bin/agy --dangerously-skip-permissions --model gemini-4-neon-high --conversation=" + sampleValidUUID
		if res.RelaunchCommand != wantCmd {
			t.Fatalf("got relaunch %q, want %q", res.RelaunchCommand, wantCmd)
		}
	})

	t.Run("never_hijacks_plain_shell_or_typed_shell_command_even_with_hint", func(t *testing.T) {
		pPlain := Pane{ID: "b-plain-shell", Session: "s1", CurrentCommand: "zsh"}
		pTyped := Pane{ID: "b-typed-cmd", Session: "s1", CurrentCommand: "zsh"}
		plainShell := "user@host ~/ws\n> $\n"
		typedAfterExit := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\nuser@host:~/ws$ rm -rf build\n"
		fm := newFakeMux("rex", []Pane{pPlain, pTyped}, map[string][]string{
			pPlain.ID: {plainShell},
			pTyped.ID: {typedAfterExit},
		})
		opts := fastOpts()
		opts.ResumeExited = true
		opts.RecoveryHints = map[string]RecoveryHint{
			pPlain.ID: {ConversationID: sampleValidUUID, PreservedFlags: []string{"--dangerously-skip-permissions"}},
			pTyped.ID: {ConversationID: sampleValidUUID, PreservedFlags: []string{"--dangerously-skip-permissions"}},
		}
		rep, err := ReloadAll(context.Background(), fm, opts)
		if err != nil {
			t.Fatalf("ReloadAll: %v", err)
		}
		for _, r := range rep.Results {
			if r.Status != StatusSkipped {
				t.Fatalf("expected %s skipped (must never hijack active shell), got %+v", r.PaneID, r)
			}
		}
		fm.mu.Lock()
		evCount := len(fm.events)
		fm.mu.Unlock()
		if evCount != 0 {
			t.Fatalf("expected zero terminal events sent to plain/typed shells, got %d", evCount)
		}
	})

	t.Run("recovers_exited_pane_with_right_aligned_rprompt", func(t *testing.T) {
		rpromptExited := strings.Join([]string{
			"Resume with -c (or command below):",
			"agy --conversation=" + sampleValidUUID,
			"user@host ~/ws [12:00:00]",
			"> $                                                                        ⬡ 24.15.0 [±main ● 100% ok]",
		}, "\n")
		pane := Pane{ID: "b-rprompt", Session: "s1", CurrentCommand: "zsh"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {rpromptExited}})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.ResumeExited = true
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded || res.ConversationID != sampleValidUUID {
			t.Fatalf("expected exited pane with right-aligned RPROMPT to recover, got %+v", res)
		}

		// Typed command on a line that ALSO has a right-aligned RPROMPT must still be detected and skipped.
		rpromptTyped := strings.Join([]string{
			"Resume with -c (or command below):",
			"agy --conversation=" + sampleValidUUID,
			"user@host ~/ws [12:00:00]",
			"> $ rm -rf build                                                           ⬡ 24.15.0 [±main ●]",
		}, "\n")
		if !hasPendingShellCommand(rpromptTyped) {
			t.Fatalf("expected typed command before RPROMPT to be detected as pending shell command")
		}
	})

	t.Run("recover_only_skips_running_panes_and_recovers_exited_panes", func(t *testing.T) {
		pRunning := Pane{ID: "b-running", Session: "s1"}
		pExited := Pane{ID: "b-exited", Session: "s1", CurrentCommand: "zsh"}
		fm := newFakeMux("rex", []Pane{pRunning, pExited}, map[string][]string{
			pRunning.ID: {sampleIdleScreen},
			pExited.ID:  {exitedScreen},
		})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.RecoverOnly = true
		opts.RecoveryHints = map[string]RecoveryHint{
			pRunning.ID: {ConversationID: sampleValidUUID},
			pExited.ID:  {ConversationID: sampleValidUUID, PreservedFlags: []string{"--dangerously-skip-permissions"}},
		}
		rep, err := ReloadAll(context.Background(), fm, opts)
		if err != nil {
			t.Fatalf("ReloadAll: %v", err)
		}
		byID := map[string]PaneResult{}
		for _, r := range rep.Results {
			byID[r.PaneID] = r
		}
		if byID[pRunning.ID].Status != StatusSkipped || !strings.Contains(byID[pRunning.ID].Reason, "recover-only") {
			t.Fatalf("RecoverOnly must skip still-running pane, got %+v", byID[pRunning.ID])
		}
		if byID[pExited.ID].Status != StatusReloaded {
			t.Fatalf("RecoverOnly must recover exited pane, got %+v", byID[pExited.ID])
		}
	})
}

func TestReloadPaneGoodbyeEmptyExitDoesNotReuseStaleOrigUUID(t *testing.T) {
	const staleUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	pane := Pane{ID: "b-goodbye", Session: "s1"}
	goodbyeShell := "Goodbye!\nuser@host ~/ws\n> $\n"
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
	stage := 0
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if key == KeyEnter {
			stage++
			if stage == 1 {
				fm.screens[paneID] = []string{goodbyeShell}
			} else {
				fm.screens[paneID] = []string{sampleIdleScreen}
			}
			fm.capIdx[paneID] = 0
		}
	}
	opts := fastOpts()
	opts.ExitTimeout = 150 * time.Millisecond
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"agy", "--dangerously-skip-permissions", "--conversation=" + staleUUID}, nil
	}
	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("expected StatusReloaded on Goodbye! empty exit, got %+v", res)
	}
	if strings.Contains(res.RelaunchCommand, staleUUID) || !strings.HasSuffix(res.RelaunchCommand, " -c") {
		t.Fatalf("Goodbye! empty exit must use -c instead of stale origConvID, got %q", res.RelaunchCommand)
	}
}

type shellCheckMux struct {
	*fakeMux
	atShell   bool
	confirmed bool
}

func (s *shellCheckMux) IsPaneIdleAtShell(_ context.Context, _ string) (bool, bool) {
	return s.atShell, s.confirmed
}

func TestRelaunchRefusesDuplicateSendIntoBootingTUIOrNonShell(t *testing.T) {
	exited := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\n> $\n"

	t.Run("booting_tui_screen_changed_never_resends", func(t *testing.T) {
		pane := Pane{ID: "b-booting", Session: "s1"}
		bootingScreen := "Initializing Antigravity runtime...\nConnecting...\n"
		fm := newFakeMux("tmux", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})

		var (
			mu            sync.Mutex
			relaunchSends int
			lastText      string
		)
		fm.onText = func(_ string, text string) {
			mu.Lock()
			defer mu.Unlock()
			lastText = text
			if strings.HasPrefix(text, "agy ") {
				relaunchSends++
			}
		}
		fm.onKey = func(paneID string, key Key) {
			mu.Lock()
			lt := lastText
			mu.Unlock()
			if key != KeyEnter {
				return
			}
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if lt == "/exit" {
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
			} else if strings.HasPrefix(lt, "agy ") {
				fm.screens[paneID] = []string{bootingScreen}
				fm.capIdx[paneID] = 0
			}
		}
		opts := fastOpts()
		opts.ResumeTimeout = 200 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed {
			t.Fatalf("expected timeout on permanently booting TUI, got %+v", res)
		}
		mu.Lock()
		sends := relaunchSends
		mu.Unlock()
		if sends != 1 {
			t.Fatalf("must NOT resend relaunch into booting TUI, got %d sends", sends)
		}
	})

	t.Run("non_shell_foreground_process_never_resends", func(t *testing.T) {
		pane := Pane{ID: "b-nonshell", Session: "s1"}
		fm := newFakeMux("tmux", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		scm := &shellCheckMux{fakeMux: fm, atShell: false, confirmed: true}

		var (
			mu            sync.Mutex
			relaunchSends int
			lastText      string
		)
		fm.onText = func(_ string, text string) {
			mu.Lock()
			defer mu.Unlock()
			lastText = text
			if strings.HasPrefix(text, "agy ") {
				relaunchSends++
			}
		}
		fm.onKey = func(paneID string, key Key) {
			mu.Lock()
			lt := lastText
			mu.Unlock()
			if key != KeyEnter {
				return
			}
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if lt == "/exit" {
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
			}
		}
		opts := fastOpts()
		opts.ResumeTimeout = 200 * time.Millisecond
		res := ReloadPane(context.Background(), scm, pane, opts)
		if res.Status != StatusFailed {
			t.Fatalf("expected timeout when TUI never becomes idle, got %+v", res)
		}
		mu.Lock()
		sends := relaunchSends
		mu.Unlock()
		if sends != 1 {
			t.Fatalf("must NOT resend relaunch while PaneShellChecker reports non-shell foreground, got %d sends", sends)
		}
	})
}

func TestSanitizePersistedFlags(t *testing.T) {
	in := []string{
		"--dangerously-skip-permissions",
		"--model", "gemini-4-neon-high",
		"--api-key", "super-secret-token",
		"--unknown-token=secret123",
		"--add-dir=/tmp/work",
		"-m", "gpt-5",
	}
	got := SanitizePersistedFlags("agy", in)
	want := []string{
		"--dangerously-skip-permissions",
		"--model", "gemini-4-neon-high",
		"--add-dir=/tmp/work",
		"-m", "gpt-5",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("SanitizePersistedFlags(agy) = %v, want %v", got, want)
	}

	gotCodex := SanitizePersistedFlags("codex", []string{"--full-auto", "-m", "gpt-5", "--secret-flag", "x"})
	if !strings.Contains(strings.Join(gotCodex, " "), "--full-auto") || strings.Contains(strings.Join(gotCodex, " "), "secret") {
		t.Fatalf("SanitizePersistedFlags(codex) = %v, expected --full-auto without secret flag", gotCodex)
	}
}

func TestRexCaptureUnwrapFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	fakeRex := filepath.Join(dir, "rex")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + logFile + `"
for a in "$@"; do
  if [ "$a" = "--unwrap" ]; then
    echo "Error: unknown flag: --unwrap" >&2
    exit 1
  fi
done
echo "captured-ok"
`
	if err := os.WriteFile(fakeRex, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := NewRex(fakeRex, func(string) string { return "" })
	out1, err := r.Capture(context.Background(), "block:1")
	if err != nil || strings.TrimSpace(out1) != "captured-ok" {
		t.Fatalf("first Capture with unwrap fallback failed: out=%q err=%v", out1, err)
	}
	out2, err := r.Capture(context.Background(), "block:1")
	if err != nil || strings.TrimSpace(out2) != "captured-ok" {
		t.Fatalf("second Capture failed: out=%q err=%v", out2, err)
	}
	rawLog, _ := os.ReadFile(logFile)
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	// Call 1 tried --unwrap, Call 2 retried without --unwrap, Call 3 skipped --unwrap directly.
	if len(lines) != 3 || !strings.Contains(lines[0], "--unwrap") || strings.Contains(lines[2], "--unwrap") {
		t.Fatalf("unexpected rex capture fallback sequence: %v", lines)
	}
}

type preloadedCountingMux struct {
	*fakeMux
	listCalls int32
	notFound  map[string]bool
}

func (m *preloadedCountingMux) ListPanes(ctx context.Context, sessionFilter string) ([]Pane, error) {
	atomic.AddInt32(&m.listCalls, 1)
	return m.fakeMux.ListPanes(ctx, sessionFilter)
}

func (m *preloadedCountingMux) Capture(ctx context.Context, paneID string) (string, error) {
	if m.notFound[paneID] {
		return "", fmt.Errorf("rex capture %s: exit status 3: Error: block target %q not found", paneID, paneID)
	}
	return m.fakeMux.Capture(ctx, paneID)
}

func TestReloadAllPreloadedPanesClosedBlockSkippedAndAgy165Modal(t *testing.T) {
	agy165Modal := strings.Join([]string{
		"────────────────────────────────────────────────────────────",
		"> ok anything else left for custom domain?",
		"",
		"⚠ You've reached your Google AI Ultra quota limit. Resets 9:28 PM.",
		"You are subscribed to the best Google AI plan.",
		"Add AI credits:",
		"https://antigravity.google/g1-credits?utm_source=antigravity&utm_campaign=argon_insufficient_credits_add_credits",
		"Error ID: 166fd553-79a6-4014-86ac-755e0905ed1d-2385",
		"",
		"────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────",
		"Antigravity CLI  quota limit reached",
		"Quota limit reached  (Google AI Ultra)",
		"You are subscribed to the best Google AI plan.",
		"",
		"> Add AI credits",
		"  Purchase top-up credits in your browser",
		"  Switch model",
		"  Continue with another available model (/model)",
		"  Not now",
		"  Wait until quota resets 9:28 PM",
		"",
		"Keyboard: ↑/↓ Navigate  enter Select  esc Close",
	}, "\n")

	an := classifyPaneForProvider("agy", Pane{ID: "block:modal-165"}, agy165Modal)
	if an.State != StateStalled || !an.ModalOpen {
		t.Fatalf("expected agy 1.6.5 quota modal to classify as stalled+modal, got %+v", an)
	}

	preloaded := []Pane{
		{ID: "block:gone", Session: "s1", Label: "shell"},
		{ID: "block:modal-165", Session: "s1", Label: "shell"},
	}
	m := &preloadedCountingMux{
		fakeMux: newFakeMux("rex", preloaded, map[string][]string{
			"block:modal-165": {agy165Modal},
		}),
		notFound: map[string]bool{"block:gone": true},
	}

	rep, err := ReloadAll(context.Background(), m, ReloadOptions{
		Provider: "agy",
		Panes:    preloaded,
		DryRun:   true,
		InspectArgv: func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return []string{"agy", "--model", "gemini-4-neon"}, nil
		},
	})
	if err != nil {
		t.Fatalf("ReloadAll: %v", err)
	}
	if got := atomic.LoadInt32(&m.listCalls); got != 0 {
		t.Fatalf("expected preloaded Panes to skip ListPanes, got %d calls", got)
	}
	if rep.Summary.Failed != 0 || rep.Summary.Skipped != 1 || rep.Summary.WouldReload != 1 {
		t.Fatalf("expected closed block skipped and modal would_reload, got summary=%+v results=%+v", rep.Summary, rep.Results)
	}
	if rep.Results[0].Status != StatusSkipped || !strings.Contains(rep.Results[0].Reason, "closed before capture") {
		t.Fatalf("expected closed block skip reason, got %+v", rep.Results[0])
	}
}

func TestRexListPanesConcurrentPreservesSessionOrderAndHasLiveSessions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test double requires unix sh")
	}
	dir := t.TempDir()
	fakeRex := filepath.Join(dir, "rex")
	script := `#!/bin/sh
if [ "$1" = "ls" ]; then
  echo '{"sessions":[{"session_id":"s1","label":"alpha"},{"session_id":"s2","label":"beta"},{"session_id":"s3","label":"gamma"}]}'
  exit 0
fi
if [ "$1" = "block" ] && [ "$2" = "ls" ]; then
  case "$4" in
    s1) sleep 0.05; echo '{"blocks":[{"block_id":"block:1","label":"a","creator_name":"terminal"}]}' ;;
    s2) echo '{"blocks":[{"block_id":"block:2","label":"b","creator_name":"terminal"}]}' ;;
    s3) echo '{"blocks":[{"block_id":"block:3","label":"c","creator_name":"terminal"}]}' ;;
  esac
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeRex, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := NewRex(fakeRex, func(string) string { return "" })
	if !r.HasLiveSessions(context.Background()) {
		t.Fatalf("expected HasLiveSessions=true")
	}
	panes, err := r.ListPanes(context.Background(), "")
	if err != nil {
		t.Fatalf("ListPanes: %v", err)
	}
	if len(panes) != 3 || panes[0].ID != "block:1" || panes[1].ID != "block:2" || panes[2].ID != "block:3" {
		t.Fatalf("expected deterministic session order [block:1 block:2 block:3], got %+v", panes)
	}
}
