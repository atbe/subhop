package mux

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	sampleIdleScreen = `
      ▄▀▀▄        Antigravity CLI 1.5.26
     ▀▀▀▀▀▀       dev@example.com (Pro)
    ▀▀▀▀▀▀▀▀      Gemini 4 Neon (High)
   ▄▀▀    ▀▀▄     /tmp/work
  ▄▀▀      ▀▀▄

────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
	sampleToastIdleScreen = `
      ▄▀▀▄        Antigravity CLI 1.5.26
 ┃ Auto is now the default agent mode
 ┃ esc to dismiss
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
	sampleModalScreen = `
      Usage Limits
      Gemini Models: 84% remaining
      esc Close                                             Gemini 4 Neon · high
`
	sampleBusyScreen = `
────────────────────────────────────────────────────────────
> Reply with OK.
⡿  Generating...
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
esc to cancel                                               Gemini 4 Neon · high
`
	sampleStalledScreen = `
────────────────────────────────────────────────────────────
> Continue building
⚠ You have exhausted your capacity on this model. Your quota will reset after 1h58m30s.
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
? for shortcuts                                             Gemini 4 Neon · high
`
	sampleShellScreen = `
dev@host /tmp/project [16:00:00]
> $ ls -la
README.md
dev@host /tmp/project [16:00:01]
> $
`
	sampleTrustScreen = `
Accessing workspace:
/tmp/new-folder
Do you trust the contents of this project?
> Yes, I trust this folder
  No, exit
  ↑/↓ Navigate · enter Confirm
                                                            Gemini 4 Neon · high
`
	sampleValidUUID  = "ba1f1cee-789f-4184-aea3-e265bdbcfe96"
	sampleSecondUUID = "11111111-2222-3333-4444-555555555555"
)

type recordedEvent struct {
	paneID string
	kind   string // "text" or "key"
	value  string
}

type fakeMux struct {
	mu      sync.Mutex
	name    string
	panes   []Pane
	screens map[string][]string
	capIdx  map[string]int
	events  []recordedEvent
	onText  func(paneID, text string)
	onKey   func(paneID string, key Key)
}

func newFakeMux(name string, panes []Pane, screens map[string][]string) *fakeMux {
	return &fakeMux{
		name:    name,
		panes:   panes,
		screens: screens,
		capIdx:  make(map[string]int),
	}
}

func (f *fakeMux) Name() string { return f.name }

func (f *fakeMux) ListPanes(_ context.Context, sessionFilter string) ([]Pane, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Pane
	for _, p := range f.panes {
		if sessionFilter != "" && p.Session != sessionFilter && p.SessionID != sessionFilter {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeMux) Capture(_ context.Context, paneID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seq := f.screens[paneID]
	if len(seq) == 0 {
		return "", nil
	}
	idx := f.capIdx[paneID]
	if idx >= len(seq) {
		idx = len(seq) - 1
	} else {
		f.capIdx[paneID] = idx + 1
	}
	return seq[idx], nil
}

func (f *fakeMux) SendText(_ context.Context, paneID string, text string) error {
	f.mu.Lock()
	f.events = append(f.events, recordedEvent{paneID: paneID, kind: "text", value: text})
	cb := f.onText
	f.mu.Unlock()
	if cb != nil {
		cb(paneID, text)
	}
	return nil
}

func (f *fakeMux) SendKey(_ context.Context, paneID string, key Key) error {
	f.mu.Lock()
	f.events = append(f.events, recordedEvent{paneID: paneID, kind: "key", value: string(key)})
	cb := f.onKey
	f.mu.Unlock()
	if cb != nil {
		cb(paneID, key)
	}
	return nil
}

func (f *fakeMux) EventsFor(paneID string) []recordedEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedEvent
	for _, ev := range f.events {
		if ev.paneID == paneID {
			out = append(out, ev)
		}
	}
	return out
}

func fastOpts() ReloadOptions {
	return ReloadOptions{
		ExitTimeout:   800 * time.Millisecond,
		ResumeTimeout: 800 * time.Millisecond,
		PollInterval:  10 * time.Millisecond,
		SettleDelay:   10 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
		InspectArgv: func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return nil, nil
		},
	}
}

func TestClassifyPane(t *testing.T) {
	cases := []struct {
		name      string
		pane      Pane
		capture   string
		wantState PaneState
		wantModal bool
	}{
		{"idle", Pane{ID: "p1"}, sampleIdleScreen, StateIdle, false},
		{"idle_with_toast", Pane{ID: "p2"}, sampleToastIdleScreen, StateIdle, true},
		{"modal_open", Pane{ID: "p3"}, sampleModalScreen, StateIdle, true},
		{"busy_generating", Pane{ID: "p4"}, sampleBusyScreen, StateBusy, false},
		{"quota_stalled", Pane{ID: "p4s"}, sampleStalledScreen, StateStalled, false},
		{"self_idle", Pane{ID: "p5", IsSelf: true}, sampleIdleScreen, StateSelf, false},
		{"self_shell_ignored", Pane{ID: "p6", IsSelf: true}, sampleShellScreen, StateOther, false},
		{"plain_shell", Pane{ID: "p7"}, sampleShellScreen, StateOther, false},
		{"trust_prompt", Pane{ID: "p8"}, sampleTrustScreen, StateOther, false},
		{"empty", Pane{ID: "p9"}, "   \n\n ", StateOther, false},
		{
			"exited_agy_scrollback_only",
			Pane{ID: "p10"},
			sampleIdleScreen + "\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\ndev@host /tmp\n> $\n",
			StateOther,
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyPane(tc.pane, tc.capture)
			if got.State != tc.wantState {
				t.Fatalf("State = %q, want %q (reason=%q)", got.State, tc.wantState, got.Reason)
			}
			if got.ModalOpen != tc.wantModal {
				t.Fatalf("ModalOpen = %v, want %v", got.ModalOpen, tc.wantModal)
			}
		})
	}
}

func TestExtractConversationIDAndInjectionRejection(t *testing.T) {
	t.Run("valid_uuid", func(t *testing.T) {
		capText := "Resume with -c (or command below):\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		id, ok := ExtractConversationID(capText)
		if !ok || id != sampleValidUUID {
			t.Fatalf("got (%q, %v), want (%q, true)", id, ok, sampleValidUUID)
		}
	})

	t.Run("takes_last_valid_uuid", func(t *testing.T) {
		capText := "agy --conversation=" + sampleValidUUID + "\n...\nagy --conversation=" + sampleSecondUUID + "\n$ \n"
		id, ok := ExtractConversationID(capText)
		if !ok || id != sampleSecondUUID {
			t.Fatalf("got (%q, %v), want (%q, true)", id, ok, sampleSecondUUID)
		}
	})

	injections := []string{
		"agy --conversation=" + sampleValidUUID + "; rm -rf /",
		"agy --conversation=" + sampleValidUUID + " && id",
		"agy --conversation=$(whoami)",
		"agy --conversation=`id`",
		"agy --conversation=not-a-uuid",
		"echo agy --conversation=" + sampleValidUUID,
		"agy --conversation=" + sampleValidUUID + " | cat",
	}
	for _, payload := range injections {
		t.Run("reject_"+payload, func(t *testing.T) {
			if id, ok := ExtractConversationID(payload + "\n$ "); ok {
				t.Fatalf("expected injection payload %q to be rejected, got %q", payload, id)
			}
		})
	}
}

func TestReloadPaneFullSequenceWithModalAndToast(t *testing.T) {
	pane := Pane{ID: "block:1", Session: "dev", Label: "shell"}
	exitedScreen := "────────────────────────────────────────────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\ndev@host /tmp\n> $\n"

	fm := newFakeMux("rex", []Pane{pane}, nil)
	fm.screens = map[string][]string{pane.ID: {sampleModalScreen}}
	// Drive dynamic screen transitions as ReloadPane sends keys/text.
	var stage int
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		switch {
		case stage == 0 && key == KeyEscape:
			stage = 1
			fm.screens[paneID] = []string{sampleIdleScreen}
			fm.capIdx[paneID] = 0
		case stage == 1 && key == KeyEnter:
			stage = 2
			fm.screens[paneID] = []string{exitedScreen}
			fm.capIdx[paneID] = 0
		case stage == 2 && key == KeyEnter:
			stage = 3
			fm.screens[paneID] = []string{sampleToastIdleScreen}
			fm.capIdx[paneID] = 0
		case stage == 3 && key == KeyEscape:
			stage = 4
			fm.screens[paneID] = []string{sampleIdleScreen}
			fm.capIdx[paneID] = 0
		}
	}

	opts := fastOpts()
	opts.IncludeIdle = true
	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("Status = %q, want %q (err=%q, reason=%q)", res.Status, StatusReloaded, res.Error, res.Reason)
	}
	if res.ConversationID != sampleValidUUID {
		t.Fatalf("ConversationID = %q, want %q", res.ConversationID, sampleValidUUID)
	}
	if !res.PromptSent {
		t.Fatalf("expected PromptSent=true")
	}

	evs := fm.EventsFor(pane.ID)
	want := []recordedEvent{
		{paneID: pane.ID, kind: "key", value: "escape"},
		{paneID: pane.ID, kind: "text", value: "/exit"},
		{paneID: pane.ID, kind: "key", value: "enter"},
		{paneID: pane.ID, kind: "text", value: "agy --conversation=" + sampleValidUUID},
		{paneID: pane.ID, kind: "key", value: "enter"},
		{paneID: pane.ID, kind: "key", value: "escape"},
		{paneID: pane.ID, kind: "text", value: DefaultContinuationPrompt},
		{paneID: pane.ID, kind: "key", value: "enter"},
	}
	if len(evs) != len(want) {
		t.Fatalf("events = %+v, want %+v", evs, want)
	}
	for i := range want {
		if evs[i] != want[i] {
			t.Fatalf("event[%d] = %+v, want %+v", i, evs[i], want[i])
		}
	}
}

func TestReloadPaneNoPromptAndCustomPromptSanitization(t *testing.T) {
	pane := Pane{ID: "p1", Session: "s1"}
	exitedScreen := "────────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "\n$ \n"

	t.Run("no_prompt", func(t *testing.T) {
		fm := newFakeMux("tmux", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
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
		opts.NoPrompt = true
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded || res.PromptSent {
			t.Fatalf("unexpected result: %+v", res)
		}
		for _, ev := range fm.EventsFor(pane.ID) {
			if ev.kind == "text" && ev.value == DefaultContinuationPrompt {
				t.Fatalf("unexpected continuation prompt sent when NoPrompt=true")
			}
		}
	})

	t.Run("custom_prompt_sanitized", func(t *testing.T) {
		fm := newFakeMux("tmux", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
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
		opts.Prompt = "keep going\nnow\x1b[31m\x03please"
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded || !res.PromptSent {
			t.Fatalf("unexpected result: %+v", res)
		}
		evs := fm.EventsFor(pane.ID)
		gotPrompt := evs[len(evs)-2].value
		if strings.ContainsAny(gotPrompt, "\n\r\x1b\x03") {
			t.Fatalf("sanitized prompt still has control chars: %q", gotPrompt)
		}
	})
}

func TestReloadAllDryRunAndFiltering(t *testing.T) {
	panes := []Pane{
		{ID: "b0", Session: "work", Label: "agy-stalled"},
		{ID: "b1", Session: "work", Label: "agy-idle"},
		{ID: "b2", Session: "work", Label: "agy-busy"},
		{ID: "b3", Session: "work", Label: "agy-self", IsSelf: true},
		{ID: "b4", Session: "work", Label: "shell"},
	}
	fm := newFakeMux("rex", panes, map[string][]string{
		"b0": {sampleStalledScreen},
		"b1": {sampleIdleScreen},
		"b2": {sampleBusyScreen},
		"b3": {sampleIdleScreen},
		"b4": {sampleShellScreen},
	})

	// Default reload targets only quota-stalled panes; idle, busy, self, and shell are skipped.
	opts := fastOpts()
	opts.DryRun = true
	rep, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll: %v", err)
	}
	if rep.Summary.TotalPanes != 5 || rep.Summary.AgyPanes != 4 || rep.Summary.WouldReload != 1 || rep.Summary.Skipped != 4 || rep.Summary.Failed != 0 {
		t.Fatalf("unexpected default summary: %+v", rep.Summary)
	}
	if rep.Results[0].State != StateStalled || rep.Results[0].Status != StatusWouldReload {
		t.Fatalf("expected stalled pane b0 to be would_reload, got %+v", rep.Results[0])
	}
	if rep.Results[1].State != StateIdle || rep.Results[1].Status != StatusSkipped {
		t.Fatalf("expected idle pane b1 to be skipped by default, got %+v", rep.Results[1])
	}
	if len(fm.events) != 0 {
		t.Fatalf("dry-run must not send any terminal input, got %+v", fm.events)
	}

	// IncludeIdle adds idle panes while still skipping busy, self, and shell.
	idleOpts := opts
	idleOpts.IncludeIdle = true
	repIdle, err := ReloadAll(context.Background(), fm, idleOpts)
	if err != nil {
		t.Fatalf("ReloadAll include-idle: %v", err)
	}
	if repIdle.Summary.WouldReload != 2 || repIdle.Summary.Skipped != 3 {
		t.Fatalf("unexpected summary with include-idle: %+v", repIdle.Summary)
	}

	// Force interrupts busy panes while still leaving idle, self, and shell alone.
	forceOpts := opts
	forceOpts.Force = true
	repForce, err := ReloadAll(context.Background(), fm, forceOpts)
	if err != nil {
		t.Fatalf("ReloadAll force: %v", err)
	}
	if repForce.Summary.WouldReload != 2 || repForce.Summary.Skipped != 3 {
		t.Fatalf("unexpected summary with force: %+v", repForce.Summary)
	}

	// IncludeSelf + Force + IncludeIdle should mark all 4 agy panes as would_reload, still skipping plain shell.
	opts.IncludeSelf = true
	opts.IncludeIdle = true
	opts.Force = true
	rep2, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll force+idle+self: %v", err)
	}
	if rep2.Summary.WouldReload != 4 || rep2.Summary.Skipped != 1 {
		t.Fatalf("unexpected summary with force+idle+self: %+v", rep2.Summary)
	}
}

func TestReloadPaneBusyForceAndTimeouts(t *testing.T) {
	t.Run("force_interrupts_busy_pane", func(t *testing.T) {
		pane := Pane{ID: "b-busy", Session: "s1"}
		exited := "────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "\n$ \n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleBusyScreen}})
		stage := 0
		fm.onKey = func(paneID string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			switch {
			case stage == 0 && key == KeyEscape:
				stage = 1
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
			case stage == 1 && key == KeyEnter:
				stage = 2
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
			case stage == 2 && key == KeyEnter:
				stage = 3
				fm.screens[paneID] = []string{sampleIdleScreen}
				fm.capIdx[paneID] = 0
			}
		}
		opts := fastOpts()
		opts.Force = true
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("Status = %q, err=%q", res.Status, res.Error)
		}
	})

	t.Run("exit_timeout_fails_cleanly", func(t *testing.T) {
		pane := Pane{ID: "b-stuck", Session: "s1"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		opts := fastOpts()
		opts.ExitTimeout = 80 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed || !strings.Contains(res.Error, "timed out") {
			t.Fatalf("expected timeout failure, got %+v", res)
		}
	})

	t.Run("injection_output_after_exit_rejected", func(t *testing.T) {
		pane := Pane{ID: "b-inj", Session: "s1"}
		injectedExit := "────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "; touch /tmp/pwned\n$ \n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{injectedExit}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.ExitTimeout = 100 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed {
			t.Fatalf("expected injected conversation line to fail, got %+v", res)
		}
		for _, ev := range fm.EventsFor(pane.ID) {
			if strings.Contains(ev.value, "pwned") || strings.Contains(ev.value, "--conversation") {
				t.Fatalf("must NEVER send injected relaunch command: %+v", ev)
			}
		}
	})

	t.Run("resume_timeout_fails_cleanly", func(t *testing.T) {
		pane := Pane{ID: "b-noresume", Session: "s1"}
		exited := "────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "\n$ \n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
		fm.onKey = func(paneID string, key Key) {
			if key == KeyEnter {
				fm.mu.Lock()
				fm.screens[paneID] = []string{exited}
				fm.capIdx[paneID] = 0
				fm.mu.Unlock()
			}
		}
		opts := fastOpts()
		opts.ResumeTimeout = 80 * time.Millisecond
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed || !strings.Contains(res.Error, "timed out") {
			t.Fatalf("expected resume timeout failure, got %+v", res)
		}
	})
}

func TestFakeRexAndTmuxCLIScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake scripts are Unix-only")
	}

	t.Run("fake_rex_cli", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "state")
		logFile := filepath.Join(dir, "events.log")
		if err := os.WriteFile(stateFile, []byte("idle"), 0o600); err != nil {
			t.Fatal(err)
		}

		script := `#!/bin/sh
STATE_FILE="` + stateFile + `"
LOG_FILE="` + logFile + `"
cmd="$1"
shift
case "$cmd" in
  ls)
    printf '{"sessions":[{"session_id":"session:s1","label":"e2e-demo"}]}\n'
    ;;
  block)
    if [ "$1" = "ls" ]; then
      printf '{"blocks":[{"block_id":"block:01a25828-0001","label":"shell","creator_name":"com.superlogical.terminal","flavor":"com.superlogical.terminal.shell","window_id":"window:w1"},{"block_id":"block:01a25828-self","label":"shell","creator_name":"com.superlogical.terminal","flavor":"com.superlogical.terminal.shell","window_id":"window:w1"}]}\n'
    fi
    ;;
  capture)
    blk=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-b" ]; then blk="$2"; shift 2; else shift; fi
    done
    st=$(cat "$STATE_FILE")
    if [ "$blk" = "block:01a25828-self" ]; then
      printf '────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n'
      exit 0
    fi
    case "$st" in
      idle)
        printf '⚠ You have exhausted your capacity on this model.\n────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n'
        ;;
      exited)
        printf '────────────────────────────────────\nResume with -c:\nagy --conversation=` + sampleValidUUID + `\n\nuser@host /tmp\n> $\n'
        ;;
      resumed)
        printf '────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n'
        ;;
    esac
    ;;
  send)
    blk=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-b" ]; then blk="$2"; shift 2; else shift; fi
    done
    txt=$(cat)
    printf 'SEND %s %s\n' "$blk" "$txt" >> "$LOG_FILE"
    if [ "$txt" = "/exit" ]; then
      printf 'pending-exit' > "$STATE_FILE"
    elif [ "$txt" = "agy --conversation=` + sampleValidUUID + `" ]; then
      printf 'pending-resume' > "$STATE_FILE"
    fi
    ;;
  send-key)
    blk=""
    sess=""
    key=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -b) blk="$2"; shift 2 ;;
        -s) sess="$2"; shift 2 ;;
        *) key="$1"; shift ;;
      esac
    done
    if [ -z "$sess" ]; then
      echo "missing -s session on send-key" >&2
      exit 3
    fi
    printf 'KEY %s %s\n' "$blk" "$key" >> "$LOG_FILE"
    st=$(cat "$STATE_FILE")
    if [ "$key" = "enter" ] && [ "$st" = "pending-exit" ]; then
      printf 'exited' > "$STATE_FILE"
    elif [ "$key" = "enter" ] && [ "$st" = "pending-resume" ]; then
      printf 'resumed' > "$STATE_FILE"
    fi
    ;;
esac
`
		rexBin := filepath.Join(dir, "rex")
		if err := os.WriteFile(rexBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		r := NewRex(rexBin, func(k string) string {
			if k == "REX_BLOCK" {
				return "block:01a25828-self"
			}
			return ""
		})

		opts := fastOpts()
		opts.Session = "e2e-demo"
		rep, err := ReloadAll(context.Background(), r, opts)
		if err != nil {
			t.Fatalf("ReloadAll(rex): %v", err)
		}
		if rep.Summary.Reloaded != 1 || rep.Summary.Skipped != 1 || rep.Summary.Failed != 0 {
			t.Fatalf("unexpected rex report: %+v", rep)
		}
		logBytes, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		logStr := string(logBytes)
		if !strings.Contains(logStr, "SEND block:01a25828-0001 /exit") ||
			!strings.Contains(logStr, "SEND block:01a25828-0001 agy --conversation="+sampleValidUUID) ||
			!strings.Contains(logStr, "SEND block:01a25828-0001 "+DefaultContinuationPrompt) {
			t.Fatalf("unexpected rex event log:\n%s", logStr)
		}
	})

	t.Run("fake_tmux_cli", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "state")
		logFile := filepath.Join(dir, "events.log")
		if err := os.WriteFile(stateFile, []byte("idle"), 0o600); err != nil {
			t.Fatal(err)
		}

		script := `#!/bin/sh
STATE_FILE="` + stateFile + `"
LOG_FILE="` + logFile + `"
cmd="$1"
shift
case "$cmd" in
  list-panes)
    printf 'main\t0\t0\t%%1\tagy\t/tmp/repo\tagy\n'
    printf 'main\t0\t1\t%%2\tzsh\t/tmp/repo\tzsh\n'
    ;;
  capture-pane)
    pane=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-t" ]; then pane="$2"; shift 2; else shift; fi
    done
    if [ "$pane" = "%2" ]; then
      printf 'user@host /tmp\n$ \n'
      exit 0
    fi
    st=$(cat "$STATE_FILE")
    case "$st" in
      idle)
        printf '⚠ You have exhausted your capacity on this model.\n────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n'
        ;;
      exited)
        printf '────────────────────────────────────\nResume with -c:\nagy --conversation=` + sampleSecondUUID + `\n\nuser@host /tmp\n$ \n'
        ;;
      resumed)
        printf '────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n'
        ;;
    esac
    ;;
  send-keys)
    pane=""
    literal=0
    val=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -t) pane="$2"; shift 2 ;;
        -l) literal=1; shift ;;
        --) shift; val="$1"; shift ;;
        *) val="$1"; shift ;;
      esac
    done
    printf 'TMUX %s literal=%d %s\n' "$pane" "$literal" "$val" >> "$LOG_FILE"
    if [ "$val" = "/exit" ]; then
      printf 'pending-exit' > "$STATE_FILE"
    elif [ "$val" = "agy --conversation=` + sampleSecondUUID + `" ]; then
      printf 'pending-resume' > "$STATE_FILE"
    elif [ "$val" = "Enter" ]; then
      st=$(cat "$STATE_FILE")
      if [ "$st" = "pending-exit" ]; then printf 'exited' > "$STATE_FILE"; fi
      if [ "$st" = "pending-resume" ]; then printf 'resumed' > "$STATE_FILE"; fi
    fi
    ;;
esac
`
		tmuxBin := filepath.Join(dir, "tmux")
		if err := os.WriteFile(tmuxBin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		tm := NewTmux(tmuxBin, func(k string) string {
			if k == "TMUX_PANE" {
				return "%2"
			}
			return ""
		})

		opts := fastOpts()
		opts.Session = "main"
		rep, err := ReloadAll(context.Background(), tm, opts)
		if err != nil {
			t.Fatalf("ReloadAll(tmux): %v", err)
		}
		if rep.Summary.Reloaded != 1 || rep.Summary.Skipped != 1 || rep.Summary.Failed != 0 {
			t.Fatalf("unexpected tmux report: %+v", rep)
		}
		logBytes, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		logStr := string(logBytes)
		if !strings.Contains(logStr, "TMUX %1 literal=1 /exit") ||
			!strings.Contains(logStr, "TMUX %1 literal=1 agy --conversation="+sampleSecondUUID) ||
			!strings.Contains(logStr, "TMUX %1 literal=1 "+DefaultContinuationPrompt) {
			t.Fatalf("unexpected tmux event log:\n%s", logStr)
		}
	})
}

func TestOpenAutoDetection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake scripts are Unix-only")
	}
	dir := t.TempDir()
	fakeBin := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "rex"), []byte(fakeBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tmux"), []byte(fakeBin), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	m, err := Open(context.Background(), "auto", func(k string) string {
		if k == "REX_BLOCK" {
			return "block:123"
		}
		return ""
	})
	if err != nil || m.Name() != "rex" {
		t.Fatalf("expected rex from REX_BLOCK, got (%v, %v)", m, err)
	}

	m, err = Open(context.Background(), "auto", func(k string) string {
		if k == "TMUX_PANE" {
			return "%1"
		}
		return ""
	})
	if err != nil || m.Name() != "tmux" {
		t.Fatalf("expected tmux from TMUX_PANE, got (%v, %v)", m, err)
	}

	if _, err := Open(context.Background(), "screen", nil); err == nil {
		t.Fatalf("expected error for unsupported mux kind")
	}
}

func TestBuildRelaunchCommandFlagPreservation(t *testing.T) {
	orig := []string{
		"agy",
		"--dangerously-skip-permissions",
		"--model", "gemini-4-neon",
		"--mode=auto",
		"--effort", "high",
		"--add-dir", "/path with space",
		"--settings", `{"foo":"it's bar"}`,
		"-c",
		"--continue",
		"-r", "old-id-1",
		"--resume=old-id-2",
		"--conversation", "old-id-3",
		"--conversation=old-id-4",
		"-i", "initial interactive prompt",
		"--prompt-interactive=another prompt",
		"-p", "print prompt",
		"--prompt", "alias prompt",
	}

	got, preserved, err := BuildRelaunchCommand(orig, sampleValidUUID)
	if err != nil {
		t.Fatalf("BuildRelaunchCommand: %v", err)
	}
	want := "agy --dangerously-skip-permissions --model gemini-4-neon --mode=auto --effort high --add-dir '/path with space' --settings '{\"foo\":\"it'\\''s bar\"}' --conversation=" + sampleValidUUID
	if got != want {
		t.Fatalf("got:\n  %s\nwant:\n  %s", got, want)
	}
	if len(preserved) != 10 {
		t.Fatalf("preserved len = %d (%v), want 10", len(preserved), preserved)
	}

	if _, _, err := BuildRelaunchCommand(orig, "not-a-uuid; id"); err == nil {
		t.Fatalf("expected error for non-UUID conversation ID")
	}

	preview, prevFlags := PreviewRelaunchCommand(orig)
	if !strings.Contains(preview, "--dangerously-skip-permissions") || !strings.Contains(preview, "'/path with space'") || !strings.HasSuffix(preview, "--conversation=<conversation-id>") {
		t.Fatalf("unexpected preview: %q", preview)
	}
	if len(prevFlags) != 10 {
		t.Fatalf("preview preserved flags len = %d, want 10", len(prevFlags))
	}
}

func TestReloadPanePreservesFlagsAndHandlesQuotaStalled(t *testing.T) {
	quotaStalledScreen := `
────────────────────────────────────────────────────────────
> Continue building
Error: Quota exceeded for Gemini Models (RESOURCE_EXHAUSTED). Retrying in 45s...
⡿  Retrying...
────────────────────────────────────────────────────────────────────────────────
>
────────────────────────────────────────────────────────────────────────────────
esc to cancel                                               Gemini 4 Neon · high
`
	pane := Pane{ID: "block:q1", Session: "fleet", Label: "shell"}
	an := ClassifyPane(pane, quotaStalledScreen)
	if an.State != StateStalled || !an.ModalOpen {
		t.Fatalf("expected quota-stalled pane to classify as StateStalled with modalOpen=true, got %+v", an)
	}

	exitedScreen := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {quotaStalledScreen}})
	stage := 0
	fm.onKey = func(paneID string, key Key) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		switch {
		case stage == 0 && key == KeyEscape:
			stage = 1
			fm.screens[paneID] = []string{sampleIdleScreen}
			fm.capIdx[paneID] = 0
		case stage == 1 && key == KeyEnter:
			stage = 2
			fm.screens[paneID] = []string{exitedScreen}
			fm.capIdx[paneID] = 0
		case stage == 2 && key == KeyEnter:
			stage = 3
			fm.screens[paneID] = []string{sampleIdleScreen}
			fm.capIdx[paneID] = 0
		}
	}

	opts := fastOpts()
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"agy", "--dangerously-skip-permissions", "--add-dir", "/tmp/my dir", "-c"}, nil
	}

	// First check dry-run exposes preserved flags & preview command.
	dryOpts := opts
	dryOpts.DryRun = true
	dryRes := ReloadPane(context.Background(), fm, pane, dryOpts)
	if dryRes.Status != StatusWouldReload {
		t.Fatalf("dry-run status = %q, want would_reload", dryRes.Status)
	}
	if !strings.Contains(dryRes.RelaunchCommand, "--dangerously-skip-permissions") || !strings.Contains(dryRes.RelaunchCommand, "'/tmp/my dir'") {
		t.Fatalf("dry-run relaunch command missing preserved flags: %q", dryRes.RelaunchCommand)
	}

	// Now run live reload without --force (quota-stalled must be reloadable by default).
	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusReloaded {
		t.Fatalf("Status = %q, err=%q, reason=%q", res.Status, res.Error, res.Reason)
	}
	wantCmd := "agy --dangerously-skip-permissions --add-dir '/tmp/my dir' --conversation=" + sampleValidUUID
	if res.RelaunchCommand != wantCmd {
		t.Fatalf("RelaunchCommand = %q, want %q", res.RelaunchCommand, wantCmd)
	}
	foundRelaunch := false
	for _, ev := range fm.EventsFor(pane.ID) {
		if ev.kind == "text" && ev.value == wantCmd {
			foundRelaunch = true
		}
	}
	if !foundRelaunch {
		t.Fatalf("expected relaunch command %q to be sent, got events %+v", wantCmd, fm.EventsFor(pane.ID))
	}
}

func TestP1RegressionGuards(t *testing.T) {
	t.Run("tmux_exact_id_and_dedupe", func(t *testing.T) {
		panes := []Pane{
			{ID: "%1", Session: "s1"},
			{ID: "%1", Session: "s2"}, // linked window duplicate
			{ID: "%10", Session: "s1"},
		}
		fm := newFakeMux("tmux", panes, map[string][]string{
			"%1":  {sampleIdleScreen},
			"%10": {sampleIdleScreen},
		})
		opts := fastOpts()
		opts.DryRun = true
		opts.PaneIDs = []string{"%1"}
		rep, err := ReloadAll(context.Background(), fm, opts)
		if err != nil {
			t.Fatalf("ReloadAll: %v", err)
		}
		if rep.Summary.TotalPanes != 1 || rep.Results[0].PaneID != "%1" {
			t.Fatalf("expected only exact deduped %%1, got %+v", rep)
		}
	})

	t.Run("double_dash_tail_dropped_and_backslash_quoting", func(t *testing.T) {
		orig := []string{"agy", "--add-dir", `dir with space\`, "--", "extra"}
		got, _, err := BuildRelaunchCommand(orig, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand: %v", err)
		}
		if strings.Contains(got, " -- ") || strings.Contains(got, "extra") {
			t.Fatalf("expected -- tail to be dropped (agy rejects positional args), got %q", got)
		}
		if !strings.HasSuffix(got, "--conversation="+sampleValidUUID) {
			t.Fatalf("expected --conversation suffix, got %q", got)
		}
		if !strings.Contains(got, `'dir with space'\\''`) {
			t.Fatalf("expected POSIX+fish-safe backslash quoting, got %q", got)
		}
	})

	t.Run("timeout_budget_honored", func(t *testing.T) {
		opts := (ReloadOptions{Timeout: 500 * time.Millisecond}).normalized()
		if opts.ExitTimeout+opts.ResumeTimeout > 500*time.Millisecond {
			t.Fatalf("normalized timeouts exceeded Timeout: exit=%s resume=%s", opts.ExitTimeout, opts.ResumeTimeout)
		}
	})

	t.Run("antigravity_caskroom_basename_normalized_to_agy", func(t *testing.T) {
		orig := []string{
			"/home/linuxbrew/.linuxbrew/Caskroom/antigravity-cli/1.5.22,5241614164164608/antigravity",
			"--dangerously-skip-permissions",
			"--model", "gemini-4-neon-high",
			"-c",
		}
		if !IsInteractiveAgyArgv(orig) {
			t.Fatalf("expected antigravity Caskroom argv to be recognized as interactive agy")
		}
		got, flags, err := BuildRelaunchCommand(orig, sampleValidUUID)
		if err != nil {
			t.Fatalf("BuildRelaunchCommand: %v", err)
		}
		want := "agy --dangerously-skip-permissions --model gemini-4-neon-high --conversation=" + sampleValidUUID
		if got != want {
			t.Fatalf("relaunch = %q, want %q", got, want)
		}
		if len(flags) != 3 || flags[0] != "--dangerously-skip-permissions" {
			t.Fatalf("unexpected preserved flags: %+v", flags)
		}
	})

	t.Run("capacity_exhausted_agy_pane_is_reloadable", func(t *testing.T) {
		capText := strings.Join([]string{
			"⚠ You have exhausted your capacity on this model. Your quota will reset after 1h58m30s.",
			"────────────────────────────────────────",
			"> ",
			"────────────────────────────────────────",
			"Gemini 4 Neon · High   ? for shortcuts",
		}, "\n")
		a := ClassifyPane(Pane{ID: "%1"}, capText)
		if a.State != StateStalled || !strings.Contains(a.Reason, "quota-stalled") {
			t.Fatalf("expected quota-stalled state, got %+v", a)
		}
	})
}

func TestDefaultContinuationPromptIncludesQuotaNote(t *testing.T) {
	want := "this session was restarted, please continue where you left off, and if you hit quota limits those have likely gone back up now"
	if DefaultContinuationPrompt != want {
		t.Fatalf("DefaultContinuationPrompt = %q, want %q", DefaultContinuationPrompt, want)
	}
	if got := sanitizePrompt(DefaultContinuationPrompt); got != want {
		t.Fatalf("sanitizePrompt(DefaultContinuationPrompt) = %q, want %q", got, want)
	}
}

func TestIdlePaneLeftAloneByDefaultAndNotMisclassifiedByProse(t *testing.T) {
	idleProse := strings.Join([]string{
		"Antigravity CLI 1.5.26",
		"I added HTTP 429 rate limit handling and usage limit docs to the README.",
		"────────────────────────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────────────────────────",
		"? for shortcuts                                             Gemini 4 Neon · high",
	}, "\n")
	pane := Pane{ID: "block:idle-prose", Session: "work"}
	an := ClassifyPane(pane, idleProse)
	if an.State != StateIdle || an.ScreenState != StateIdle {
		t.Fatalf("idle pane with rate/usage limit prose must classify as StateIdle, got %+v", an)
	}

	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {idleProse}})
	res := ReloadPane(context.Background(), fm, pane, fastOpts())
	if res.Status != StatusSkipped || res.State != StateIdle {
		t.Fatalf("idle pane must be skipped by default, got %+v", res)
	}
	if len(fm.EventsFor(pane.ID)) != 0 {
		t.Fatalf("idle pane must receive zero terminal events by default, got %+v", fm.EventsFor(pane.ID))
	}
}

func TestIdlePaneNonQuotaLimitOutputNotMisclassifiedAndNewQuotaBannersDetected(t *testing.T) {
	nonQuotaCases := []struct {
		name string
		line string
	}{
		{"memory_limit_exceeded", "Error: Memory limit exceeded while compiling package"},
		{"recursion_limit_reached", "RecursionError: maximum recursion limit reached"},
		{"rate_limited_prose", "The upstream endpoint is rate limited when burst > 100 req/s."},
	}
	for _, tc := range nonQuotaCases {
		t.Run("idle_"+tc.name, func(t *testing.T) {
			capText := strings.Join([]string{
				"Antigravity CLI 1.5.26",
				tc.line,
				"────────────────────────────────────────────────────────────────────────────────",
				">",
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                             Gemini 4 Neon · high",
			}, "\n")
			pane := Pane{ID: "block:" + tc.name, Session: "work"}
			an := ClassifyPane(pane, capText)
			if an.State != StateIdle || an.ScreenState != StateIdle {
				t.Fatalf("%s must classify as StateIdle, got %+v", tc.name, an)
			}
			fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {capText}})
			res := ReloadPane(context.Background(), fm, pane, fastOpts())
			if res.Status != StatusSkipped || res.State != StateIdle || len(fm.EventsFor(pane.ID)) != 0 {
				t.Fatalf("%s must be skipped with zero events, got res=%+v events=%v", tc.name, res, fm.EventsFor(pane.ID))
			}
		})
	}

	stalledCases := []struct {
		name string
		line string
	}{
		{"individual_quota_reached", "⚠ Individual quota reached for this model. Try again later."},
		{"daily_gemini_quota", "⚠ You have reached your daily Gemini quota limit."},
		{"weekly_limit_exceeded", "⚠ Weekly limit exceeded. Resets in 2d 4h."},
	}
	for _, tc := range stalledCases {
		t.Run("stalled_"+tc.name, func(t *testing.T) {
			capText := strings.Join([]string{
				"Antigravity CLI 1.5.26",
				tc.line,
				"────────────────────────────────────────────────────────────────────────────────",
				">",
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                             Gemini 4 Neon · high",
			}, "\n")
			an := ClassifyPane(Pane{ID: "block:" + tc.name}, capText)
			if an.State != StateStalled || an.ScreenState != StateStalled {
				t.Fatalf("%s must classify as StateStalled, got %+v", tc.name, an)
			}
		})
	}
}

func TestIncludeIdlePaneIDsScopesIdleReloadStrictly(t *testing.T) {
	p1 := Pane{ID: "block:idle-allowed", Session: "work"}
	p2 := Pane{ID: "block:idle-other", Session: "work"}
	fm := newFakeMux("rex", []Pane{p1, p2}, map[string][]string{
		p1.ID: {sampleIdleScreen},
		p2.ID: {sampleIdleScreen},
	})
	opts := fastOpts()
	opts.DryRun = true
	opts.IncludeIdlePaneIDs = map[string]bool{p1.ID: true}
	rep, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll: %v", err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 results, got %+v", rep.Results)
	}
	if rep.Results[0].Status != StatusWouldReload || rep.Results[0].State != StateIdle {
		t.Fatalf("expected p1 would_reload via IncludeIdlePaneIDs, got %+v", rep.Results[0])
	}
	if rep.Results[1].Status != StatusSkipped || rep.Results[1].State != StateIdle {
		t.Fatalf("expected p2 skipped as idle, got %+v", rep.Results[1])
	}
}

func TestExtractAgyInputDraftModePlaceholders(t *testing.T) {
	placeholders := []struct {
		name  string
		lines []string
	}{
		{
			name:  "auto_mode",
			lines: []string{"> Auto mode: edits & safe commands auto-approved (shift+tab to cycle)"},
		},
		{
			name:  "accept_edits_mode",
			lines: []string{"> Accept-edits mode: file edits auto-approved (shift+tab to cycle)"},
		},
		{
			name:  "plan_mode",
			lines: []string{"> Plan mode: research & plan only (shift+tab to cycle)"},
		},
		{
			name:  "best_of_n_mode",
			lines: []string{"> Best-of-N mode: parallel arms, /model to pick models (shift+tab to cycle)"},
		},
		{
			name:  "future_mode_hint",
			lines: []string{"> Review mode: confirm before edits (shift+tab to cycle)"},
		},
		{
			name: "wrapped_narrow_pane",
			lines: []string{
				"> Auto mode: edits & safe commands",
				"  auto-approved (shift+tab to cycle)",
			},
		},
		{
			name:  "truncated_narrow_pane_ellipsis",
			lines: []string{"> Auto mode: edits & safe commands auto-approved (shift+t…"},
		},
		{
			name:  "truncated_narrow_pane_clipped",
			lines: []string{"> Best-of-N mode: parallel arms, /model to pick"},
		},
	}

	for _, tc := range placeholders {
		t.Run("placeholder_"+tc.name, func(t *testing.T) {
			screen := strings.Join(append(append([]string{
				"Antigravity CLI 1.5.25",
				"⚠ You have exhausted your capacity on this model. Your quota will reset after 1h.",
				"────────────────────────────────────────────────────────────────────────────────",
			}, tc.lines...),
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                             Gemini 4 Neon · high",
			), "\n")
			if draft, ok := extractAgyInputDraft(screen); ok {
				t.Fatalf("expected %s to be ignored as placeholder, got draft=%q", tc.name, draft)
			}
			// Verify non-force reload proceeds past draft check.
			pane := Pane{ID: "block:" + tc.name, Session: "work"}
			exited := "Resume with -c or:\nagy --conversation=" + sampleValidUUID + "\n> $\n"
			fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
			fm.onText = func(id, text string) {
				fm.mu.Lock()
				defer fm.mu.Unlock()
				if text == "/exit" {
					fm.screens[id] = []string{exited}
					fm.capIdx[id] = 0
				} else if strings.HasPrefix(text, "agy ") {
					fm.screens[id] = []string{sampleIdleScreen}
					fm.capIdx[id] = 0
				}
			}
			opts := fastOpts()
			opts.Force = false
			res := ReloadPane(context.Background(), fm, pane, opts)
			if res.Status != StatusReloaded {
				t.Fatalf("expected non-force reload to succeed for %s placeholder, got %+v", tc.name, res)
			}
		})
	}

	realDrafts := []struct {
		name  string
		lines []string
	}{
		{
			name:  "plain_draft",
			lines: []string{"> fix the failing test"},
		},
		{
			name:  "mentions_auto_mode",
			lines: []string{"> Auto mode is broken, please fix it"},
		},
		{
			name:  "extra_text_after_placeholder_prefix",
			lines: []string{"> Auto mode: edits & safe commands auto-approved is broken"},
		},
		{
			name:  "user_prompt_ending_with_shift_tab_hint",
			lines: []string{"> please fix auto mode: edits (shift+tab to cycle)"},
		},
		{
			name: "multiline_draft_starting_with_placeholder_prefix",
			lines: []string{
				"> Plan mode: research & plan only",
				"  actually fix the bug instead",
			},
		},
	}

	for _, tc := range realDrafts {
		t.Run("real_draft_"+tc.name, func(t *testing.T) {
			screen := strings.Join(append(append([]string{
				"Antigravity CLI 1.5.25",
				"⚠ You have exhausted your capacity on this model. Your quota will reset after 1h.",
				"────────────────────────────────────────────────────────────────────────────────",
			}, tc.lines...),
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                             Gemini 4 Neon · high",
			), "\n")
			if _, ok := extractAgyInputDraft(screen); !ok {
				t.Fatalf("expected real draft %s to be detected", tc.name)
			}
			pane := Pane{ID: "block:" + tc.name, Session: "work"}
			fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
			opts := fastOpts()
			opts.Force = false
			res := ReloadPane(context.Background(), fm, pane, opts)
			if res.Status != StatusSkipped || !strings.Contains(res.Reason, "unsent draft") {
				t.Fatalf("expected non-force reload to skip real draft %s, got %+v", tc.name, res)
			}
		})
	}
}

func TestClassifyPaneDrawerSurveySubagentsAndTurnBoundaries(t *testing.T) {
	t.Run("stalled_with_swarm_and_task_drawer_below_input_box", func(t *testing.T) {
		screen := strings.Join([]string{
			"────────────────────────────────────────────────────────────",
			"> make CI faster when waves of PRs merge",
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h9m36s.",
			"Error ID: 12345678-1234-1234-1234-123456789abc-11407",
			"────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────",
			"  ● Swarm(CI Pipeline Swarm) · 2 running · 14 pending",
			"  ● [21:36:09] while true; sleep 30; done running",
			"────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high · 1 task(s) · /tasks",
		}, "\n")
		an := ClassifyPane(Pane{ID: "block:drawer-stalled"}, screen)
		if an.State != StateStalled || an.ScreenState != StateStalled {
			t.Fatalf("expected StateStalled with drawer below input box, got %+v", an)
		}
		if an.ModalOpen {
			t.Fatalf("expected ModalOpen=false without survey/modal, got %+v", an)
		}
		if draft, ok := extractAgyInputDraft(screen); ok {
			t.Fatalf("expected empty input box with drawer, got draft=%q", draft)
		}
	})

	t.Run("stalled_with_repeated_quota_and_cli_feedback_survey_reloads", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h14m3s.",
			"Error ID: 11111111-2222-3333-4444-555555555555-6596",
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h11m57s.",
			"Error ID: 11111111-2222-3333-4444-555555555555-6608",
			" How's the CLI experience so far? Help us improve:",
			" [1] Good  [2] Fine  [3] Bad  [0] Skip",
			"────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		pane := Pane{ID: "block:survey-stalled", Session: "work"}
		an := ClassifyPane(pane, screen)
		if an.State != StateStalled || an.ScreenState != StateStalled || !an.SurveyOpen || an.ModalOpen {
			t.Fatalf("expected StateStalled + SurveyOpen=true + ModalOpen=false for feedback survey, got %+v", an)
		}

		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
		stage := 0
		fm.onKey = func(id string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			switch {
			case stage == 0 && key == KeyEscape:
				stage = 1
				fm.screens[id] = []string{sampleStalledScreen}
				fm.capIdx[id] = 0
			case stage == 1 && key == KeyEnter:
				stage = 2
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			case stage == 2 && key == KeyEnter:
				stage = 3
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusReloaded {
			t.Fatalf("expected stalled pane with feedback survey to reload cleanly, got %+v", res)
		}
		evs := fm.EventsFor(pane.ID)
		if len(evs) == 0 || evs[0].kind != "key" || evs[0].value != string(KeyEscape) {
			t.Fatalf("expected Escape to dismiss survey before /exit, got events %+v", evs)
		}
	})

	t.Run("narrow_wrapped_quota_warning_with_drawer", func(t *testing.T) {
		screen := strings.Join([]string{
			"────────────────────────────────────────",
			"> continue work",
			"⚠ Individual quota",
			"reached. Please upgrade your limits.",
			"Error ID: 11111111-2222-3333-4444-555555555555-1",
			"────────────────────────────────────────",
			">",
			"────────────────────────────────────────",
			"  ● [10:00:00] watch build running",
			"────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon",
			"· high · 1 task(s)",
		}, "\n")
		an := ClassifyPane(Pane{ID: "block:narrow-stalled"}, screen)
		if an.State != StateStalled {
			t.Fatalf("expected wrapped quota warning with drawer to classify as StateStalled, got %+v", an)
		}
	})

	t.Run("recovered_turn_after_prior_quota_error_is_not_stalled", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 1h11m57s.",
			"Error ID: 11111111-2222-3333-4444-555555555555-6608",
			"────────────────────────────────────────────────────────────",
			"> this session was restarted, please continue where you left off",
			"All checks passed and PR is ready for review.",
			"────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────",
			"  ● Swarm(Refactor) · Done",
			"────────────────────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		an := ClassifyPane(Pane{ID: "block:recovered-idle"}, screen)
		if an.State != StateIdle || an.ScreenState != StateIdle {
			t.Fatalf("recovered pane with finished swarm must classify as StateIdle, got %+v", an)
		}
	})

	t.Run("draft_mentioning_quota_exceeded_with_drawer_is_idle_and_protected", func(t *testing.T) {
		screen := strings.Join([]string{
			"Antigravity CLI 1.5.26",
			"Build completed cleanly.",
			"────────────────────────────────────────────────────────────",
			"> why did I see quota exceeded earlier?",
			"────────────────────────────────────────────────────────────",
			"  ● Swarm(Refactor) · Done",
			"  ● [10:00:00] server running",
			"────────────────────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high · 1 task(s) · /tasks",
		}, "\n")
		an := ClassifyPane(Pane{ID: "block:draft-quota"}, screen)
		if an.State != StateIdle {
			t.Fatalf("draft text inside input box must not trigger StateStalled, got %+v", an)
		}
		draft, ok := extractAgyInputDraft(screen)
		if !ok || !strings.Contains(draft, "quota exceeded") {
			t.Fatalf("expected draft extracted despite drawer, got (%q, %v)", draft, ok)
		}
	})

	t.Run("dollar_env_var_draft_protected_above_quota_banner", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits.",
			"────────────────────────────────────────────────────────────",
			"> $HOME/bin/deploy --dry-run",
			"────────────────────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		draft, ok := extractAgyInputDraft(screen)
		if !ok || draft != "$HOME/bin/deploy --dry-run" {
			t.Fatalf("expected $HOME draft to be detected, got (%q, %v)", draft, ok)
		}
		pane := Pane{ID: "block:env-draft", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusSkipped || !strings.Contains(res.Reason, "unsent draft") || len(fm.EventsFor(pane.ID)) != 0 {
			t.Fatalf("expected $HOME draft skipped with zero events, got res=%+v events=%v", res, fm.EventsFor(pane.ID))
		}
	})

	t.Run("active_background_subagents_classify_as_busy_and_force_reloads_cleanly", func(t *testing.T) {
		screen := strings.Join([]string{
			"Antigravity CLI 1.5.26",
			"Launched 3 parallel research subagents.",
			"────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────",
			"  ● Agent(research: Check Build) · running",
			"  ● Agent(self: Run Suite) · running",
			"  ● Agent(research: Check Docs) · running",
			"────────────────────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high · 3 subagent(s) · /tasks",
		}, "\n")
		pane := Pane{ID: "block:subagents", Session: "work"}
		an := ClassifyPane(pane, screen)
		if an.State != StateBusy || an.ScreenState != StateBusy || !an.BackgroundBusy {
			t.Fatalf("expected active background subagents to classify as StateBusy with BackgroundBusy=true, got %+v", an)
		}

		// Even with IncludeIdle=true (without Force), active subagents must be skipped!
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
		idleOpts := fastOpts()
		idleOpts.IncludeIdle = true
		resIdle := ReloadPane(context.Background(), fm, pane, idleOpts)
		if resIdle.Status != StatusSkipped || resIdle.State != StateBusy || len(fm.EventsFor(pane.ID)) != 0 {
			t.Fatalf("active subagents must be skipped without --force even when IncludeIdle=true, got %+v events=%v", resIdle, fm.EventsFor(pane.ID))
		}

		// With Force=true, BackgroundBusy proceeds straight to /exit without stalling in interruptBusyPane.
		exited := "────────────────────────────────────────\nagy --conversation=" + sampleValidUUID + "\n> $\n"
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		forceOpts := fastOpts()
		forceOpts.Force = true
		resForce := ReloadPane(context.Background(), fm, pane, forceOpts)
		if resForce.Status != StatusReloaded {
			t.Fatalf("expected --force reload on BackgroundBusy pane to succeed directly, got %+v", resForce)
		}
	})

	t.Run("narrow_40col_wrapped_quota_error_id_and_survey", func(t *testing.T) {
		screen := strings.Join([]string{
			"────────────────────────────────────────",
			"> continue work",
			"⚠ Individual quota reached. Please",
			"upgrade your subscription to increase",
			"your limits. Resets in 1h11m57s.",
			"Error ID: 11111111-2222-3333-4444-",
			"555555555555-6608",
			" How's the CLI experience so far?",
			" [1] Good  [2] Fine",
			" [3] Bad   [0] Skip",
			"────────────────────────────────────────",
			">",
			"────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		an := ClassifyPane(Pane{ID: "block:narrow-40"}, screen)
		if an.State != StateStalled || !an.SurveyOpen || an.ModalOpen {
			t.Fatalf("expected StateStalled + SurveyOpen=true on 40-col wrapped screen, got %+v", an)
		}
	})

	t.Run("draft_mentioning_subagents_and_done_agent_are_idle", func(t *testing.T) {
		draftScreen := strings.Join([]string{
			"Antigravity CLI 1.5.26",
			"Done with edits.",
			"────────────────────────────────────────────",
			"> spawn 2 subagents to check logs",
			"────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		anDraft := ClassifyPane(Pane{ID: "block:subagent-draft"}, draftScreen)
		if anDraft.State != StateIdle || anDraft.BackgroundBusy {
			t.Fatalf("expected draft mentioning '2 subagents' to stay StateIdle, got %+v", anDraft)
		}

		doneAgentScreen := strings.Join([]string{
			"Antigravity CLI 1.5.26",
			"All done.",
			"────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────",
			"  ● Agent(explore) · Done",
			"────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		anDone := ClassifyPane(Pane{ID: "block:done-agent"}, doneAgentScreen)
		if anDone.State != StateIdle || anDone.BackgroundBusy {
			t.Fatalf("expected finished Agent drawer row to classify as StateIdle, got %+v", anDone)
		}
	})

	t.Run("survey_remaining_in_scrollback_sends_single_escape_only", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ Individual quota reached. Resets in 1h.",
			"Error ID: 11111111-2222-3333-4444-555555555555-1",
			" How's the CLI experience so far? Help us improve:",
			" [1] Good  [2] Fine  [3] Bad  [0] Skip",
			"────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────",
			"? for shortcuts   Gemini 4 Neon · high",
		}, "\n")
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		pane := Pane{ID: "block:survey-scrollback", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
		// Simulate survey text remaining visible after the first Escape; /exit still exits cleanly.
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusReloaded {
			t.Fatalf("expected reload success, got %+v", res)
		}
		escCount := 0
		for _, ev := range fm.EventsFor(pane.ID) {
			if ev.kind == "key" && ev.value == string(KeyEscape) {
				escCount++
			}
		}
		if escCount != 1 {
			t.Fatalf("expected exactly 1 Escape for lingering feedback survey, got %d (%+v)", escCount, fm.EventsFor(pane.ID))
		}
	})

	t.Run("stalled_task_drawer_containing_esc_or_navigate_substrings_is_not_modal", func(t *testing.T) {
		screens := map[string]string{
			"path_with_esc_substring": strings.Join([]string{
				"────────────────────────────────────────────────────────────",
				"> continue",
				"⚠ Individual quota reached. Please upgrade your subscription to increase your limits.",
				"Resets in 97h47m16s.",
				"Error ID: 11111111-2222-3333-4444-555555555555-885",
				"────────────────────────────────────────────────────────────────────────────────",
				">",
				"────────────────────────────────────────────────────────────────────────────────",
				"  ● [15:28:19] python3 /home/describe/monorepo/scripts/scorecard.py running",
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                 Gemini 4 Neon · high · 1 task(s) · /tasks",
			}, "\n"),
			"task_mentioning_navigate_and_esc_close": strings.Join([]string{
				"────────────────────────────────────────────────────────────",
				"> continue",
				"⚠ Individual quota reached. Please upgrade your subscription to increase your limits.",
				"Error ID: 11111111-2222-3333-4444-555555555555-886",
				"────────────────────────────────────────────────────────────────────────────────",
				">",
				"────────────────────────────────────────────────────────────────────────────────",
				"  ● [15:28:19] python3 navigate.py --hint 'esc close esc to dismiss' running",
				"────────────────────────────────────────────────────────────────────────────────",
				"? for shortcuts                                 Gemini 4 Neon · high · 1 task(s) · /tasks",
			}, "\n"),
		}
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		for name, screen := range screens {
			t.Run(name, func(t *testing.T) {
				pane := Pane{ID: "block:" + name, Session: "work"}
				an := ClassifyPane(pane, screen)
				if an.State != StateStalled || an.ScreenState != StateStalled || an.ModalOpen || an.SurveyOpen {
					t.Fatalf("expected StateStalled with ModalOpen=false and SurveyOpen=false, got %+v", an)
				}
				fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screen}})
				fm.onText = func(id, text string) {
					fm.mu.Lock()
					defer fm.mu.Unlock()
					if text == "/exit" {
						fm.screens[id] = []string{exited}
						fm.capIdx[id] = 0
					} else if strings.HasPrefix(text, "agy ") {
						fm.screens[id] = []string{sampleIdleScreen}
						fm.capIdx[id] = 0
					}
				}
				res := ReloadPane(context.Background(), fm, pane, fastOpts())
				if res.Status != StatusReloaded {
					t.Fatalf("expected reload success, got %+v", res)
				}
				for _, ev := range fm.EventsFor(pane.ID) {
					if ev.kind == "key" && ev.value == string(KeyEscape) {
						t.Fatalf("expected zero Escape keys on normal task-drawer stalled pane, got %+v", fm.EventsFor(pane.ID))
					}
				}
			})
		}
	})

	t.Run("stalled_with_rewind_modal_detects_modal_and_dismisses_with_escape", func(t *testing.T) {
		rewindModalScreen := strings.Join([]string{
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits.",
			"Error ID: 11111111-2222-3333-4444-555555555555-887",
			"────────────────────────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────────────────────────",
			"Rewind Conversation (chat only)",
			"> (current)",
			"Keyboard: ↑/↓ Navigate  enter Select  esc Cancel",
			"                                                            Gemini 4 Neon · high",
		}, "\n")
		pane := Pane{ID: "block:rewind-open", Session: "work"}
		an := ClassifyPane(pane, rewindModalScreen)
		if an.State != StateStalled || !an.ModalOpen {
			t.Fatalf("expected StateStalled + ModalOpen=true for Rewind Conversation modal, got %+v", an)
		}
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {rewindModalScreen}})
		stage := 0
		fm.onKey = func(id string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			switch {
			case stage == 0 && key == KeyEscape:
				stage = 1
				fm.screens[id] = []string{sampleStalledScreen}
				fm.capIdx[id] = 0
			case stage == 1 && key == KeyEnter:
				stage = 2
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			case stage == 2 && key == KeyEnter:
				stage = 3
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusReloaded {
			t.Fatalf("expected reload success after dismissing rewind modal, got %+v", res)
		}
		escCount := 0
		for _, ev := range fm.EventsFor(pane.ID) {
			if ev.kind == "key" && ev.value == string(KeyEscape) {
				escCount++
			}
		}
		if escCount != 1 {
			t.Fatalf("expected exactly 1 Escape to dismiss rewind modal, got %d (%+v)", escCount, fm.EventsFor(pane.ID))
		}
	})

	t.Run("unchanged_prompt_with_lingering_toast_never_sends_double_escape", func(t *testing.T) {
		lingeringToastStalled := strings.Join([]string{
			"⚠ Individual quota reached. Resets in 1h.",
			" ┃ Auto is now the default agent mode",
			" ┃ esc to dismiss",
			"────────────────────────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────────────────────────",
			"? for shortcuts                                             Gemini 4 Neon · high",
		}, "\n")
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		pane := Pane{ID: "block:lingering-toast", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {lingeringToastStalled}})
		// Screen stays unchanged after Escape #1; second Escape must be suppressed because
		// "? for shortcuts" is already active (avoiding agy's double-Escape Rewind modal).
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusReloaded {
			t.Fatalf("expected reload success, got %+v", res)
		}
		escCount := 0
		for _, ev := range fm.EventsFor(pane.ID) {
			if ev.kind == "key" && ev.value == string(KeyEscape) {
				escCount++
			}
		}
		if escCount != 1 {
			t.Fatalf("expected at most 1 Escape on unchanged active prompt, got %d (%+v)", escCount, fm.EventsFor(pane.ID))
		}
	})

	t.Run("blocking_modal_without_shortcuts_still_retries_second_escape", func(t *testing.T) {
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		pane := Pane{ID: "block:nested-modal", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleModalScreen}})
		escSeen := 0
		fm.onKey = func(id string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if key == KeyEscape {
				escSeen++
				if escSeen >= 2 {
					fm.screens[id] = []string{sampleIdleScreen}
					fm.capIdx[id] = 0
				}
			}
		}
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		opts := fastOpts()
		opts.IncludeIdle = true
		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected reload success after 2 Escapes on blocking modal, got %+v", res)
		}
		if escSeen != 2 {
			t.Fatalf("expected 2 Escapes for blocking modal without shortcuts, got %d", escSeen)
		}
	})

	t.Run("lingering_toast_with_ticking_task_timer_never_sends_double_escape", func(t *testing.T) {
		screenT0 := strings.Join([]string{
			"⚠ Individual quota reached. Resets in 1h.",
			" ┃ Auto is now the default agent mode",
			" ┃ esc to dismiss",
			"────────────────────────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────────────────────────",
			"  ● [15:28:19] python3 worker.py running",
			"────────────────────────────────────────────────────────────────────────────────",
			"? for shortcuts                                 Gemini 4 Neon · high · 1 task(s) · /tasks",
		}, "\n")
		screenT1 := strings.Replace(screenT0, "[15:28:19]", "[15:28:20]", 1)
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		pane := Pane{ID: "block:ticking-toast", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {screenT0, screenT1}})
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		res := ReloadPane(context.Background(), fm, pane, fastOpts())
		if res.Status != StatusReloaded {
			t.Fatalf("expected reload success, got %+v", res)
		}
		escCount := 0
		for _, ev := range fm.EventsFor(pane.ID) {
			if ev.kind == "key" && ev.value == string(KeyEscape) {
				escCount++
			}
		}
		if escCount != 1 {
			t.Fatalf("expected at most 1 Escape when prompt is active despite ticking drawer timer, got %d (%+v)", escCount, fm.EventsFor(pane.ID))
		}
	})

	t.Run("unrelated_tui_with_esc_cancel_or_navigate_is_not_agy", func(t *testing.T) {
		unrelated := map[string]string{
			"subhop_picker": strings.Join([]string{
				"subhop  All  Claude  Antigravity  (3 accounts)",
				"────────────────────────────────────────────────────────────────────────────────",
				"1. user@example.com",
				"────────────────────────────────────────────────────────────────────────────────",
				"↑/↓ move · Enter switch · r refresh · q/Esc cancel",
			}, "\n"),
			"generic_nav_tui": strings.Join([]string{
				"Select branch:",
				"  main",
				"  feat/demo",
				"↑/↓ Navigate · enter Select · esc Cancel",
			}, "\n"),
		}
		for name, screen := range unrelated {
			t.Run(name, func(t *testing.T) {
				an := ClassifyPane(Pane{ID: "block:" + name, Session: "work"}, screen)
				if an.State != StateOther || an.ScreenState != StateOther {
					t.Fatalf("expected unrelated TUI %q to classify as StateOther, got %+v", name, an)
				}
			})
		}
	})
}

func TestReloadAllExcludePaneIDs(t *testing.T) {
	panes := []Pane{
		{ID: "b1", Session: "work", Label: "stalled-1"},
		{ID: "b2", Session: "work", Label: "stalled-2"},
	}
	fm := newFakeMux("rex", panes, map[string][]string{
		"b1": {sampleStalledScreen},
		"b2": {sampleStalledScreen},
	})
	opts := fastOpts()
	opts.DryRun = true
	opts.ExcludePaneIDs = map[string]bool{"b1": true}
	rep, err := ReloadAll(context.Background(), fm, opts)
	if err != nil {
		t.Fatalf("ReloadAll: %v", err)
	}
	if rep.Summary.TotalPanes != 1 || rep.Summary.WouldReload != 1 || len(rep.Results) != 1 || rep.Results[0].PaneID != "b2" {
		t.Fatalf("expected b1 excluded and only b2 inspected, got %+v", rep)
	}
}

func TestAgyOnboardingTermsPromptClassificationAndReloadSafety(t *testing.T) {
	gcpTermsScreen := strings.Join([]string{
		"Terms of Service & Data Use",
		"",
		"Antigravity CLI does not collect any of your prompts, content, or model responses",
		"Terms and Privacy:",
		"  - Terms of Service: https://cloud.google.com/terms",
		"  - Privacy Notice (excluding product analytics data): https://cloud.google.com/terms/cloud-privacy-notice",
		"",
		"[Done]",
		"↑/↓ Navigate · enter Confirm",
	}, "\n")
	colorOnboardingScreen := strings.Join([]string{
		"Welcome to Antigravity CLI",
		"Choose your color scheme:",
		"  > dark",
		"    light",
		"Migration options:",
		"  [✓] Import extensions from Gemini CLI (0 found)",
		"[Next]",
	}, "\n")

	for name, screen := range map[string]string{
		"gcp_terms":        gcpTermsScreen,
		"color_onboarding": colorOnboardingScreen,
	} {
		t.Run(name, func(t *testing.T) {
			got := ClassifyPane(Pane{ID: "block:" + name, Session: "work"}, screen)
			want := PaneAnalysis{
				State:       StateOther,
				ScreenState: StateOther,
				Reason:      "agy onboarding/terms prompt",
			}
			if got != want {
				t.Fatalf("ClassifyPane(%s) = %+v, want %+v", name, got, want)
			}
		})
	}

	// Mentioning Terms of Service inside an active conversation with an input box MUST remain StateIdle.
	conversationMentioningToS := strings.Join([]string{
		"      ▄▀▀▄        Antigravity CLI 1.6.0",
		"Terms of Service & Data Use: https://cloud.google.com/terms",
		"────────────────────────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────────────────────────",
		"? for shortcuts                                             Gemini 4 Carbon · medium",
	}, "\n")
	gotConv := ClassifyPane(Pane{ID: "block:conv", Session: "work"}, conversationMentioningToS)
	if gotConv.ScreenState != StateIdle || gotConv.State != StateIdle {
		t.Fatalf("expected active conversation mentioning ToS to remain StateIdle, got %+v", gotConv)
	}

	// An exited conversation whose scrollback quoted ToS text MUST still classify as exited to shell.
	exitedAfterToSChat := strings.Join([]string{
		"Terms of Service & Data Use",
		"Terms and Privacy: https://cloud.google.com/terms",
		"[Done]",
		"Resume with -c:",
		"agy --conversation=" + sampleValidUUID,
		"user@host ~/repo",
		"> $",
	}, "\n")
	gotExited := ClassifyPane(Pane{ID: "block:exited-tos", Session: "work"}, exitedAfterToSChat)
	if gotExited.Reason != "agy exited to shell" {
		t.Fatalf("expected exited conversation mentioning ToS to classify as exited to shell, got %+v", gotExited)
	}

	// If relaunch lands on the Terms of Service prompt and stays there past ResumeTimeout,
	// ReloadPane must never resend the relaunch command into the TUI and must report the exact blocker.
	exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
	pane := Pane{ID: "block:tos-stall", Session: "work"}
	fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {sampleStalledScreen}})
	relaunchSent := 0
	fm.onText = func(id, text string) {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if text == "/exit" {
			fm.screens[id] = []string{exited}
			fm.capIdx[id] = 0
		} else if strings.HasPrefix(text, "agy ") {
			relaunchSent++
			fm.screens[id] = []string{gcpTermsScreen}
			fm.capIdx[id] = 0
		}
	}
	opts := fastOpts()
	opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
		return []string{"agy", "--dangerously-skip-permissions"}, nil
	}
	opts.ResumeTimeout = 40 * time.Millisecond
	opts.PollInterval = 5 * time.Millisecond
	opts.SettleDelay = 2 * time.Millisecond
	opts.SendDelay = 1 * time.Millisecond

	res := ReloadPane(context.Background(), fm, pane, opts)
	if res.Status != StatusFailed {
		t.Fatalf("expected StatusFailed when blocked on onboarding/terms prompt, got %+v", res)
	}
	wantErr := "timed out after 40ms waiting for resumed agy prompt (blocked on agy onboarding/terms prompt)"
	if res.Error != wantErr {
		t.Fatalf("res.Error = %q, want %q", res.Error, wantErr)
	}
	if relaunchSent != 1 {
		t.Fatalf("expected relaunch command sent once (never resent into ToS TUI), got %d", relaunchSent)
	}
}

func TestAgy16QuotaModalClassificationAndReload(t *testing.T) {
	agy16ModalScreen := strings.Join([]string{
		"△ You've reached your Google AI Ultra quota limit. Resets Dec 22 at 3:48 PM.",
		"Add AI credits:",
		"https://antigravity.google/g1-credits?utm_source=antigravity&utm_medium=web&utm_campaign=argon_insufficient_credits_add_credits&email=user%40example.com",
		"Error ID: 004b8d74-f9bb-4330-8628-9604673ea3f1-9489",
		"────────────────────────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────────────────────────",
		"Antigravity CLI  quota limit reached",
		"Quota limit reached  (Google AI Ultra)",
		"",
		"> Add AI credits",
		"  Purchase top-up credits in your browser",
		"  Switch model",
		"  Continue with another available model (/model)",
		"  Not now",
		"  Wait until quota resets Dec 22 at 3:48 PM",
		"",
		"Keyboard: ↑/↓ Navigate  enter Select  esc Close",
		"                                        Gemini 4 Neon · high · 1 task(s) · /tasks",
	}, "\n")

	agy16DismissedScreen := strings.Join([]string{
		"△ You've reached your Google AI Ultra quota limit. Resets Dec 22 at 3:48 PM.",
		"Add AI credits:",
		"https://antigravity.google/g1-credits?utm_source=antigravity&utm_medium=web&utm_campaign=argon_insufficient_credits_add_credits&email=user%40example.com",
		"Error ID: 004b8d74-f9bb-4330-8628-9604673ea3f1-9489",
		"────────────────────────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────────────────────────",
		"? for shortcuts                                 Orchestrator (Neon) · xhigh",
	}, "\n")

	narrowWrappedScreen := strings.Join([]string{
		"△ You've reached your Google AI",
		"Ultra quota limit. Resets Dec 22",
		"at 3:48 PM.",
		"Add AI credits:",
		"https://antigravity.google/g1-credits",
		"?utm_source=antigravity&utm_medium=web",
		"&utm_campaign=argon_insufficient",
		"_credits_add_credits&email=u%40ex.com",
		"Error ID: 004b8d74-f9bb-4330-8628-9604673ea3f1-9489",
		"────────────────────────────────────────",
		">",
		"────────────────────────────────────────",
		"? for shortcuts   Orchestrator (Neon) · xhigh",
	}, "\n")

	nonQuotaProse := strings.Join([]string{
		"● Done! You've reached your milestone for this sprint.",
		"────────────────────────────────────────────────────────────────────────────────",
		">",
		"────────────────────────────────────────────────────────────────────────────────",
		"? for shortcuts                                 Orchestrator (Neon) · xhigh",
	}, "\n")

	gotModal := ClassifyPane(Pane{ID: "block:agy16-modal", Session: "work"}, agy16ModalScreen)
	if gotModal.State != StateStalled || gotModal.ScreenState != StateStalled || !gotModal.ModalOpen || gotModal.BackgroundBusy {
		t.Fatalf("ClassifyPane(agy16ModalScreen) = %+v, want StateStalled with ModalOpen=true", gotModal)
	}
	if hasUnsentDraftInput(agy16ModalScreen) {
		t.Fatal("agy 1.6 quota modal selection '> Add AI credits' must not be treated as an unsent user draft")
	}

	gotDismissed := ClassifyPane(Pane{ID: "block:agy16-dismissed", Session: "work"}, agy16DismissedScreen)
	if gotDismissed.State != StateStalled || gotDismissed.ScreenState != StateStalled || gotDismissed.ModalOpen {
		t.Fatalf("ClassifyPane(agy16DismissedScreen) = %+v, want StateStalled with ModalOpen=false", gotDismissed)
	}

	gotNarrow := ClassifyPane(Pane{ID: "block:agy16-narrow", Session: "work"}, narrowWrappedScreen)
	if gotNarrow.State != StateStalled || gotNarrow.ScreenState != StateStalled {
		t.Fatalf("ClassifyPane(narrowWrappedScreen) = %+v, want StateStalled", gotNarrow)
	}

	gotIdle := ClassifyPane(Pane{ID: "block:agy16-prose", Session: "work"}, nonQuotaProse)
	if gotIdle.State != StateIdle || gotIdle.ScreenState != StateIdle || gotIdle.ModalOpen {
		t.Fatalf("ClassifyPane(nonQuotaProse) = %+v, want StateIdle with ModalOpen=false", gotIdle)
	}

	// ReloadPane on agy 1.6 quota modal with a delayed TUI redraw must wait for the first Escape
	// to clear the modal (never double-Escape into Rewind), then exit, extract UUID, and relaunch.
	t.Run("delayed_modal_dismiss_single_escape", func(t *testing.T) {
		exited := "────────────────────────────────────────\nResume with -c:\nagy --conversation=" + sampleValidUUID + "\n\nuser@host /tmp\n> $\n"
		pane := Pane{ID: "block:agy16-reload", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {agy16ModalScreen}})
		escCount := 0
		fm.onKey = func(id string, key Key) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if key == KeyEscape {
				escCount++
				// First Capture after Esc still sees the modal (delayed TUI redraw),
				// second Capture sees the modal dismissed.
				fm.screens[id] = []string{agy16ModalScreen, agy16DismissedScreen}
				fm.capIdx[id] = 0
			}
		}
		fm.onText = func(id, text string) {
			fm.mu.Lock()
			defer fm.mu.Unlock()
			if text == "/exit" {
				fm.screens[id] = []string{exited}
				fm.capIdx[id] = 0
			} else if strings.HasPrefix(text, "agy ") {
				fm.screens[id] = []string{sampleIdleScreen}
				fm.capIdx[id] = 0
			}
		}
		opts := fastOpts()
		opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions"}, nil
		}
		opts.ExitTimeout = 400 * time.Millisecond
		opts.ResumeTimeout = 400 * time.Millisecond
		opts.PollInterval = 10 * time.Millisecond
		opts.SettleDelay = 5 * time.Millisecond
		opts.SendDelay = 2 * time.Millisecond

		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusReloaded {
			t.Fatalf("expected StatusReloaded, got %+v", res)
		}
		if escCount != 1 {
			t.Fatalf("expected exactly 1 Escape key on delayed modal redraw, got %d", escCount)
		}
		if res.ConversationID != sampleValidUUID {
			t.Fatalf("ConversationID = %q, want %q", res.ConversationID, sampleValidUUID)
		}
		if !strings.Contains(res.RelaunchCommand, "--dangerously-skip-permissions") {
			t.Fatalf("expected preserved flags in relaunch command, got %q", res.RelaunchCommand)
		}
	})

	// ReloadPane must refuse to send /exit into a strict blocking modal that stays open after Escape.
	t.Run("stuck_blocking_modal_refuses_exit", func(t *testing.T) {
		pane := Pane{ID: "block:agy16-stuck-modal", Session: "work"}
		fm := newFakeMux("rex", []Pane{pane}, map[string][]string{pane.ID: {agy16ModalScreen}})
		exitTyped := false
		fm.onText = func(_ string, text string) {
			if text == "/exit" {
				exitTyped = true
			}
		}
		opts := fastOpts()
		opts.InspectArgv = func(_ context.Context, _ string, _ Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions"}, nil
		}
		opts.ExitTimeout = 80 * time.Millisecond
		opts.PollInterval = 5 * time.Millisecond
		opts.SettleDelay = 2 * time.Millisecond
		opts.SendDelay = 1 * time.Millisecond

		res := ReloadPane(context.Background(), fm, pane, opts)
		if res.Status != StatusFailed {
			t.Fatalf("expected StatusFailed on stuck blocking modal, got %+v", res)
		}
		if res.ExitSent || exitTyped {
			t.Fatalf("must never send /exit into un-dismissed blocking modal (ExitSent=%v exitTyped=%v)", res.ExitSent, exitTyped)
		}
		if !strings.Contains(res.Error, "blocking modal remained open") {
			t.Fatalf("unexpected error: %q", res.Error)
		}
	})
}
