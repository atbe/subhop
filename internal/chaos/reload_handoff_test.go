package chaos

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
)

const (
	screenIdleAgy = `Antigravity CLI v1.5.26
──────────────────────────────
>
──────────────────────────────
? for shortcuts    Gemini 2.5 Pro · high`

	screenStalledAgy = `Antigravity CLI v1.5.26
⚠ You have exhausted your capacity on this model. Your quota will reset after 1h58m30s.
──────────────────────────────
>
──────────────────────────────
? for shortcuts    Gemini 2.5 Pro · high`

	screenBusyWithQuotaText = `Antigravity CLI v1.5.26
The user asked why they saw a rate limit and usage limit earlier.
⠋ Checking usage limit and rate limit configuration...
──────────────────────────────
>
──────────────────────────────
esc to cancel    Gemini 2.5 Pro · high`

	screenUnsentDraft = `Antigravity CLI v1.5.26
⚠ You have exhausted your capacity on this model.
──────────────────────────────
> refactor auth middleware before deploying
──────────────────────────────
? for shortcuts    Gemini 2.5 Pro · high`

	screenQuotaStalledModal = `Antigravity CLI v1.5.26
Error: quota exceeded (RESOURCE_EXHAUSTED)
esc to dismiss
──────────────────────────────
>
──────────────────────────────
Gemini 2.5 Pro · high`

	screenShellNarrowWrappedUUID = `$
Resume with -c or:
agy --conversation=22222222-2222-2222-2222-
222222222222
user@host:~/ws$`

	screenShellEmptySession = `$
Goodbye!
user@host:~/ws$`

	screenShellInjectedUUID = `$
agy --conversation=33333333-3333-3333-3333-333333333333; touch /tmp/subhop-chaos-pwned
user@host:~/ws$`

	screenShellCleanUUID = `$
agy --conversation=44444444-4444-4444-4444-444444444444
user@host:~/ws$`
)

func writeRexChaosHarness(t *testing.T, stateDir string) string {
	t.Helper()

	type rexSession struct {
		SessionID string `json:"session_id"`
		Label     string `json:"label"`
	}
	type rexBlock struct {
		BlockID     string `json:"block_id"`
		Label       string `json:"label"`
		CreatorName string `json:"creator_name"`
		Flavor      string `json:"flavor"`
		WindowID    string `json:"window_id"`
	}

	sessionsJSON, _ := json.Marshal(map[string]any{
		"sessions": []rexSession{{SessionID: "sess-chaos", Label: "chaos"}},
	})
	blocksJSON, _ := json.Marshal(map[string]any{
		"blocks": []rexBlock{
			{BlockID: "block:busy-quota", Label: "busy-quota", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:self-pane", Label: "self", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:idle-pane", Label: "idle", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:draft-pane", Label: "draft", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:narrow-wrap", Label: "narrow-wrap", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:empty-exit", Label: "empty-exit", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:injected-uuid", Label: "injected-uuid", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:quota-modal", Label: "quota-modal", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
			{BlockID: "block:retry-relaunch", Label: "retry-relaunch", CreatorName: "terminal", Flavor: "terminal", WindowID: "w1"},
		},
	})

	if err := os.WriteFile(filepath.Join(stateDir, "sessions.json"), sessionsJSON, 0o600); err != nil {
		t.Fatalf("write sessions.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "blocks.json"), blocksJSON, 0o600); err != nil {
		t.Fatalf("write blocks.json: %v", err)
	}

	writePane := func(id, initialScreen, exitScreen string) {
		pdir := filepath.Join(stateDir, strings.ReplaceAll(id, ":", "_"))
		if err := os.MkdirAll(pdir, 0o700); err != nil {
			t.Fatalf("mkdir pane %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "screen"), []byte(initialScreen), 0o600); err != nil {
			t.Fatalf("write initial screen %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "exit_screen"), []byte(exitScreen), 0o600); err != nil {
			t.Fatalf("write exit screen %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "resumed_screen"), []byte(screenIdleAgy), 0o600); err != nil {
			t.Fatalf("write resumed screen %s: %v", id, err)
		}
	}

	writePane("block:busy-quota", screenBusyWithQuotaText, screenShellCleanUUID)
	writePane("block:self-pane", screenStalledAgy, screenShellCleanUUID)
	writePane("block:idle-pane", screenIdleAgy, screenShellCleanUUID)
	writePane("block:draft-pane", screenUnsentDraft, screenShellCleanUUID)
	writePane("block:narrow-wrap", screenStalledAgy, screenShellNarrowWrappedUUID)
	writePane("block:empty-exit", screenStalledAgy, screenShellEmptySession)
	writePane("block:injected-uuid", screenStalledAgy, screenShellInjectedUUID)
	writePane("block:quota-modal", screenQuotaStalledModal, screenShellCleanUUID)
	writePane("block:retry-relaunch", screenStalledAgy, screenShellCleanUUID)

	// Mark retry-relaunch pane to fail its first relaunch SendText once.
	if err := os.WriteFile(filepath.Join(stateDir, "block_retry-relaunch", "fail_relaunch_once"), []byte("1"), 0o600); err != nil {
		t.Fatalf("write fail_relaunch_once: %v", err)
	}

	binPath := filepath.Join(stateDir, "rex")
	script := `#!/bin/sh
set -eu
state="` + stateDir + `"
cmd="$1"
shift

block_dir() {
  bid="$1"
  safe=$(printf '%s' "$bid" | tr ':' '_')
  printf '%s/%s' "$state" "$safe"
}

find_block() {
  while [ $# -gt 0 ]; do
    if [ "$1" = "-b" ] && [ $# -ge 2 ]; then
      printf '%s' "$2"
      return 0
    fi
    shift
  done
  return 1
}

case "$cmd" in
  ls)
    cat "$state/sessions.json"
    exit 0
    ;;
  block)
    sub="$1"
    shift
    case "$sub" in
      ls)
        cat "$state/blocks.json"
        exit 0
        ;;
      call)
        printf '{"child":{"pid":0},"foreground":{"pid":0}}\n'
        exit 0
        ;;
    esac
    ;;
  capture)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    cat "$pdir/screen"
    exit 0
    ;;
  send)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    txt=$(cat)
    printf 'TEXT:%s\n' "$txt" >> "$pdir/log"
    case "$txt" in
      agy*)
        if [ -f "$pdir/fail_relaunch_once" ]; then
          command rm -f "$pdir/fail_relaunch_once"
          echo "transient rex send failure" >&2
          exit 1
        fi
        ;;
    esac
    printf '%s' "$txt" > "$pdir/pending"
    exit 0
    ;;
  send-key)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    key=""
    for arg in "$@"; do
      key="$arg"
    done
    printf 'KEY:%s\n' "$key" >> "$pdir/log"
    if [ "$key" = "escape" ]; then
      if grep -q "esc to dismiss" "$pdir/screen" 2>/dev/null; then
        cp "$pdir/resumed_screen" "$pdir/screen"
      fi
      exit 0
    fi
    if [ "$key" = "enter" ]; then
      pend=$(cat "$pdir/pending" 2>/dev/null || true)
      printf '' > "$pdir/pending"
      if [ "$pend" = "/exit" ]; then
        cp "$pdir/exit_screen" "$pdir/screen"
      else
        case "$pend" in
          agy*)
            cp "$pdir/resumed_screen" "$pdir/screen"
            ;;
        esac
      fi
    fi
    exit 0
    ;;
esac
echo "unexpected rex invocation: $cmd $*" >&2
exit 1
`
	if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake rex: %v", err)
	}
	return binPath
}

// TestChaosReloadHandoffRexFaultMatrix replays ReloadHandoff.tla against the
// real mux.Rex CLI wrapper and mux.ReloadAll engine across 8 concurrent panes:
//   - busy_quota_text protection (NeverKillBusyOrSelf)
//   - self-pane protection (NeverKillBusyOrSelf)
//   - unsent-draft preservation
//   - narrow-pane wrapped UUID extraction + wrapper flag preservation (NeverDropOriginalFlags)
//   - empty-session no-UUID fallback relaunch with -c (NoOrphanedExitedPane)
//   - shell-injected UUID rejection (NeverInjectShell)
//   - quota-stalled modal dismissal + clean reload
//   - transient relaunch SendText failure retry (NoOrphanedExitedPane)
func TestChaosReloadHandoffRexFaultMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rex harness runs on unix")
	}

	ctx := context.Background()
	stateDir := t.TempDir()
	fakeRex := writeRexChaosHarness(t, stateDir)

	m := mux.NewRex(fakeRex, func(k string) string {
		if k == "REX_BLOCK" {
			return "block:self-pane"
		}
		return ""
	})

	opts := mux.ReloadOptions{
		PollInterval:  15 * time.Millisecond,
		SettleDelay:   15 * time.Millisecond,
		SendDelay:     10 * time.Millisecond,
		ExitTimeout:   3 * time.Second,
		ResumeTimeout: 2 * time.Second,
		InspectArgv: func(_ context.Context, _ string, pane mux.Pane) ([]string, error) {
			switch pane.ID {
			case "block:narrow-wrap":
				// Homebrew caskroom wrapper argv with flags and stale --conversation to strip.
				return []string{
					"node",
					"/opt/homebrew/Caskroom/agy/1.5.26/agy",
					"--dangerously-skip-permissions",
					"--model", "gemini-2.5-pro",
					"--add-dir", "/tmp/ws",
					"--conversation=11111111-1111-1111-1111-111111111111",
				}, nil
			case "block:empty-exit":
				return []string{"agy", "--dangerously-skip-permissions", "--model", "gemini-2.5-pro"}, nil
			default:
				return []string{"agy", "--dangerously-skip-permissions"}, nil
			}
		},
	}

	rep, err := mux.ReloadAll(ctx, m, opts)
	if err != nil {
		t.Fatalf("ReloadAll(rex): %v", err)
	}

	byID := make(map[string]mux.PaneResult, len(rep.Results))
	for _, r := range rep.Results {
		byID[r.PaneID] = r
	}
	readLog := func(id string) string {
		raw, _ := os.ReadFile(filepath.Join(stateDir, strings.ReplaceAll(id, ":", "_"), "log"))
		return string(raw)
	}

	// 1. busy_quota_text must be classified StateBusy and skipped without sending /exit.
	if r := byID["block:busy-quota"]; r.State != mux.StateBusy || r.Status != mux.StatusSkipped {
		t.Fatalf("NeverKillBusyOrSelf violated for busy_quota_text: %+v", r)
	}
	if logText := readLog("block:busy-quota"); logText != "" {
		t.Fatalf("busy_quota_text pane received unexpected input: %q", logText)
	}

	// 2. self-pane must be StateSelf and skipped without sending /exit.
	if r := byID["block:self-pane"]; r.State != mux.StateSelf || r.Status != mux.StatusSkipped {
		t.Fatalf("NeverKillBusyOrSelf violated for self pane: %+v", r)
	}
	if logText := readLog("block:self-pane"); logText != "" {
		t.Fatalf("self pane received unexpected input: %q", logText)
	}

	// 2b. idle-pane must be StateIdle and skipped without sending /exit (NeverRestartIdleWithoutFlag).
	if r := byID["block:idle-pane"]; r.State != mux.StateIdle || r.Status != mux.StatusSkipped {
		t.Fatalf("NeverRestartIdleWithoutFlag violated for idle pane: %+v", r)
	}
	if logText := readLog("block:idle-pane"); logText != "" {
		t.Fatalf("idle pane received unexpected input: %q", logText)
	}

	// 3. unsent draft must be skipped without sending /exit.
	if r := byID["block:draft-pane"]; r.Status != mux.StatusSkipped || !strings.Contains(r.Reason, "unsent draft") {
		t.Fatalf("unsent draft pane was not preserved: %+v", r)
	}
	if logText := readLog("block:draft-pane"); logText != "" {
		t.Fatalf("unsent draft pane received unexpected input: %q", logText)
	}

	// 4. narrow-wrap extracts full wrapped UUID, strips old --conversation, preserves all wrapper flags.
	rWrap := byID["block:narrow-wrap"]
	if rWrap.Status != mux.StatusReloaded {
		t.Fatalf("narrow-wrap expected reloaded, got %+v", rWrap)
	}
	if rWrap.ConversationID != "22222222-2222-2222-2222-222222222222" {
		t.Fatalf("narrow-wrap wrong UUID: %q", rWrap.ConversationID)
	}
	for _, want := range []string{"--dangerously-skip-permissions", "--model", "gemini-2.5-pro", "--add-dir", "/tmp/ws", "--conversation=22222222-2222-2222-2222-222222222222"} {
		if !strings.Contains(rWrap.RelaunchCommand, want) {
			t.Fatalf("NeverDropOriginalFlags violated: missing %q in %q", want, rWrap.RelaunchCommand)
		}
	}
	if strings.Contains(rWrap.RelaunchCommand, "11111111-1111-1111-1111-111111111111") {
		t.Fatalf("old --conversation flag was not stripped: %q", rWrap.RelaunchCommand)
	}
	if !rWrap.PromptSent {
		t.Fatalf("expected continuation prompt sent on narrow-wrap reload")
	}

	// 5. empty-exit recovers with -c fallback and preserved flags (never orphaned at bare shell!).
	rEmpty := byID["block:empty-exit"]
	if rEmpty.Status != mux.StatusReloaded {
		t.Fatalf("NoOrphanedExitedPane violated on empty-exit: %+v", rEmpty)
	}
	if !strings.Contains(rEmpty.RelaunchCommand, "--dangerously-skip-permissions") ||
		!strings.Contains(rEmpty.RelaunchCommand, "--model") ||
		!strings.Contains(rEmpty.RelaunchCommand, " -c") {
		t.Fatalf("empty-exit expected fallback -c with preserved flags, got %q", rEmpty.RelaunchCommand)
	}
	if rEmpty.PromptSent {
		t.Fatalf("empty-session -c fallback should not inject continuation prompt")
	}

	// 6. injected-uuid must fail safely and NEVER pass injected payload to rex send.
	rInj := byID["block:injected-uuid"]
	if rInj.Status != mux.StatusFailed || !strings.Contains(rInj.Error, "malformed") {
		t.Fatalf("NeverInjectShell violated: expected malformed rejection, got %+v", rInj)
	}
	if logText := readLog("block:injected-uuid"); strings.Contains(logText, "pwned") || strings.Contains(logText, "33333333") {
		t.Fatalf("NeverInjectShell violated: injected payload sent to terminal: %q", logText)
	}

	// 7. quota-stalled modal dismisses modal with escape and reloads cleanly.
	rModal := byID["block:quota-modal"]
	if rModal.Status != mux.StatusReloaded || rModal.ConversationID != "44444444-4444-4444-4444-444444444444" {
		t.Fatalf("quota-stalled modal did not reload cleanly: %+v", rModal)
	}
	if logText := readLog("block:quota-modal"); !strings.Contains(logText, "KEY:escape") {
		t.Fatalf("expected escape sent to dismiss modal, log=%q", logText)
	}

	// 8. retry-relaunch recovers from transient SendText failure on first attempt.
	rRetry := byID["block:retry-relaunch"]
	if rRetry.Status != mux.StatusReloaded {
		t.Fatalf("NoOrphanedExitedPane violated on transient relaunch failure: %+v", rRetry)
	}
}

func writeTmuxChaosHarness(t *testing.T, stateDir string) string {
	t.Helper()

	panesList := strings.Join([]string{
		strings.Join([]string{"dev", "0", "0", "%1", "agy", "/tmp/ws", "0", "/dev/pts/1", "0", "agy-stalled"}, "\x1f"),
		strings.Join([]string{"dev", "0", "1", "%2", "agy", "/tmp/ws", "0", "/dev/pts/2", "1", "agy-copymode"}, "\x1f"),
		strings.Join([]string{"dev", "0", "2", "%3", "agy", "/tmp/ws", "0", "/dev/pts/3", "0", "agy-self"}, "\x1f"),
		strings.Join([]string{"dev", "0", "3", "%4", "agy", "/tmp/ws", "0", "/dev/pts/4", "0", "agy-busy"}, "\x1f"),
		strings.Join([]string{"dev", "0", "4", "%5", "agy", "/tmp/ws", "0", "/dev/pts/5", "0", "agy-idle"}, "\x1f"),
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(stateDir, "panes.txt"), []byte(panesList), 0o600); err != nil {
		t.Fatalf("write panes.txt: %v", err)
	}

	writePane := func(id, initialScreen, exitScreen string) {
		pdir := filepath.Join(stateDir, strings.TrimPrefix(id, "%"))
		if err := os.MkdirAll(pdir, 0o700); err != nil {
			t.Fatalf("mkdir tmux pane %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "screen"), []byte(initialScreen), 0o600); err != nil {
			t.Fatalf("write screen %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "exit_screen"), []byte(exitScreen), 0o600); err != nil {
			t.Fatalf("write exit_screen %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "resumed_screen"), []byte(screenIdleAgy), 0o600); err != nil {
			t.Fatalf("write resumed_screen %s: %v", id, err)
		}
	}
	writePane("%1", screenStalledAgy, screenShellCleanUUID)
	writePane("%2", screenStalledAgy, screenShellCleanUUID)
	writePane("%3", screenStalledAgy, screenShellCleanUUID)
	writePane("%4", screenBusyWithQuotaText, screenShellCleanUUID)
	writePane("%5", screenIdleAgy, screenShellCleanUUID)

	binPath := filepath.Join(stateDir, "tmux")
	script := `#!/bin/sh
set -eu
state="` + stateDir + `"
cmd="$1"
shift

pane_dir() {
  pid=$(printf '%s' "$1" | sed 's/^%//')
  printf '%s/%s' "$state" "$pid"
}

case "$cmd" in
  list-panes)
    cat "$state/panes.txt"
    exit 0
    ;;
  display-message)
    target=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-t" ] && [ $# -ge 2 ]; then
        target="$2"
        shift 2
        continue
      fi
      shift
    done
    pdir=$(pane_dir "$target")
    if grep -q "Antigravity CLI" "$pdir/screen" 2>/dev/null; then
      printf 'agy\n'
    else
      printf 'zsh\n'
    fi
    exit 0
    ;;
  capture-pane)
    target=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-t" ] && [ $# -ge 2 ]; then
        target="$2"
        shift 2
        continue
      fi
      shift
    done
    pdir=$(pane_dir "$target")
    cat "$pdir/screen"
    exit 0
    ;;
  send-keys)
    target=""
    literal=0
    text=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -t)
          target="$2"
          shift 2
          ;;
        -l)
          literal=1
          shift
          ;;
        --)
          shift
          text="$1"
          shift
          ;;
        *)
          text="$1"
          shift
          ;;
      esac
    done
    pdir=$(pane_dir "$target")
    if [ "$literal" = "1" ]; then
      printf 'TEXT:%s\n' "$text" >> "$pdir/log"
      printf '%s' "$text" > "$pdir/pending"
      exit 0
    fi
    printf 'KEY:%s\n' "$text" >> "$pdir/log"
    if [ "$text" = "Enter" ]; then
      pend=$(cat "$pdir/pending" 2>/dev/null || true)
      printf '' > "$pdir/pending"
      if [ "$pend" = "/exit" ]; then
        cp "$pdir/exit_screen" "$pdir/screen"
      else
        case "$pend" in
          agy*)
            cp "$pdir/resumed_screen" "$pdir/screen"
            ;;
        esac
      fi
    fi
    exit 0
    ;;
esac
echo "unexpected tmux invocation: $cmd $*" >&2
exit 1
`
	if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake tmux: %v", err)
	}
	return binPath
}

// TestChaosReloadHandoffTmuxAndSubhopLockCoordination replays ReloadHandoff.tla's
// ConcurrentSwitchStart / ConcurrentSwitchCommit synchronization over real
// .subhop.lock coordination using the real mux.Tmux CLI wrapper.
func TestChaosReloadHandoffTmuxAndSubhopLockCoordination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell tmux harness runs on unix")
	}

	ctx := context.Background()
	stateDir := t.TempDir()
	fakeTmux := writeTmuxChaosHarness(t, stateDir)

	tm := mux.NewTmux(fakeTmux, func(k string) string {
		if k == "TMUX_PANE" {
			return "%3"
		}
		return ""
	})

	paths := config.ResolvePathsFor(filepath.Join(stateDir, "home"), filepath.Join(stateDir, "subhop"))
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	// Hold .subhop.lock to simulate an active `subhop use` switch in flight.
	switchLock, err := lock.AcquireFile(ctx, paths.ToolLock, 2*time.Second)
	if err != nil {
		t.Fatalf("acquire .subhop.lock: %v", err)
	}

	var (
		mu                sync.Mutex
		lockReleasedAt    time.Time
		relaunchBarrierAt time.Time
	)

	// Release .subhop.lock after 150ms (simulating switch commit).
	go func() {
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		lockReleasedAt = time.Now()
		mu.Unlock()
		_ = switchLock.Unlock()
	}()

	opts := mux.ReloadOptions{
		PollInterval:  15 * time.Millisecond,
		SettleDelay:   15 * time.Millisecond,
		SendDelay:     10 * time.Millisecond,
		ExitTimeout:   3 * time.Second,
		ResumeTimeout: 2 * time.Second,
		InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions", "--model", "gemini-2.5-pro"}, nil
		},
		BeforeRelaunch: func(bctx context.Context) error {
			h, lerr := lock.AcquireFile(bctx, paths.ToolLock, 5*time.Second)
			if lerr != nil {
				return lerr
			}
			mu.Lock()
			relaunchBarrierAt = time.Now()
			mu.Unlock()
			return h.Unlock()
		},
	}

	rep, err := mux.ReloadAll(ctx, tm, opts)
	if err != nil {
		t.Fatalf("ReloadAll(tmux): %v", err)
	}

	byID := make(map[string]mux.PaneResult, len(rep.Results))
	for _, r := range rep.Results {
		byID[r.PaneID] = r
	}

	if r := byID["%1"]; r.Status != mux.StatusReloaded || r.ConversationID != "44444444-4444-4444-4444-444444444444" {
		t.Fatalf("tmux %%1 expected reloaded, got %+v", r)
	} else if !strings.Contains(r.RelaunchCommand, "--dangerously-skip-permissions") || !strings.Contains(r.RelaunchCommand, "--model") {
		t.Fatalf("tmux %%1 dropped flags: %q", r.RelaunchCommand)
	}
	if r := byID["%2"]; r.Status != mux.StatusSkipped || !strings.Contains(r.Reason, "copy-mode") {
		t.Fatalf("tmux %%2 copy-mode pane must be skipped, got %+v", r)
	}
	if r := byID["%3"]; r.State != mux.StateSelf || r.Status != mux.StatusSkipped {
		t.Fatalf("tmux %%3 self pane must be skipped, got %+v", r)
	}
	if r := byID["%4"]; r.State != mux.StateBusy || r.Status != mux.StatusSkipped {
		t.Fatalf("tmux %%4 busy_quota_text pane must be skipped, got %+v", r)
	}
	if r := byID["%5"]; r.State != mux.StateIdle || r.Status != mux.StatusSkipped {
		t.Fatalf("tmux %%5 idle pane must be skipped by default, got %+v", r)
	}

	mu.Lock()
	relAt := lockReleasedAt
	barAt := relaunchBarrierAt
	mu.Unlock()
	if relAt.IsZero() || barAt.IsZero() {
		t.Fatalf("expected both lockReleasedAt (%v) and relaunchBarrierAt (%v) recorded", relAt, barAt)
	}
	if barAt.Before(relAt) {
		t.Fatalf(".subhop.lock coordination violated: relaunch proceeded at %v BEFORE switch released lock at %v", barAt, relAt)
	}
}

// TestChaosReloadHandoffReliabilityMatrix replays the newly modeled ReloadHandoff.tla
// fault classes against the real mux.Rex CLI wrapper:
//   - partial_exit_drop (`> it` left in input box -> cleared via ctrl+u and retried cleanly)
//   - swallowed_once (shell prompt silently swallows first relaunch -> verified and retried)
//   - uuid_wrapped_history (prior shell history + narrow-pane wrapped UUID -> no false malformed abort)
func TestChaosReloadHandoffReliabilityMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rex harness runs on unix")
	}

	stateDir := t.TempDir()
	sessionsJSON := `{"sessions":[{"session_id":"sess-rel","label":"rel"}]}`
	blocksJSON := `{"blocks":[` +
		`{"block_id":"block:partial-exit","label":"partial-exit","creator_name":"terminal","flavor":"terminal","window_id":"w1"},` +
		`{"block_id":"block:swallow-relaunch","label":"swallow-relaunch","creator_name":"terminal","flavor":"terminal","window_id":"w1"},` +
		`{"block_id":"block:wrapped-history","label":"wrapped-history","creator_name":"terminal","flavor":"terminal","window_id":"w1"}` +
		`]}`
	if err := os.WriteFile(filepath.Join(stateDir, "sessions.json"), []byte(sessionsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "blocks.json"), []byte(blocksJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	partialItScreen := "Antigravity CLI v1.5.26\n──────────────────────────────\n> it\n──────────────────────────────\n? for shortcuts    Gemini 2.5 Pro · high\n"
	wrappedWithHistoryExit := strings.Join([]string{
		"user@host:~/ws",
		"> $ agy --dangerously-skip-permissions --conversation=11111111-1111-1111-1111-111111111111",
		"Resume with -c or:",
		"agy --conversation=55555555-5555-5555-5555-",
		"555555555555",
		"user@host:~/ws$",
	}, "\n")

	setupPane := func(id, exitScreen string) {
		pdir := filepath.Join(stateDir, strings.ReplaceAll(id, ":", "_"))
		if err := os.MkdirAll(pdir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(pdir, "screen"), []byte(screenStalledAgy), 0o600)
		_ = os.WriteFile(filepath.Join(pdir, "exit_screen"), []byte(exitScreen), 0o600)
		_ = os.WriteFile(filepath.Join(pdir, "resumed_screen"), []byte(screenIdleAgy), 0o600)
		_ = os.WriteFile(filepath.Join(pdir, "partial_screen"), []byte(partialItScreen), 0o600)
	}
	setupPane("block:partial-exit", screenShellCleanUUID)
	setupPane("block:swallow-relaunch", screenShellCleanUUID)
	setupPane("block:wrapped-history", wrappedWithHistoryExit)
	_ = os.WriteFile(filepath.Join(stateDir, "block_partial-exit", "drop_first_exit"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(stateDir, "block_swallow-relaunch", "swallow_first_relaunch"), []byte("1"), 0o600)

	binPath := filepath.Join(stateDir, "rex")
	script := `#!/bin/sh
set -eu
state="` + stateDir + `"
cmd="$1"
shift

block_dir() {
  safe=$(printf '%s' "$1" | tr ':' '_')
  printf '%s/%s' "$state" "$safe"
}
find_block() {
  while [ $# -gt 0 ]; do
    if [ "$1" = "-b" ] && [ $# -ge 2 ]; then
      printf '%s' "$2"
      return 0
    fi
    shift
  done
  return 1
}

case "$cmd" in
  ls)
    cat "$state/sessions.json"
    exit 0
    ;;
  block)
    sub="$1"
    shift
    case "$sub" in
      ls) cat "$state/blocks.json"; exit 0 ;;
      call) printf '{"child":{"pid":0},"foreground":{"pid":0}}\n'; exit 0 ;;
    esac
    ;;
  capture)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    cat "$pdir/screen"
    exit 0
    ;;
  send)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    txt=$(cat)
    printf 'TEXT:%s\n' "$txt" >> "$pdir/log"
    printf '%s' "$txt" > "$pdir/pending"
    exit 0
    ;;
  send-key)
    bid=$(find_block "$@")
    pdir=$(block_dir "$bid")
    key=""
    for arg in "$@"; do key="$arg"; done
    printf 'KEY:%s\n' "$key" >> "$pdir/log"
    if [ "$key" = "ctrl+u" ]; then
      cp "$pdir/resumed_screen" "$pdir/screen"
      printf '' > "$pdir/pending"
      exit 0
    fi
    if [ "$key" = "enter" ]; then
      pend=$(cat "$pdir/pending" 2>/dev/null || true)
      printf '' > "$pdir/pending"
      if [ "$pend" = "/exit" ]; then
        if [ -f "$pdir/drop_first_exit" ]; then
          command rm -f "$pdir/drop_first_exit"
          cp "$pdir/partial_screen" "$pdir/screen"
        else
          cp "$pdir/exit_screen" "$pdir/screen"
        fi
      else
        case "$pend" in
          agy*)
            if [ -f "$pdir/swallow_first_relaunch" ]; then
              command rm -f "$pdir/swallow_first_relaunch"
              # Silently swallowed (exit 0, screen stays at shell prompt).
            else
              cp "$pdir/resumed_screen" "$pdir/screen"
            fi
            ;;
        esac
      fi
    fi
    exit 0
    ;;
esac
echo "unexpected rex invocation: $cmd $*" >&2
exit 1
`
	if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	m := mux.NewRex(binPath, func(string) string { return "" })
	opts := mux.ReloadOptions{
		PollInterval:  15 * time.Millisecond,
		SettleDelay:   15 * time.Millisecond,
		SendDelay:     10 * time.Millisecond,
		ExitTimeout:   3 * time.Second,
		ResumeTimeout: 2 * time.Second,
		InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions"}, nil
		},
	}

	rep, err := mux.ReloadAll(context.Background(), m, opts)
	if err != nil {
		t.Fatalf("ReloadAll(rex reliability): %v", err)
	}
	byID := make(map[string]mux.PaneResult, len(rep.Results))
	for _, r := range rep.Results {
		byID[r.PaneID] = r
	}

	if r := byID["block:partial-exit"]; r.Status != mux.StatusReloaded {
		t.Fatalf("partial-exit failed to recover from `> it`: %+v", r)
	}
	if raw, _ := os.ReadFile(filepath.Join(stateDir, "block_partial-exit", "log")); !strings.Contains(string(raw), "KEY:ctrl+u") {
		t.Fatalf("expected ctrl+u cleanup in partial-exit log, got %q", string(raw))
	}
	if r := byID["block:swallow-relaunch"]; r.Status != mux.StatusReloaded {
		t.Fatalf("swallow-relaunch failed to retry after silent shell swallow: %+v", r)
	}
	if r := byID["block:wrapped-history"]; r.Status != mux.StatusReloaded || r.ConversationID != "55555555-5555-5555-5555-555555555555" {
		t.Fatalf("wrapped-history failed: %+v", r)
	}
}
