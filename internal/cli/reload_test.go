package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/mux"
)

const (
	testAgyIdle    = "────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n"
	testAgyStalled = "⚠ You have exhausted your capacity on this model.\n────────────────────────────────────\n>\n────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high\n"
	testAgyBusy    = "⡿  Generating...\n────────────────────────────────────\n>\n────────────────────────────────────\nesc to cancel          Gemini 4 Neon · high\n"
	testShell      = "dev@host /tmp\n> $\n"
	testConvUUID   = "ba1f1cee-789f-4184-aea3-e265bdbcfe96"
	testAgyExited  = "────────────────────────────────────\nResume with -c:\nagy --conversation=" + testConvUUID + "\n\ndev@host /tmp\n> $\n"
)

type cliFakeMux struct {
	mu      sync.Mutex
	name    string
	panes   []mux.Pane
	screens map[string]string
	stage   map[string]int
	sent    []string
}

func newCLIFakeMux() *cliFakeMux {
	return &cliFakeMux{
		name: "rex",
		panes: []mux.Pane{
			{ID: "block:stalled-1", Session: "demo", Label: "shell"},
			{ID: "block:idle-1", Session: "demo", Label: "shell"},
			{ID: "block:busy-1", Session: "demo", Label: "shell"},
			{ID: "block:shell-1", Session: "demo", Label: "shell"},
		},
		screens: map[string]string{
			"block:stalled-1": testAgyStalled,
			"block:idle-1":    testAgyIdle,
			"block:busy-1":    testAgyBusy,
			"block:shell-1":   testShell,
		},
		stage: make(map[string]int),
	}
}

func (f *cliFakeMux) Name() string { return f.name }

func (f *cliFakeMux) ListPanes(_ context.Context, sessionFilter string) ([]mux.Pane, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []mux.Pane
	for _, p := range f.panes {
		if sessionFilter != "" && p.Session != sessionFilter {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (f *cliFakeMux) Capture(_ context.Context, paneID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.screens[paneID], nil
}

func (f *cliFakeMux) SendText(_ context.Context, paneID string, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, paneID+":"+text)
	return nil
}

func (f *cliFakeMux) SendKey(_ context.Context, paneID string, key mux.Key) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, paneID+":KEY:"+string(key))
	if key == mux.KeyEscape && f.screens[paneID] == testAgyBusy {
		f.screens[paneID] = testAgyIdle
		return nil
	}
	if key == mux.KeyEnter {
		f.stage[paneID]++
		if f.stage[paneID] == 1 {
			f.screens[paneID] = testAgyExited
		} else {
			f.screens[paneID] = testAgyIdle
		}
	}
	return nil
}

func attachFakeMux(h *testHarness, fm *cliFakeMux) {
	h.app.OpenMux = func(_ context.Context, _ string) (mux.Multiplexer, error) {
		return fm, nil
	}
	h.app.ReloadDefaults = mux.ReloadOptions{
		ExitTimeout:   500 * time.Millisecond,
		ResumeTimeout: 500 * time.Millisecond,
		PollInterval:  5 * time.Millisecond,
		SettleDelay:   5 * time.Millisecond,
		SendDelay:     5 * time.Millisecond,
		InspectArgv: func(_ context.Context, _ string, _ mux.Pane) ([]string, error) {
			return []string{"agy", "--dangerously-skip-permissions", "-c"}, nil
		},
	}
}

func TestCmdReloadDryRunAndLiveJSONAndText(t *testing.T) {
	h := newHarness(t)
	fm := newCLIFakeMux()
	attachFakeMux(h, fm)

	// 1. Dry-run JSON.
	code, out, errOut := h.run("reload", "--session", "demo", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("dry-run failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var dryResp struct {
		OK       bool   `json:"ok"`
		Provider string `json:"provider"`
		Mux      string `json:"mux"`
		DryRun   bool   `json:"dry_run"`
		Summary  struct {
			TotalPanes  int `json:"total_panes"`
			AgyPanes    int `json:"agy_panes"`
			WouldReload int `json:"would_reload"`
			Skipped     int `json:"skipped"`
		} `json:"summary"`
		Results []mux.PaneResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &dryResp); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, out)
	}
	if !dryResp.OK || !dryResp.DryRun || dryResp.Mux != "rex" || dryResp.Summary.WouldReload != 1 || dryResp.Summary.Skipped != 3 {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	if len(fm.sent) != 0 {
		t.Fatalf("dry-run sent unexpected events: %v", fm.sent)
	}
	if !strings.Contains(dryResp.Results[0].RelaunchCommand, "--dangerously-skip-permissions") {
		t.Fatalf("expected preserved flags in dry-run preview, got %q", dryResp.Results[0].RelaunchCommand)
	}

	// 2. Live reload text output: reloads stalled pane only, leaving idle and busy panes untouched.
	code, out, errOut = h.run("reload", "--session", "demo", "--no-color")
	if code != 0 || errOut != "" {
		t.Fatalf("live reload failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, "1 reloaded") || !strings.Contains(out, testConvUUID) || !strings.Contains(out, "--dangerously-skip-permissions") {
		t.Fatalf("unexpected live reload text output:\n%s", out)
	}
	for _, ev := range fm.sent {
		if strings.HasPrefix(ev, "block:idle-1:") || strings.HasPrefix(ev, "block:busy-1:") {
			t.Fatalf("default reload must leave idle and busy panes alone, got event %q", ev)
		}
	}

	// 2b. --include-idle reloads idle panes while still skipping busy panes.
	code, out, errOut = h.run("reload", "--session", "demo", "--include-idle", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("include-idle dry-run failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var idleDry struct {
		Summary mux.Summary `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &idleDry); err != nil {
		t.Fatalf("decode include-idle dry-run: %v", err)
	}
	// block:stalled-1 was already reloaded above and is now idle; both idle panes should match, busy still skipped.
	if idleDry.Summary.WouldReload != 2 || idleDry.Summary.Skipped != 2 {
		t.Fatalf("expected 2 would_reload (idle panes) and 2 skipped (busy+shell), got %+v", idleDry.Summary)
	}

	// 2c. --all reloads stalled, idle, and busy panes alike (still skipping plain shell).
	code, out, errOut = h.run("reload", "--session", "demo", "--all", "--dry-run", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("all dry-run failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var allDry struct {
		Summary mux.Summary `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &allDry); err != nil {
		t.Fatalf("decode all dry-run: %v", err)
	}
	if allDry.Summary.WouldReload != 3 || allDry.Summary.Skipped != 1 {
		t.Fatalf("expected 3 would_reload (all agy panes) and 1 skipped (shell), got %+v", allDry.Summary)
	}

	// 3. Claude provider reload reports native hot-swap note without touching mux.
	code, out, _ = h.run("reload", "--provider", "claude", "--json")
	if code != 0 || !strings.Contains(out, `"skipped": true`) || !strings.Contains(out, "natively") {
		t.Fatalf("unexpected claude reload output: code=%d out=%s", code, out)
	}
}

func TestCmdUseWithReload(t *testing.T) {
	t.Run("use_agy_reload_json", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		code, out, errOut := h.run("use", "agy", "alt", "--reload", "--session", "demo", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("use --reload failed: code=%d err=%q out=%q", code, errOut, out)
		}
		var resp struct {
			OK     bool `json:"ok"`
			Result struct {
				Switched bool   `json:"switched"`
				ToID     string `json:"to_id"`
			} `json:"result"`
			Reload struct {
				Provider string      `json:"provider"`
				Report   *mux.Report `json:"report"`
			} `json:"reload"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode use --reload json: %v\n%s", err, out)
		}
		if !resp.OK || !resp.Result.Switched || resp.Result.ToID != "ag_alt" {
			t.Fatalf("unexpected switch result: %+v", resp.Result)
		}
		if resp.Reload.Report == nil || resp.Reload.Report.Summary.Reloaded != 1 {
			t.Fatalf("unexpected reload report: %+v", resp.Reload)
		}
	})

	t.Run("use_agy_reload_dry_run_text", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		code, out, errOut := h.run("use", "agy", "alt", "--reload", "--dry-run", "--session", "demo", "--no-color")
		if code != 0 || errOut != "" {
			t.Fatalf("use --reload --dry-run failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, "[dry-run] would switch agy") || !strings.Contains(out, "[dry-run] Reload (rex)") {
			t.Fatalf("unexpected dry-run text output:\n%s", out)
		}
		if len(fm.sent) != 0 {
			t.Fatalf("dry-run sent unexpected terminal input: %v", fm.sent)
		}
	})

	t.Run("use_agy_reload_include_idle_json", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		code, out, errOut := h.run("use", "agy", "alt", "--reload", "--include-idle", "--session", "demo", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("use --reload --include-idle failed: code=%d err=%q out=%q", code, errOut, out)
		}
		var resp struct {
			OK     bool `json:"ok"`
			Reload struct {
				Report *mux.Report `json:"report"`
			} `json:"reload"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode json: %v\n%s", err, out)
		}
		if !resp.OK || resp.Reload.Report == nil || resp.Reload.Report.Summary.Reloaded != 2 || resp.Reload.Report.Summary.Skipped != 2 {
			t.Fatalf("expected 2 reloaded (stalled+idle) and 2 skipped (busy+shell), got %+v", resp.Reload.Report)
		}
	})

	t.Run("use_claude_reload_note", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		code, out, _ := h.run("use", "claude", "personal", "--reload", "--no-color")
		if code != 0 || !strings.Contains(out, "natively") {
			t.Fatalf("expected claude native reload note, code=%d out=%q", code, out)
		}
	})
}

func TestCmdReloadResumeExitedFlag(t *testing.T) {
	h := newHarness(t)
	fm := newCLIFakeMux()
	fm.panes = []mux.Pane{{ID: "block:exited-1", Session: "demo", Label: "shell", CurrentCommand: "zsh"}}
	fm.screens = map[string]string{"block:exited-1": testAgyExited}
	attachFakeMux(h, fm)

	// Without --resume-exited, exited pane is skipped.
	code, out, errOut := h.run("reload", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("reload failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var payload1 struct {
		Summary mux.Summary `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &payload1); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload1.Summary.Reloaded != 0 {
		t.Fatalf("expected 0 reloaded without --resume-exited, got %+v", payload1.Summary)
	}

	// With --resume-exited, exited pane is recovered cleanly.
	code, out, errOut = h.run("reload", "--resume-exited", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("reload --resume-exited failed: code=%d err=%q out=%q", code, errOut, out)
	}
	var payload2 struct {
		Summary mux.Summary      `json:"summary"`
		Results []mux.PaneResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &payload2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload2.Summary.Reloaded != 1 || len(payload2.Results) != 1 || payload2.Results[0].ConversationID != testConvUUID {
		t.Fatalf("expected 1 recovered exited pane with UUID %s, got %+v", testConvUUID, payload2)
	}
}
