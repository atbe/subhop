package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestInteractiveAgySwitchPromptsInlineReloadAndAutoReload(t *testing.T) {
	t.Run("inline_prompt_yes_reloads_sessions", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		fm.panes = append(fm.panes, mux.Pane{ID: "block:stalled-2", Session: "demo", Label: "shell"})
		fm.screens["block:stalled-2"] = testAgyStalled
		attachFakeMux(h, fm)

		h.app.IsTTY = func() bool { return true }
		// Fallback numbered picker selects slot 2 (ag_alt), then Enter confirms default-yes reload.
		h.app.Stdin = strings.NewReader("2\n\n")

		code, out, errOut := h.run("use", "agy")
		if code != 0 || errOut != "" {
			t.Fatalf("interactive use agy failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, "Reload 2 quota-stalled agy session(s) now? [Y/n]:") {
			t.Fatalf("expected inline reload prompt in output, got:\n%s", out)
		}
		if !strings.Contains(out, "2 reloaded") {
			t.Fatalf("expected 2 reloaded panes in output, got:\n%s", out)
		}
	})

	t.Run("inline_prompt_no_skips_reload", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)

		h.app.IsTTY = func() bool { return true }
		h.app.Stdin = strings.NewReader("2\nn\n")

		code, out, errOut := h.run("use", "agy")
		if code != 0 || errOut != "" {
			t.Fatalf("interactive use agy (decline reload) failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if !strings.Contains(out, "Reload 1 quota-stalled agy session(s) now? [Y/n]:") {
			t.Fatalf("expected inline reload prompt, got:\n%s", out)
		}
		if strings.Contains(out, "1 reloaded") {
			t.Fatalf("should NOT have reloaded when user answered n, got:\n%s", out)
		}
	})

	t.Run("auto_reload_setting_reloads_without_prompt", func(t *testing.T) {
		h := newHarness(t)
		fm := newCLIFakeMux()
		attachFakeMux(h, fm)
		h.app.Settings.AutoReload = true

		code, out, errOut := h.run("use", "agy", "alt")
		if code != 0 || errOut != "" {
			t.Fatalf("auto_reload use agy failed: code=%d err=%q out=%q", code, errOut, out)
		}
		if strings.Contains(out, "[Y/n]") {
			t.Fatalf("auto_reload should not prompt interactively, got:\n%s", out)
		}
		if !strings.Contains(out, "1 reloaded") {
			t.Fatalf("expected 1 reloaded pane via auto_reload, got:\n%s", out)
		}
	})
}

func TestTUIParseKeyEventsMultiByteCSI(t *testing.T) {
	// Multi-byte CSI sequences (PageUp \x1b[5~, Shift+Up \x1b[1;2A, SGR mouse \x1b[<0;10;5M)
	// MUST NOT leak digits into keyJump; PageUp maps to keyPageUp and valid SGR mouse parses as keyMouse.
	evs := parseKeyEvents([]byte("\x1b[5~\x1b[1;2A\x1b[<0;10;5M\x1b[B"))
	if len(evs) != 3 || evs[0].kind != keyPageUp || evs[1].kind != keyMouse || evs[1].mouse != (mouseEvent{action: mousePress, button: 0, col: 10, row: 5}) || evs[2].kind != keyDown {
		t.Fatalf("expected keyPageUp + mouse press + keyDown without leaked digits, got %+v", evs)
	}
}

func TestTUIAsyncRefreshDoesNotBlockCancel(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(_ io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	var started atomic.Bool
	refreshGate := make(chan struct{})
	defer close(refreshGate)

	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	go func() {
		_, _ = pw.Write([]byte("r"))
		for i := 0; i < 100 && !started.Load(); i++ {
			time.Sleep(5 * time.Millisecond)
		}
		_, _ = pw.Write([]byte("q"))
	}()

	var out bytes.Buffer
	slots := []provider.Slot{
		{Number: 1, Active: true, Record: store.AccountRecord{ID: "a1", Provider: "claude", Email: "a@example.com"}},
	}

	done := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			Slots: slots,
			Refresh: func(ctx context.Context) ([]provider.Slot, error) {
				started.Store(true)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-refreshGate:
					return slots, nil
				}
			},
		})
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("TUI 'r' refresh blocked 'q' cancellation!")
	}
}

func TestBashCompletionHasNoZshArguments(t *testing.T) {
	script, err := CompletionScript("bash")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "_arguments") {
		t.Fatal("bash completion script contains zsh _arguments directive")
	}
}

func TestExportAndImportProviderFilterAndClaudeWarning(t *testing.T) {
	h := newHarness(t)
	h.env["SUBHOP_EXPORT_PASSPHRASE"] = "test-export-pass-123"
	defer delete(h.env, "SUBHOP_EXPORT_PASSPHRASE")

	// 1. Export ONLY agy -> 2 accounts, zero Claude accounts, zero single-use warning.
	agyBundle := h.dir + "/agy-only.subhop"
	code, out, errOut := h.run("export", "--provider", "agy", "-o", agyBundle, "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("export --provider agy failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, `"count": 2`) || !strings.Contains(out, `"provider": "agy"`) {
		t.Fatalf("unexpected export --provider agy json: %s", out)
	}
	if strings.Contains(out, "warnings") {
		t.Fatalf("agy-only export should not warn about single-use Claude tokens: %s", out)
	}

	// 2. Full export (includes Claude) -> emits clear single-use refresh token warning.
	allBundle := h.dir + "/all.subhop"
	code, out, errOut = h.run("export", "-o", allBundle)
	if code != 0 {
		t.Fatalf("full export failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(errOut, "Anthropic refresh tokens are single-use") {
		t.Fatalf("expected single-use Claude refresh token warning on stderr, got %q", errOut)
	}

	// 3. Import --provider agy --purge --yes from allBundle -> imports ONLY agy and preserves Claude slots.
	code, out, errOut = h.run("import", "--provider", "agy", "--purge", "--yes", allBundle, "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("import --provider agy --purge failed: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, `"imported": 2`) || !strings.Contains(out, `"skipped": 2`) {
		t.Fatalf("expected imported=2 skipped=2, got: %s", out)
	}
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	var claudeCount, agyCount int
	for _, a := range reg.Accounts {
		switch a.Provider {
		case "claude":
			claudeCount++
		case "agy":
			agyCount++
		}
	}
	if claudeCount != 2 || agyCount != 2 {
		t.Fatalf("provider-scoped purge must preserve claude (2) and replace agy (2), got claude=%d agy=%d", claudeCount, agyCount)
	}
}

func TestLoadQuotasStaggersMultiAccountClaudeFetches(t *testing.T) {
	origStagger := claudeFetchStagger
	claudeFetchStagger = 120 * time.Millisecond
	t.Cleanup(func() { claudeFetchStagger = origStagger })

	h := newHarness(t)
	h.app.Cache = nil // isolate scheduler stagger from file-lock fsync jitter under -race
	var (
		mu          sync.Mutex
		claudeTimes []time.Time
		agyTimes    []time.Time
	)
	h.claude.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		mu.Lock()
		claudeTimes = append(claudeTimes, time.Now())
		mu.Unlock()
		return h.claude.quotas[acct.ID], nil
	}
	h.agy.quotaFn = func(acct store.AccountRecord) (provider.QuotaSnapshot, error) {
		mu.Lock()
		agyTimes = append(agyTimes, time.Now())
		mu.Unlock()
		return h.agy.quotas[acct.ID], nil
	}

	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	// Add a 3rd Claude account so we verify 3 consecutive staggered launches.
	reg.UpsertAccount(store.AccountRecord{
		ID:       "cl_third",
		Provider: "claude",
		Alias:    "third",
		Email:    "third@example.com",
	})
	rem := 88.0
	h.claude.quotas["cl_third"] = provider.QuotaSnapshot{
		Provider:      "claude",
		AccountID:     "cl_third",
		Source:        "api",
		BindingRemPct: &rem,
		FetchedAt:     time.Now(),
	}
	if err := h.app.Vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, _ = h.app.loadQuotas(context.Background(), []provider.Provider{h.claude, h.agy}, reg, map[string]provider.LiveIdentity{}, quotaFetchOptions{
		AutoFetch:    true,
		ForceRefresh: true,
	})

	mu.Lock()
	defer mu.Unlock()
	if len(claudeTimes) != 3 {
		t.Fatalf("expected 3 claude fetches, got %d", len(claudeTimes))
	}
	if len(agyTimes) != 2 {
		t.Fatalf("expected 2 agy fetches, got %d", len(agyTimes))
	}
	// 3 staggered Claude fetches with 120ms spacing must span at least ~200ms (2 intervals).
	claudeSpan := claudeTimes[len(claudeTimes)-1].Sub(claudeTimes[0])
	if claudeSpan < 200*time.Millisecond {
		t.Fatalf("expected 3 Claude fetches to be staggered (>=200ms span), got %s", claudeSpan)
	}
	// Agy fetches run concurrently right at start without waiting for Claude stagger.
	for i, ts := range agyTimes {
		if ts.Sub(start) > 100*time.Millisecond {
			t.Fatalf("expected agy fetch[%d] to start immediately without Claude stagger, started after %s", i, ts.Sub(start))
		}
	}
}
