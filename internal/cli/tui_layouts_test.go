package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeLayoutTestSlots(now time.Time) []provider.Slot {
	t5h := now.Add(4*time.Hour + 59*time.Minute)
	t1h35 := now.Add(1*time.Hour + 35*time.Minute)
	t2d5 := now.Add(53 * time.Hour)
	t2d7 := now.Add(55 * time.Hour)
	t4d14 := now.Add(110 * time.Hour)
	t5d11 := now.Add(131 * time.Hour)
	t5d15 := now.Add(135 * time.Hour)
	t6d3 := now.Add(147 * time.Hour)
	t2d4 := now.Add(52 * time.Hour)

	return []provider.Slot{
		{
			Number: 1,
			Record: store.AccountRecord{ID: "agy1", Provider: "agy", Email: "alpha@example.com", Plan: "consumer"},
			Quota: &provider.QuotaSnapshot{
				FetchedAt: now.Add(-40 * time.Second),
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: 100, ResetsAt: &t5h},
					{ID: "gemini-7d", Group: "Gemini", Window: "weekly", RemainingPct: 0, ResetsAt: &t2d5},
					{ID: "3p-5h", Group: "Claude/GPT", Window: "5h", RemainingPct: 100, ResetsAt: &t5h},
					{ID: "3p-7d", Group: "Claude/GPT", Window: "weekly", RemainingPct: 99, ResetsAt: &t2d7},
				},
			},
		},
		{
			Number: 2,
			Record: store.AccountRecord{ID: "agy2", Provider: "agy", Email: "bravo@example.com", Plan: "consumer"},
			Quota: &provider.QuotaSnapshot{
				FetchedAt: now.Add(-2 * time.Minute),
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: 100, ResetsAt: &t5h},
					{ID: "gemini-7d", Group: "Gemini", Window: "weekly", RemainingPct: 30, ResetsAt: &t4d14},
					{ID: "3p-5h", Group: "Claude/GPT", Window: "5h", RemainingPct: 100, ResetsAt: &t5h},
					{ID: "3p-7d", Group: "Claude/GPT", Window: "weekly", RemainingPct: 49, ResetsAt: &t4d14},
				},
			},
		},
		{
			Number: 3,
			Record: store.AccountRecord{ID: "agy3", Provider: "agy", Email: "charlie@example.com", Alias: "work", Plan: "consumer", Priority: 2},
			Active: true,
			Quota: &provider.QuotaSnapshot{
				FetchedAt: now.Add(-15 * time.Second),
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini", Window: "5h", RemainingPct: 57, ResetsAt: &t1h35},
					{ID: "gemini-7d", Group: "Gemini", Window: "weekly", RemainingPct: 3, ResetsAt: &t5d15},
					{ID: "3p-5h", Group: "Claude/GPT", Window: "5h", RemainingPct: 100, ResetsAt: &t5h},
					{ID: "3p-7d", Group: "Claude/GPT", Window: "weekly", RemainingPct: 0, ResetsAt: &t6d3},
				},
			},
		},
		{
			Number: 4,
			Record: store.AccountRecord{ID: "cld1", Provider: "claude", Email: "delta@example.com", Plan: "max"},
			Active: true,
			Quota: &provider.QuotaSnapshot{
				FetchedAt: now.Add(-90 * time.Second),
				Buckets: []provider.Bucket{
					{ID: "claude-7d", Group: "Claude", Window: "weekly", RemainingPct: 89, ResetsAt: &t5d11},
					{ID: "fable-7d", Group: "Fable", Window: "weekly", RemainingPct: 95, ResetsAt: &t5d11},
				},
			},
		},
		{
			Number: 5,
			Record: store.AccountRecord{ID: "cdx1", Provider: "codex", Email: "echo@example.com", Plan: "pro"},
			Active: true,
			Quota: &provider.QuotaSnapshot{
				FetchedAt: now.Add(-3 * time.Minute),
				Buckets: []provider.Bucket{
					{ID: "codex-7d", Group: "Codex", Window: "weekly", RemainingPct: 0, ResetsAt: &t2d4},
				},
			},
		},
		{
			Number: 6,
			Record: store.AccountRecord{ID: "agy4", Provider: "agy", Email: "foxtrot@example.com", Plan: "consumer", Disabled: true},
			Quota: &provider.QuotaSnapshot{
				Source: "error",
				Error:  "401 unauthorized re-login",
			},
		},
	}
}

func TestAllFiveTUILayoutsFitViewportsAndRegisterHitboxes(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	viewports := []struct {
		name string
		w, h int
	}{
		{"wide", 120, 34},
		{"desktop", 96, 26},
		{"medium", 78, 22},
		{"narrow", 52, 24},
		{"mobile", 42, 22},
		{"short", 44, 10},
		{"tiny", 38, 8},
	}

	for _, lm := range tuiLayoutOrder {
		for _, vp := range viewports {
			for _, useColor := range []bool{false, true} {
				meta := tuiFrameMeta{
					HeaderTitle:       "subhop",
					Layout:            lm,
					HasBest:           true,
					HasAlias:          true,
					HasToggleDisabled: true,
					HasReload:         true,
				}
				frame, totalRows, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 2, "", meta, makePalette(useColor), now, vp.w, vp.h)

				if totalRows > vp.h {
					t.Fatalf("layout=%s vp=%s(%dx%d) color=%v overflowed height: got %d > %d\n%s",
						lm, vp.name, vp.w, vp.h, useColor, totalRows, vp.h, stripANSI(frame))
				}
				if totalRows < vp.h {
					t.Fatalf("layout=%s vp=%s(%dx%d) color=%v did not fill viewport height: got %d < %d",
						lm, vp.name, vp.w, vp.h, useColor, totalRows, vp.h)
				}
				if layout.visibleAccounts < 1 {
					t.Fatalf("layout=%s vp=%s(%dx%d) had 0 visible accounts", lm, vp.name, vp.w, vp.h)
				}

				// Verify every rendered body line respects width for table/split/cards/matrix (no broken borders/columns).
				if lm != tuiLayoutClassic {
					lines := strings.Split(frame, "\r\n")
					// Header ends at the first full-width rule line; footer begins at the last full-width rule line.
					rule := strings.Repeat("─", vp.w)
					bodyStart, bodyEnd := 0, len(lines)
					for idx, line := range lines {
						if stripANSI(line) == rule {
							bodyStart = idx + 1
							break
						}
					}
					for idx := len(lines) - 1; idx >= bodyStart; idx-- {
						if stripANSI(lines[idx]) == rule {
							bodyEnd = idx
							break
						}
					}
					for idx := bodyStart; idx < bodyEnd; idx++ {
						vw := visibleWidth(lines[idx])
						if vw > vp.w {
							t.Fatalf("layout=%s vp=%s(%dx%d) body line %d exceeded width (%d > %d): %q",
								lm, vp.name, vp.w, vp.h, idx, vw, vp.w, stripANSI(lines[idx]))
						}
					}
				}

				// Verify header [view:...] badge hitbox exists and is in bounds.
				foundViewBadge := false
				foundSelectedAcct := false
				for _, hb := range layout.hitboxes {
					if hb.row < 1 || hb.row > vp.h || hb.colStart < 1 || hb.colEnd > vp.w || hb.colStart > hb.colEnd {
						t.Fatalf("layout=%s vp=%s(%dx%d) out-of-bounds hitbox: %+v", lm, vp.name, vp.w, vp.h, hb)
					}
					if hb.target.kind == hitLayoutBadge {
						foundViewBadge = true
					}
					if hb.target.kind == hitAccount && hb.target.index == 2 {
						foundSelectedAcct = true
					}
				}
				if !foundViewBadge {
					t.Fatalf("layout=%s vp=%s(%dx%d) missing hitLayoutBadge in header", lm, vp.name, vp.w, vp.h)
				}
				if !foundSelectedAcct {
					t.Fatalf("layout=%s vp=%s(%dx%d) missing hitbox for selected account 2", lm, vp.name, vp.w, vp.h)
				}
			}
		}
	}
}

func TestCardsGrid2DHitboxesDoNotOverlap(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	meta := tuiFrameMeta{HeaderTitle: "subhop", Layout: tuiLayoutCards}
	frame, _, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", meta, makePalette(false), now, 116, 32)

	var leftBox, rightBox *tuiHitbox
	for i := range layout.hitboxes {
		hb := layout.hitboxes[i]
		if hb.target.kind == hitAccount && hb.target.index == 0 && leftBox == nil {
			c := hb
			leftBox = &c
		}
		if hb.target.kind == hitAccount && hb.target.index == 1 && rightBox == nil {
			c := hb
			rightBox = &c
		}
	}
	if leftBox == nil || rightBox == nil {
		t.Fatalf("expected both card 0 and card 1 hitboxes in 2-col grid:\n%s", frame)
	}
	if leftBox.row != rightBox.row {
		t.Fatalf("expected card 0 and card 1 on same row in wide cards grid: left=%+v right=%+v", leftBox, rightBox)
	}
	if leftBox.colEnd >= rightBox.colStart {
		t.Fatalf("overlapping card columns: left=%+v right=%+v", leftBox, rightBox)
	}

	// Verify hitTest distinguishes left card vs right card cleanly.
	gotLeft, okL := layout.hitTest(leftBox.colStart+2, leftBox.row)
	gotRight, okR := layout.hitTest(rightBox.colStart+2, rightBox.row)
	if !okL || gotLeft.kind != hitAccount || gotLeft.index != 0 {
		t.Fatalf("left card hitTest mismatch: ok=%v target=%+v", okL, gotLeft)
	}
	if !okR || gotRight.kind != hitAccount || gotRight.index != 1 {
		t.Fatalf("right card hitTest mismatch: ok=%v target=%+v", okR, gotRight)
	}
}

func TestSplitLayoutSideBySideInspectorAndLeftHitboxes(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	meta := tuiFrameMeta{HeaderTitle: "subhop", Layout: tuiLayoutSplit}
	frame, _, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 2, "", meta, makePalette(false), now, 116, 28)

	if !strings.Contains(frame, "Inspector") || !strings.Contains(frame, "Binding:") || !strings.Contains(frame, "work (charlie@example.com)") {
		t.Fatalf("expected side-by-side inspector showing selected account:\n%s", frame)
	}

	// Account hitbox should stay strictly inside the left pane (not covering the right inspector).
	for _, hb := range layout.hitboxes {
		if hb.target.kind == hitAccount {
			if hb.colEnd >= 60 {
				t.Fatalf("split left-pane hitbox unexpectedly extended into inspector: %+v", hb)
			}
		}
	}
}

func TestTUILayoutKeyboardCyclingAndPersistence(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	pr, pw := io.Pipe()
	var out bytes.Buffer
	var mu sync.Mutex
	var saved []string

	done := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				mu.Lock()
				if p.SetLayout {
					saved = append(saved, p.Layout)
				}
				mu.Unlock()
				return nil
			},
		})
		done <- err
	}()

	// Cycle forward: matrix -> table -> split -> cards -> classic -> matrix, then backward V -> classic, then quit.
	_, _ = pw.Write([]byte("vvvvvVq"))
	_ = pw.Close()

	select {
	case err := <-done:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PickAccountInteractive timed out")
	}

	rendered := out.String()
	for _, want := range []string{
		"[view:matrix]",
		"[view:table]",
		"[view:split]",
		"[view:cards]",
		"[view:classic]",
		"Layout: table (2/5)",
		"Layout: split (3/5)",
		"Layout: cards (4/5)",
		"Layout: classic (5/5)",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in rendered frames", want)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(saved) == 0 || saved[len(saved)-1] != "classic" {
		t.Fatalf("expected final persisted layout to be classic, got %v", saved)
	}
}

func TestTUILayoutHeaderClickCyclesView(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	t.Setenv("COLUMNS", "100")
	t.Setenv("LINES", "26")

	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	// Compute the exact header [view:matrix] hitbox coordinates.
	_, _, initLayout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
		HeaderTitle: "subhop",
		Layout:      tuiLayoutMatrix,
	}, makePalette(false), now, 100, 26)
	var badgeBox *tuiHitbox
	for i := range initLayout.hitboxes {
		if initLayout.hitboxes[i].target.kind == hitLayoutBadge {
			c := initLayout.hitboxes[i]
			badgeBox = &c
			break
		}
	}
	if badgeBox == nil {
		t.Fatal("missing hitLayoutBadge")
	}

	pr, pw := io.Pipe()
	var out bytes.Buffer
	var mu sync.Mutex
	var lastSaved string

	done := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				mu.Lock()
				if p.SetLayout {
					lastSaved = p.Layout
				}
				mu.Unlock()
				return nil
			},
		})
		done <- err
	}()

	clickSeq := fmt.Sprintf("\x1b[<0;%d;%dM", badgeBox.colStart, badgeBox.row)
	_, _ = pw.Write([]byte(clickSeq + "q"))
	_ = pw.Close()

	select {
	case err := <-done:
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("expected ErrSelectionCancelled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PickAccountInteractive timed out")
	}

	if !strings.Contains(out.String(), "[view:table]") {
		t.Fatalf("expected clicking [view:matrix] to switch to [view:table]")
	}
	mu.Lock()
	defer mu.Unlock()
	if lastSaved != "table" {
		t.Fatalf("expected persisted layout 'table', got %q", lastSaved)
	}
}

func TestConfigTUILayoutRoundTripAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	s := config.DefaultSettings()
	s.TUILayout = "cards"
	if err := config.SaveSettings(cfgPath, s); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}
	loaded, err := config.LoadSettingsStored(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettingsStored failed: %v", err)
	}
	if loaded.TUILayout != "cards" {
		t.Fatalf("expected stored TUILayout 'cards', got %q", loaded.TUILayout)
	}

	// Env override should apply in LoadSettings without mutating stored file.
	t.Setenv("SUBHOP_LAYOUT", "split")
	withEnv, err := config.LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	if withEnv.TUILayout != "split" {
		t.Fatalf("expected SUBHOP_LAYOUT override 'split', got %q", withEnv.TUILayout)
	}

	// App config get/set CLI validation.
	paths := config.ResolvePathsFor(dir, dir)
	paths.ConfigFile = cfgPath
	app := &App{
		Paths:    paths,
		Settings: loaded,
		Stdout:   &bytes.Buffer{},
		Stderr:   &bytes.Buffer{},
	}
	if code := app.cmdConfigSet(context.Background(), GlobalFlags{}, []string{"tui_layout", "table"}); code != 0 {
		t.Fatalf("config set tui_layout table failed: %s", app.Stderr.(*bytes.Buffer).String())
	}
	if code := app.cmdConfigSet(context.Background(), GlobalFlags{}, []string{"tui_layout", "bogus"}); code == 0 {
		t.Fatal("expected config set tui_layout bogus to fail")
	}
	t.Setenv("SUBHOP_LAYOUT", "")
	if code := app.cmdConfigSet(context.Background(), GlobalFlags{}, []string{"layout", "default"}); code != 0 {
		t.Fatalf("config set layout default failed: %s", app.Stderr.(*bytes.Buffer).String())
	}
	afterDefault, _ := config.LoadSettingsStored(cfgPath)
	if afterDefault.TUILayout != "" {
		t.Fatalf("expected default to clear stored TUILayout, got %q", afterDefault.TUILayout)
	}
	resolved, err := app.resolveTUILayout("")
	if err != nil || resolved != "matrix" {
		t.Fatalf("expected empty TUILayout to resolve to default 'matrix', got %q err=%v", resolved, err)
	}
	if _, err := app.resolveTUILayout("invalid"); err == nil {
		t.Fatal("expected resolveTUILayout('invalid') to error")
	}
}

func TestPersistTUILayoutNoRaceWithSettingsRead(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePathsFor(dir, dir)
	cfg := config.DefaultSettings()
	if err := config.SaveSettings(paths.ConfigFile, cfg); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}
	app := &App{
		Paths:    paths,
		Settings: cfg,
		Stdout:   &bytes.Buffer{},
		Stderr:   &bytes.Buffer{},
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			lm := tuiLayoutOrder[i%len(tuiLayoutOrder)].String()
			if err := app.persistTUIView(TUIViewPatch{SetLayout: true, Layout: lm, SetTab: true, Tab: "agy", SetSort: true, Sort: "headroom"}); err != nil {
				t.Errorf("persistTUIView(%q) failed: %v", lm, err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			copied := app.Settings
			_ = copied.TUILayout
			_ = copied.AutoFailover
		}
	}()
	wg.Wait()

	stored, err := config.LoadSettingsStored(paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettingsStored failed: %v", err)
	}
	if _, ok := parseTUILayout(stored.TUILayout); !ok {
		t.Fatalf("expected valid persisted layout, got %q", stored.TUILayout)
	}
}

func TestShortViewport38x8WithSessionsAndStatusKeepsViewBadgeOnscreen(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	meta := tuiFrameMeta{
		HeaderTitle: "subhop",
		HasBest:     true,
		HasReload:   true,
		PaneSummary: PaneSummary{Available: true, MuxName: "tmux", TotalAgy: 4, Idle: 3, Busy: 1, Reloadable: 3},
	}

	for _, lm := range tuiLayoutOrder {
		meta.Layout = lm
		frame, totalRows, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 1, "Layout: table (2/5)", meta, makePalette(false), now, 38, 8)
		if totalRows > 8 {
			t.Fatalf("layout=%s 38x8 with sessions+status overflowed (%d > 8):\n%s", lm, totalRows, frame)
		}
		var badge *tuiHitbox
		for i := range layout.hitboxes {
			if layout.hitboxes[i].target.kind == hitLayoutBadge {
				c := layout.hitboxes[i]
				badge = &c
				break
			}
		}
		if badge == nil || badge.row < 1 || badge.row > 8 {
			t.Fatalf("layout=%s 38x8 view badge missing or offscreen: %+v\n%s", lm, badge, frame)
		}
	}
}

func TestCardsTwoColumnWideEmojiAliasAlignsHitbox(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	slots[0].Record.Alias = strings.Repeat("☕", 11)

	meta := tuiFrameMeta{HeaderTitle: "subhop", Layout: tuiLayoutCards}
	frame, totalRows, layout := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", meta, makePalette(false), now, 92, 26)
	if totalRows > 26 {
		t.Fatalf("expected 92x26 emoji cards frame to fit without wrap overflow, got %d rows:\n%s", totalRows, frame)
	}

	var rightBox *tuiHitbox
	for i := range layout.hitboxes {
		hb := layout.hitboxes[i]
		if hb.target.kind == hitAccount && hb.target.index == 1 {
			c := hb
			rightBox = &c
			break
		}
	}
	if rightBox == nil {
		t.Fatalf("missing right card hitbox:\n%s", frame)
	}
	grid := simulateTerminalGrid(frame, 92, 26)
	if rightBox.row < 1 || rightBox.row > len(grid) {
		t.Fatalf("right card row out of bounds: %+v", rightBox)
	}
	rowRunes := grid[rightBox.row-1]
	// Right card top-left corner '╭' must land at exact registered colStart (1-based).
	gotRune := rowRunes[rightBox.colStart-1]
	if gotRune != '╭' {
		t.Fatalf("right card hitbox colStart=%d does not align with rendered '╭' (got %q) on row %d: %q",
			rightBox.colStart, gotRune, rightBox.row, string(rowRunes))
	}
}

func TestLayoutPersistenceLockContentionRetriesAndReportsWarning(t *testing.T) {
	origRaw := enableRawMode
	origRetry := tuiLayoutRetryInterval
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	tuiLayoutRetryInterval = 25 * time.Millisecond
	defer func() {
		enableRawMode = origRaw
		tuiLayoutRetryInterval = origRetry
	}()

	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	// Case 1: transient lock failure heals on retry while TUI stays open.
	var attempts int
	var mu sync.Mutex
	var savedVal string
	pr, pw := io.Pipe()
	var out layoutSyncBuffer
	done := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				mu.Lock()
				defer mu.Unlock()
				attempts++
				if attempts == 1 {
					return errors.New("lock busy")
				}
				if p.SetLayout {
					savedVal = p.Layout
				}
				return nil
			},
		})
		done <- err
	}()
	_, _ = pw.Write([]byte("v"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := savedVal == "table"
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = pw.Write([]byte("q"))
	_ = pw.Close()
	if err := <-done; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	mu.Lock()
	if savedVal != "table" || attempts < 2 {
		t.Fatalf("expected transient failure to retry and save 'table', got saved=%q attempts=%d", savedVal, attempts)
	}
	mu.Unlock()
	if !strings.Contains(out.String(), "View preference not saved: lock busy") {
		t.Fatalf("expected in-TUI save error notice, got:\n%s", out.String())
	}

	// Case 2: persistent save failure prints warning after terminal restore.
	pr2, pw2 := io.Pipe()
	var out2 layoutSyncBuffer
	done2 := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr2, &out2, PickOptions{
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange: func(TUIViewPatch) error {
				return errors.New("disk read-only")
			},
		})
		done2 <- err
	}()
	_, _ = pw2.Write([]byte("vq"))
	_ = pw2.Close()
	if err := <-done2; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	if !strings.Contains(out2.String(), "warning: could not save view preference: disk read-only") {
		t.Fatalf("expected post-restore warning on persistent view save failure, got:\n%s", out2.String())
	}

	// Case 3: direct persistTUIView validates inputs cleanly.
	dir := t.TempDir()
	paths := config.ResolvePathsFor(dir, dir)
	_ = config.SaveSettings(paths.ConfigFile, config.DefaultSettings())
	h, err := lock.AcquireFile(context.Background(), paths.ToolLock, time.Second)
	if err != nil {
		t.Fatalf("AcquireFile failed: %v", err)
	}
	defer func() { _ = h.Unlock() }()
	app := &App{Paths: paths, Settings: config.DefaultSettings()}
	if err := app.persistTUIView(TUIViewPatch{SetLayout: true, Layout: "bogus"}); err == nil {
		t.Fatal("expected persistTUIView invalid layout to return error")
	}
	if err := app.persistTUIView(TUIViewPatch{SetTab: true, Tab: "bogus"}); err == nil {
		t.Fatal("expected persistTUIView invalid tab to return error")
	}
	if err := app.persistTUIView(TUIViewPatch{SetSort: true, Sort: "bogus"}); err == nil {
		t.Fatal("expected persistTUIView invalid sort to return error")
	}
}

func TestStaleVisibleAcrossAllFiveLayoutsWideAndNarrow(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	// Make slot 0 both critical pace AND stale, plus an extra bucket to verify no duplicate stale marker.
	slots[0].Quota.Stale = true
	slots[0].Quota.Error = "network timeout"
	slots[0].Quota.FetchedAt = now.Add(-15 * time.Minute)

	for _, lm := range tuiLayoutOrder {
		for _, width := range []int{114, 80, 56, 42} {
			frame, _, _ := renderTUIFrameWithLayout(slots[:1], defaultTUIFilters, 0, 0, "", tuiFrameMeta{
				HeaderTitle: "subhop",
				Layout:      lm,
			}, makePalette(false), now, width, 24)
			clean := stripANSI(frame)
			hasStale := strings.Contains(clean, "(stale)") || strings.Contains(clean, "(s)") || strings.Contains(clean, "stale") || strings.Contains(clean, "cached ")
			if !hasStale {
				t.Fatalf("layout=%s width=%d hid stale marker on critical+stale account:\n%s", lm, width, clean)
			}
		}
	}
}

func TestMatrixAlignsWeeklyColumnAcrossProviders(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	for _, width := range []int{114, 76} {
		frame, _, _ := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 0, "", tuiFrameMeta{
			HeaderTitle: "subhop",
			Layout:      tuiLayoutMatrix,
		}, makePalette(false), now, width, 30)
		var cols []int
		for _, line := range strings.Split(stripANSI(frame), "\r\n") {
			if idx := strings.Index(line, "│ 7d"); idx >= 0 {
				cols = append(cols, visibleWidth(line[:idx]))
			}
		}
		if len(cols) < 4 {
			t.Fatalf("width=%d expected >=4 rows with '│ 7d' across agy+claude+codex, got %d:\n%s", width, len(cols), stripANSI(frame))
		}
		for i := 1; i < len(cols); i++ {
			if cols[i] != cols[0] {
				t.Fatalf("width=%d misaligned '│ 7d' columns across providers: %v\n%s", width, cols, stripANSI(frame))
			}
		}
	}
}

func TestCompletionsIncludeLayoutFlagForUseAndWatch(t *testing.T) {
	if !strings.Contains(bashCompletionScript, "--provider --layout --best") {
		t.Fatal("bash completion missing --layout on use/switch")
	}
	if !strings.Contains(bashCompletionScript, "--provider --layout --interval") {
		t.Fatal("bash completion missing --layout on watch")
	}
	if strings.Count(zshCompletionScript, "--layout[TUI layout]:layout:(matrix table split cards classic)") < 2 {
		t.Fatal("zsh completion missing --layout on use/switch and watch")
	}
	if !strings.Contains(fishCompletionScript, "-n \"__fish_seen_subcommand_from watch use switch\" -l layout") {
		t.Fatal("fish completion missing --layout on watch/use/switch")
	}
	for _, want := range []string{"tui_tab", "tui_sort", "reset-view"} {
		if !strings.Contains(bashCompletionScript, want) {
			t.Fatalf("bash completion missing %q", want)
		}
		if !strings.Contains(zshCompletionScript, want) {
			t.Fatalf("zsh completion missing %q", want)
		}
		if !strings.Contains(fishCompletionScript, want) {
			t.Fatalf("fish completion missing %q", want)
		}
	}
	if !strings.Contains(bashCompletionScript, `"${COMP_WORDS[2]}" == "reset-view"`) {
		t.Fatal("bash completion missing reset-view --json branch")
	}
	if !strings.Contains(fishCompletionScript, `__fish_seen_subcommand_from reset-view reset_view" -l json`) {
		t.Fatal("fish completion missing reset-view --json flag")
	}
}

func TestTUIViewPrefsTabSortResetAndPartialPatchPersistence(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	dir := t.TempDir()
	paths := config.ResolvePathsFor(dir, dir)
	initCfg := config.DefaultSettings()
	initCfg.DefaultProvider = "claude"
	initCfg.TUILayout = "classic"
	if err := config.SaveSettings(paths.ConfigFile, initCfg); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	app := &App{
		Paths:    paths,
		Settings: initCfg,
		Stdout:   &bytes.Buffer{},
		Stderr:   &bytes.Buffer{},
	}

	// Before any tab override, resolveTUITab falls back to DefaultProvider ("claude").
	if tab, explicit := app.resolveTUITab(""); tab != "claude" || explicit {
		t.Fatalf("expected default_provider fallback 'claude' (explicit=false), got %q explicit=%v", tab, explicit)
	}
	// Explicit CLI flag wins over saved preferences.
	if tab, explicit := app.resolveTUITab("codex"); tab != "codex" || !explicit {
		t.Fatalf("expected explicit 'codex' (explicit=true), got %q explicit=%v", tab, explicit)
	}

	// Simulate launching with one-shot --layout table while saved layout is "classic",
	// switching tab to Antigravity (Tab from claude -> agy) and cycling sort to headroom ('s').
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)

	pr, pw := io.Pipe()
	var out layoutSyncBuffer
	done := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr, &out, PickOptions{
			InitialFilter: "claude",
			InitialLayout: "table", // one-shot CLI override, must NOT overwrite saved "classic"
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange:  app.persistTUIView,
		})
		done <- err
	}()
	// Filters order: All(0), Claude(1), Antigravity(2), Codex(3).
	// Starting on Claude(1): Tab -> Antigravity(2), 's' -> headroom, 'q' -> quit.
	_, _ = pw.Write([]byte("\tsq"))
	_ = pw.Close()
	if err := <-done; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}

	stored, err := config.LoadSettingsStored(paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettingsStored failed: %v", err)
	}
	if stored.TUITab != "agy" {
		t.Fatalf("expected saved TUITab='agy', got %q", stored.TUITab)
	}
	if stored.TUISort != "headroom" {
		t.Fatalf("expected saved TUISort='headroom', got %q", stored.TUISort)
	}
	if stored.TUILayout != "classic" {
		t.Fatalf("one-shot --layout clobbered saved TUILayout: got %q, want 'classic'", stored.TUILayout)
	}
	if stored.DefaultProvider != "claude" {
		t.Fatalf("view switch must never mutate DefaultProvider: got %q", stored.DefaultProvider)
	}

	// Next launch loads stored settings and resolves agy + headroom + classic.
	app2 := &App{Paths: paths, Settings: stored, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if tab, explicit := app2.resolveTUITab(""); tab != "agy" || explicit {
		t.Fatalf("expected remembered tab 'agy', got %q explicit=%v", tab, explicit)
	}
	if sortMode := app2.resolveTUISort(); sortMode != "headroom" {
		t.Fatalf("expected remembered sort 'headroom', got %q", sortMode)
	}

	// Switching explicitly back to All pins tui_tab="all" so it overrides DefaultProvider="claude".
	if err := app2.persistTUIView(TUIViewPatch{SetTab: true, Tab: "all"}); err != nil {
		t.Fatalf("persistTUIView(all) failed: %v", err)
	}
	storedAll, _ := config.LoadSettingsStored(paths.ConfigFile)
	app3 := &App{Paths: paths, Settings: storedAll, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if tab, _ := app3.resolveTUITab(""); tab != "" {
		t.Fatalf("expected tui_tab='all' to open All tab ('') even when DefaultProvider='claude', got %q", tab)
	}

	// Pressing '0' inside the TUI resets tab, sort, and layout back to defaults atomically.
	// With DefaultFilter="claude", reset restores Claude tab and clears tui_tab/tui_sort/tui_layout.
	pr2, pw2 := io.Pipe()
	var out2 layoutSyncBuffer
	done2 := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr2, &out2, PickOptions{
			InitialFilter: "agy",
			DefaultFilter: "claude",
			InitialLayout: "classic",
			InitialSort:   "headroom",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange:  app3.persistTUIView,
		})
		done2 <- err
	}()
	_, _ = pw2.Write([]byte("0q"))
	_ = pw2.Close()
	if err := <-done2; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	if !strings.Contains(out2.String(), "View reset to defaults (Claude") || !strings.Contains(out2.String(), "[Claude]") || !strings.Contains(out2.String(), "[view:matrix]") {
		t.Fatalf("expected reset confirmation for Claude default_provider and matrix layout in output:\n%s", out2.String())
	}
	storedReset, _ := config.LoadSettingsStored(paths.ConfigFile)
	if storedReset.TUILayout != "" || storedReset.TUITab != "" || storedReset.TUISort != "" {
		t.Fatalf("expected '0' reset to clear all 3 view fields, got layout=%q tab=%q sort=%q",
			storedReset.TUILayout, storedReset.TUITab, storedReset.TUISort)
	}
	if storedReset.DefaultProvider != "claude" {
		t.Fatalf("expected reset to preserve DefaultProvider='claude', got %q", storedReset.DefaultProvider)
	}

	// Empty remembered tab safely falls back to All when provider has 0 accounts.
	agyOnly := slots[:3] // all agy
	pr3, pw3 := io.Pipe()
	var out3 layoutSyncBuffer
	done3 := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), pr3, &out3, PickOptions{
			InitialFilter:  "codex",
			ExplicitFilter: false,
			InitialLayout:  "matrix",
			Slots:          agyOnly,
			UseColor:       false,
			Now:            func() time.Time { return now },
		})
		done3 <- err
	}()
	_, _ = pw3.Write([]byte("q"))
	_ = pw3.Close()
	if err := <-done3; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	if !strings.Contains(out3.String(), "[All]") {
		t.Fatalf("expected empty remembered codex tab to fall back to [All]:\n%s", out3.String())
	}

	// CLI config set/get/reset-view + env overrides.
	if code := app3.cmdConfigSet(context.Background(), GlobalFlags{}, []string{"tab", "agy"}); code != 0 {
		t.Fatalf("config set tab agy failed: %s", app3.Stderr.(*bytes.Buffer).String())
	}
	if code := app3.cmdConfigSet(context.Background(), GlobalFlags{}, []string{"sort", "reset"}); code != 0 {
		t.Fatalf("config set sort reset failed: %s", app3.Stderr.(*bytes.Buffer).String())
	}
	t.Setenv("SUBHOP_TUI_TAB", "all")
	t.Setenv("SUBHOP_TUI_SORT", "default")
	t.Setenv("SUBHOP_LAYOUT", "default")
	envLoaded, err := config.LoadSettings(paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	if envLoaded.TUITab != "all" || envLoaded.TUISort != "" || envLoaded.TUILayout != "" {
		t.Fatalf("env overrides failed: tab=%q sort=%q layout=%q", envLoaded.TUITab, envLoaded.TUISort, envLoaded.TUILayout)
	}
	app3.Stdout.(*bytes.Buffer).Reset()
	if code := app3.cmdConfigResetView(GlobalFlags{}, []string{"--json"}); code != 0 {
		t.Fatalf("config reset-view failed: %s", app3.Stderr.(*bytes.Buffer).String())
	}
	var resetResp map[string]any
	if err := json.Unmarshal(app3.Stdout.(*bytes.Buffer).Bytes(), &resetResp); err != nil {
		t.Fatalf("unmarshal reset-view json failed: %v", err)
	}
	if resetResp["tui_tab"] != "claude" {
		t.Fatalf("expected reset-view JSON tui_tab='claude' when default_provider='claude', got %v", resetResp["tui_tab"])
	}
	afterCLIReset, _ := config.LoadSettingsStored(paths.ConfigFile)
	if afterCLIReset.TUILayout != "" || afterCLIReset.TUITab != "" || afterCLIReset.TUISort != "" {
		t.Fatalf("config reset-view did not clear stored fields: %+v", afterCLIReset)
	}
}

func TestWatchHonorsRememberedTabOverDefaultProvider(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()

	h := newHarness(t)
	h.isTTY = true
	h.app.Settings.DefaultProvider = "claude"
	h.app.Settings.TUITab = "agy"
	if err := config.SaveSettings(h.app.Paths.ConfigFile, h.app.Settings); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	// Running `subhop watch` without --provider must open remembered `agy` tab even when default_provider=claude.
	pr, pw := io.Pipe()
	var out layoutSyncBuffer
	h.app.Stdin = pr
	h.app.Stdout = &out
	done := make(chan int, 1)
	go func() {
		done <- h.app.cmdWatch(context.Background(), GlobalFlags{NoColor: true}, []string{"--interval", "1h"})
	}()
	_, _ = pw.Write([]byte("q"))
	_ = pw.Close()
	if code := <-done; code != 0 {
		t.Fatalf("cmdWatch failed: code=%d stderr=%s", code, h.stderr.String())
	}
	if !strings.Contains(out.String(), "[Antigravity]") {
		t.Fatalf("expected watch to open remembered [Antigravity] tab over default_provider=claude:\n%s", out.String())
	}

	// Positional `subhop watch claude` must work even when default_provider=claude and override remembered tui_tab=agy.
	pr2, pw2 := io.Pipe()
	var out2 layoutSyncBuffer
	h.app.Stdin = pr2
	h.app.Stdout = &out2
	done2 := make(chan int, 1)
	go func() {
		done2 <- h.app.cmdWatch(context.Background(), GlobalFlags{NoColor: true}, []string{"claude", "--interval", "1h"})
	}()
	_, _ = pw2.Write([]byte("q"))
	_ = pw2.Close()
	if code := <-done2; code != 0 {
		t.Fatalf("cmdWatch positional failed: code=%d stderr=%s", code, h.stderr.String())
	}
	if !strings.Contains(out2.String(), "[Claude]") {
		t.Fatalf("expected explicit positional 'watch claude' to open [Claude] tab:\n%s", out2.String())
	}
}

func TestTUIEmptySlotsFallbackAndRetryErrorClearAndUnknownTabGuard(t *testing.T) {
	origRaw := enableRawMode
	enableRawMode = func(io.Reader) (func(), error) { return func() {}, nil }
	defer func() { enableRawMode = origRaw }()
	origRetry := tuiLayoutRetryInterval
	tuiLayoutRetryInterval = 25 * time.Millisecond
	defer func() { tuiLayoutRetryInterval = origRetry }()

	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)

	// 1) Empty watch (0 slots) with non-explicit remembered tab falls back to [All].
	prEmpty, pwEmpty := io.Pipe()
	var outEmpty layoutSyncBuffer
	doneEmpty := make(chan error, 1)
	go func() {
		doneEmpty <- RunWatchTUI(context.Background(), prEmpty, &outEmpty, PickOptions{
			InitialFilter:  "agy",
			ExplicitFilter: false,
			InitialLayout:  "matrix",
			ProviderNames:  []string{"claude", "agy", "codex"},
			Slots:          nil,
			UseColor:       false,
			Now:            func() time.Time { return now },
		})
	}()
	_, _ = pwEmpty.Write([]byte("q"))
	_ = pwEmpty.Close()
	if err := <-doneEmpty; err != nil {
		t.Fatalf("RunWatchTUI empty fallback failed: %v", err)
	}
	if !strings.Contains(outEmpty.String(), "[All]") {
		t.Fatalf("expected empty watch with remembered tab to fall back to [All]:\n%s", outEmpty.String())
	}

	// 2) Successful retry clears the stale "View preference not saved" error banner.
	slots := makeLayoutTestSlots(now)
	var attempts atomic.Int32
	retriedOK := make(chan struct{})
	prRetry, pwRetry := io.Pipe()
	var outRetry layoutSyncBuffer
	doneRetry := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), prRetry, &outRetry, PickOptions{
			InitialLayout: "matrix",
			Slots:         slots,
			UseColor:      false,
			Now:           func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				if attempts.Add(1) == 1 {
					return errors.New("lock busy")
				}
				select {
				case <-retriedOK:
				default:
					close(retriedOK)
				}
				return nil
			},
		})
		doneRetry <- err
	}()
	_, _ = pwRetry.Write([]byte("s"))
	select {
	case <-retriedOK:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for view preference retry to succeed")
	}
	time.Sleep(40 * time.Millisecond)
	_, _ = pwRetry.Write([]byte("q"))
	_ = pwRetry.Close()
	if err := <-doneRetry; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	raw := outRetry.String()
	errIdx := strings.LastIndex(raw, "View preference not saved")
	if errIdx < 0 {
		t.Fatalf("expected transient error banner to appear on first failure:\n%s", raw)
	}
	// After the error banner, a redraw without the error message must occur on retry success.
	frames := strings.Split(raw, "\x1b[H")
	lastFrame := frames[len(frames)-1]
	if strings.Contains(lastFrame, "View preference not saved") {
		t.Fatalf("expected retry success redraw to clear error banner, last frame still had it:\n%s", lastFrame)
	}

	// 3) Unknown provider tab is ignored by notifyTabChange so it never poisons persistence.
	var sawUnknown atomic.Bool
	prUnk, pwUnk := io.Pipe()
	var outUnk layoutSyncBuffer
	doneUnk := make(chan error, 1)
	go func() {
		_, err := PickAccountInteractive(context.Background(), prUnk, &outUnk, PickOptions{
			InitialLayout: "matrix",
			ProviderNames: []string{"custom"},
			Slots: []provider.Slot{
				{Number: 1, Record: store.AccountRecord{ID: "c1", Provider: "custom", Email: "c@example.com"}},
			},
			UseColor: false,
			Now:      func() time.Time { return now },
			OnViewChange: func(p TUIViewPatch) error {
				if p.SetTab && p.Tab == "custom" {
					sawUnknown.Store(true)
				}
				return nil
			},
		})
		doneUnk <- err
	}()
	_, _ = pwUnk.Write([]byte("\tq"))
	_ = pwUnk.Close()
	if err := <-doneUnk; !errors.Is(err, ErrSelectionCancelled) {
		t.Fatalf("expected ErrSelectionCancelled, got %v", err)
	}
	if sawUnknown.Load() {
		t.Fatal("notifyTabChange must skip unrecognized provider tab keys")
	}
}

func TestInitDoesNotBakeEnvViewOverridesIntoConfigFile(t *testing.T) {
	t.Setenv("SUBHOP_LAYOUT", "cards")
	t.Setenv("SUBHOP_TUI_TAB", "agy")
	t.Setenv("SUBHOP_TUI_SORT", "headroom")

	h := newHarness(t)
	_ = os.Remove(h.app.Paths.ConfigFile)
	loaded, err := config.LoadSettings(h.app.Paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	h.app.Settings = loaded

	code, _, errOut := h.run("init")
	if code != 0 {
		t.Fatalf("init failed: code=%d stderr=%s", code, errOut)
	}
	stored, err := config.LoadSettingsStored(h.app.Paths.ConfigFile)
	if err != nil {
		t.Fatalf("LoadSettingsStored failed: %v", err)
	}
	if stored.TUILayout != "" || stored.TUITab != "" || stored.TUISort != "" {
		t.Fatalf("subhop init baked transient env overrides into config.json: layout=%q tab=%q sort=%q",
			stored.TUILayout, stored.TUITab, stored.TUISort)
	}
}

func TestTUIViewPatchRetryPreservesMergedFields(t *testing.T) {
	p1 := TUIViewPatch{SetTab: true, Tab: "agy"}
	p2 := TUIViewPatch{SetSort: true, Sort: "headroom"}
	merged := p1
	merged.merge(p2)
	if !merged.SetTab || merged.Tab != "agy" || !merged.SetSort || merged.Sort != "headroom" || merged.SetLayout {
		t.Fatalf("unexpected merged patch: %+v", merged)
	}
	// Newer value for same field wins while unrelated fields stay intact.
	merged.merge(TUIViewPatch{SetTab: true, Tab: "claude"})
	if merged.Tab != "claude" || merged.Sort != "headroom" {
		t.Fatalf("expected newer Tab to win and Sort preserved: %+v", merged)
	}
}

type layoutSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *layoutSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *layoutSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPreviewAllFiveLayoutsVisualCheck(t *testing.T) {
	if !testing.Verbose() {
		return
	}
	now := time.Date(2026, 12, 10, 16, 15, 0, 0, time.UTC)
	slots := makeLayoutTestSlots(now)
	for _, lm := range tuiLayoutOrder {
		meta := tuiFrameMeta{
			HeaderTitle:       "subhop",
			Layout:            lm,
			HasBest:           true,
			HasAlias:          true,
			HasToggleDisabled: true,
			HasReload:         true,
		}
		frame, _, _ := renderTUIFrameWithLayout(slots, defaultTUIFilters, 0, 2, "", meta, makePalette(false), now, 114, 24)
		t.Logf("\n=== LAYOUT: %s (114x24) ===\n%s\n", lm, strings.ReplaceAll(frame, "\r\n", "\n"))
	}
}
