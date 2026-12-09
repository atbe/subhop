package rank

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestComputePaceWindowsAndStatuses(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	t.Run("5h window fast burn estimates exhaustion accurately", func(t *testing.T) {
		// 2h30m elapsed (50%), expected remaining 50%, actual 40% -> used 60% in 2h30m -> 40/60 * 2h30m = 1h40m.
		reset := now.Add(2*time.Hour + 30*time.Minute)
		p := ComputePace(40, "5h", &reset, now)
		if p.Status != PaceFast {
			t.Fatalf("status = %q, want %q (%+v)", p.Status, PaceFast, p)
		}
		if p.ElapsedFrac != 0.5 {
			t.Fatalf("elapsed = %v, want 0.5", p.ElapsedFrac)
		}
		if p.ExpectedRemainingPct != 50 {
			t.Fatalf("expected = %v, want 50", p.ExpectedRemainingPct)
		}
		if p.DeltaPct != -10 {
			t.Fatalf("delta = %v, want -10", p.DeltaPct)
		}
		if p.EstExhaustIn == nil {
			t.Fatal("expected non-nil EstExhaustIn")
		}
		wantDur := time.Hour + 40*time.Minute
		if diff := (*p.EstExhaustIn - wantDur).Abs(); diff > time.Second {
			t.Fatalf("EstExhaustIn = %v, want ~%v", *p.EstExhaustIn, wantDur)
		}
		if badge := p.FormatPaceBadge(); badge != "fast ~1h40m left" {
			t.Fatalf("FormatPaceBadge() = %q, want %q", badge, "fast ~1h40m left")
		}
	})

	t.Run("weekly and 7d alias surplus and critical", func(t *testing.T) {
		// 3.5d elapsed (50%), expected 50%.
		reset := now.Add(84 * time.Hour)
		surplus := ComputePace(80, "weekly", &reset, now)
		if surplus.Status != PaceSurplus || surplus.EstExhaustIn != nil {
			t.Fatalf("expected surplus with nil EstExhaustIn, got %+v", surplus)
		}
		if got := surplus.FormatPaceBadge(); got != "surplus" {
			t.Fatalf("surplus badge = %q, want %q", got, "surplus")
		}

		// 7d alias: 20% remaining at 50% elapsed -> delta -30% -> critical, est = 84h * (20/80) = 21h.
		crit := ComputePace(20, "7d", &reset, now)
		if crit.Status != PaceCritical || crit.EstExhaustIn == nil {
			t.Fatalf("expected critical with EstExhaustIn, got %+v", crit)
		}
		if got := crit.FormatPaceBadge(); got != "critical ~21h left" {
			t.Fatalf("critical badge = %q, want %q", got, "critical ~21h left")
		}
	})

	t.Run("on-pace hides badge", func(t *testing.T) {
		reset := now.Add(2*time.Hour + 30*time.Minute)
		p := ComputePace(52, "5h", &reset, now)
		if p.Status != PaceOnPace {
			t.Fatalf("status = %q, want on-pace", p.Status)
		}
		if badge := p.FormatPaceBadge(); badge != "" {
			t.Fatalf("expected empty badge for on-pace, got %q", badge)
		}
	})

	t.Run("noisy under 1 percent elapsed omits EstExhaustIn", func(t *testing.T) {
		// 30s into a 5h window (0.167% elapsed), burned 15% -> delta -14.83% (fast),
		// but EstExhaustIn MUST be nil so tiny elapsed durations never produce noisy projections.
		reset := now.Add(5*time.Hour - 30*time.Second)
		p := ComputePace(85, "5h", &reset, now)
		if p.Status != PaceFast {
			t.Fatalf("status = %q, want fast (%+v)", p.Status, p)
		}
		if p.EstExhaustIn != nil {
			t.Fatalf("expected nil EstExhaustIn for <1%% elapsed, got %v", *p.EstExhaustIn)
		}
		if badge := p.FormatPaceBadge(); badge != "fast" {
			t.Fatalf("badge = %q, want %q", badge, "fast")
		}
	})

	t.Run("depleted 0 percent is critical without 0m left", func(t *testing.T) {
		reset := now.Add(2 * time.Hour)
		p := ComputePace(0, "5h", &reset, now)
		if p.Status != PaceCritical || p.EstExhaustIn != nil {
			t.Fatalf("expected critical with nil EstExhaustIn at 0%%, got %+v", p)
		}
		if badge := p.FormatPaceBadge(); badge != "critical" {
			t.Fatalf("badge = %q, want %q", badge, "critical")
		}
	})

	t.Run("invalid and expired inputs return unknown and empty badge", func(t *testing.T) {
		past := now.Add(-1 * time.Minute)
		future := now.Add(2 * time.Hour)
		cases := []PaceInfo{
			ComputePace(50, "5h", nil, now),
			ComputePace(50, "5h", &time.Time{}, now),
			ComputePace(50, "5h", &past, now),
			ComputePace(50, "other", &future, now),
			ComputePace(math.NaN(), "5h", &future, now),
			ComputePace(math.Inf(1), "5h", &future, now),
		}
		for i, c := range cases {
			if c.Status != PaceUnknown || c.FormatPaceBadge() != "" {
				t.Fatalf("case %d: expected unknown/empty, got %+v (badge=%q)", i, c, c.FormatPaceBadge())
			}
		}
	})

	t.Run("clock skew resetsAt beyond window clamps elapsed to 0 safely", func(t *testing.T) {
		skewed := now.Add(6 * time.Hour)
		p := ComputePace(95, "5h", &skewed, now)
		if p.ElapsedFrac != 0 || p.ExpectedRemainingPct != 100 || p.Status != PaceOnPace || p.EstExhaustIn != nil {
			t.Fatalf("unexpected skewed result: %+v", p)
		}
	})

	t.Run("multi-day exhaustion formatting", func(t *testing.T) {
		// 1d elapsed of 7d (14.29%), remaining 70% (used 30%) -> est = 1d * 70/30 = 56h = 2d8h.
		reset := now.Add(6 * 24 * time.Hour)
		p := ComputePace(70, "7d", &reset, now)
		if p.Status != PaceFast || p.EstExhaustIn == nil {
			t.Fatalf("expected fast with EstExhaustIn, got %+v", p)
		}
		if badge := p.FormatPaceBadge(); badge != "fast ~2d8h left" {
			t.Fatalf("badge = %q, want %q", badge, "fast ~2d8h left")
		}
		if d := formatPaceDuration(20 * time.Second); d != "<1m" {
			t.Fatalf("formatPaceDuration(20s) = %q, want <1m", d)
		}
		if d := formatPaceDuration(48 * time.Hour); d != "2d" {
			t.Fatalf("formatPaceDuration(48h) = %q, want 2d", d)
		}
		if d := formatPaceDuration(35 * time.Minute); !strings.EqualFold(d, "35m") {
			t.Fatalf("formatPaceDuration(35m) = %q, want 35m", d)
		}
	})
}
