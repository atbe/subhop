package rank

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// PaceStatus classifies how fast a quota bucket is being consumed relative to
// a sustainable linear burn across its window.
type PaceStatus string

const (
	PaceUnknown  PaceStatus = "unknown"
	PaceSurplus  PaceStatus = "surplus"
	PaceOnPace   PaceStatus = "on-pace"
	PaceFast     PaceStatus = "fast"
	PaceCritical PaceStatus = "critical"

	minPaceElapsedFrac = 0.01 // ignore noisy <1% window starts for exhaustion extrapolation
)

// PaceInfo summarizes burn-rate status for a single quota window.
type PaceInfo struct {
	Window               string         `json:"window,omitempty"`
	ElapsedFrac          float64        `json:"elapsed_frac"`
	ExpectedRemainingPct float64        `json:"expected_remaining_pct"`
	DeltaPct             float64        `json:"delta_pct"`
	Status               PaceStatus     `json:"status"`
	EstExhaustIn         *time.Duration `json:"est_exhaust_in,omitempty"`
}

func windowDuration(window string) (time.Duration, bool) {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "5h":
		return 5 * time.Hour, true
	case "weekly", "7d":
		return 7 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

// ComputePace evaluates burn rate for a quota bucket against a linear schedule.
// It is pure and deterministic.
func ComputePace(remainingPct float64, window string, resetsAt *time.Time, now time.Time) PaceInfo {
	normWin := strings.ToLower(strings.TrimSpace(window))
	if resetsAt == nil || resetsAt.IsZero() || math.IsNaN(remainingPct) || math.IsInf(remainingPct, 0) {
		return PaceInfo{Window: normWin, Status: PaceUnknown}
	}
	winDur, ok := windowDuration(normWin)
	if !ok {
		return PaceInfo{Window: normWin, Status: PaceUnknown}
	}

	timeLeft := resetsAt.Sub(now)
	if timeLeft <= 0 {
		return PaceInfo{Window: normWin, Status: PaceUnknown}
	}

	rem := remainingPct
	if rem < 0 {
		rem = 0
	}
	if rem > 100 {
		rem = 100
	}

	elapsed := winDur - timeLeft
	if elapsed < 0 {
		elapsed = 0
	}
	elapsedFrac := float64(elapsed) / float64(winDur)
	if elapsedFrac > 1 {
		elapsedFrac = 1
	}

	expectedRem := (1.0 - elapsedFrac) * 100.0
	delta := rem - expectedRem

	status := PaceOnPace
	switch {
	case rem <= 0:
		status = PaceCritical
	case delta >= 10.0:
		status = PaceSurplus
	case delta <= -25.0 || (rem <= 10.0 && delta < -5.0):
		status = PaceCritical
	case delta <= -10.0:
		status = PaceFast
	}

	var estExhaust *time.Duration
	// Extrapolate time-to-zero only when burning faster than sustainable and
	// past the initial 1% noise floor so early starts never divide by ~0.
	if elapsedFrac >= minPaceElapsedFrac && rem > 0 && delta < 0 {
		usedPct := 100.0 - rem
		if usedPct > 0 {
			est := time.Duration(float64(elapsed) * (rem / usedPct))
			if est < time.Second {
				est = time.Second
			}
			if est > timeLeft {
				est = timeLeft
			}
			estExhaust = &est
		}
	}

	return PaceInfo{
		Window:               normWin,
		ElapsedFrac:          math.Round(elapsedFrac*10000) / 10000,
		ExpectedRemainingPct: math.Round(expectedRem*100) / 100,
		DeltaPct:             math.Round(delta*100) / 100,
		Status:               status,
		EstExhaustIn:         estExhaust,
	}
}

// FormatPaceBadge returns a compact human-readable pace cue (e.g. "fast ~1h40m left",
// "surplus"), or empty string when on-pace or unknown.
func (p PaceInfo) FormatPaceBadge() string {
	switch p.Status {
	case PaceSurplus:
		return "surplus"
	case PaceFast:
		if p.EstExhaustIn != nil && *p.EstExhaustIn > 0 {
			return fmt.Sprintf("fast ~%s left", formatPaceDuration(*p.EstExhaustIn))
		}
		return "fast"
	case PaceCritical:
		if p.EstExhaustIn != nil && *p.EstExhaustIn > 0 {
			return fmt.Sprintf("critical ~%s left", formatPaceDuration(*p.EstExhaustIn))
		}
		return "critical"
	default:
		return ""
	}
}

func formatPaceDuration(d time.Duration) string {
	if d < time.Minute {
		return "<1m"
	}
	totalMins := int(math.Round(d.Minutes()))
	if totalMins < 1 {
		return "<1m"
	}
	hours := totalMins / 60
	mins := totalMins % 60
	if hours >= 48 {
		days := hours / 24
		remH := hours % 24
		if remH == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd%dh", days, remH)
	}
	if hours > 0 {
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}
