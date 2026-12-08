package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/atbe/cliswap/internal/provider"
)

type palette struct {
	reset string
	bold  string
	dim   string
	green string
	amber string
	red   string
	cyan  string
	gray  string
}

func makePalette(color bool) palette {
	if !color {
		return palette{}
	}
	return palette{
		reset: "\x1b[0m",
		bold:  "\x1b[1m",
		dim:   "\x1b[2m",
		green: "\x1b[32m",
		amber: "\x1b[33m",
		red:   "\x1b[31m",
		cyan:  "\x1b[36m",
		gray:  "\x1b[90m",
	}
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`ya29\.[A-Za-z0-9._-]{8,}`),
	regexp.MustCompile(`1//[A-Za-z0-9._-]{8,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}`),
	regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`cliswap-enc:v1:[A-Za-z0-9+/=]{12,}`),
}

// ScrubSecrets redacts token-shaped patterns from strings before rendering errors or logs.
func ScrubSecrets(s string) string {
	out := s
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, "[REDACTED]")
	}
	return out
}

// ScrubError returns a redacted error message suitable for user-facing stderr or JSON output.
func ScrubError(err error) string {
	if err == nil {
		return ""
	}
	return ScrubSecrets(err.Error())
}

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintf(w, "{\"error\":%q}\n", ScrubError(err))
		return 1
	}
	return 0
}

// RenderQuotaBar renders a 10-cell bar representing remaining percentage [0..100].
func RenderQuotaBar(remPct float64, p palette) string {
	clamped := remPct
	if clamped < 0 {
		clamped = 0
	}
	if clamped > 100 {
		clamped = 100
	}
	filled := int(math.Round(clamped / 10.0))
	if filled < 0 {
		filled = 0
	}
	if filled > 10 {
		filled = 10
	}
	bar := strings.Repeat("#", filled) + strings.Repeat("-", 10-filled)
	col := p.green
	if clamped < 20 {
		col = p.red
	} else if clamped < 50 {
		col = p.amber
	}
	return fmt.Sprintf("%s[%s] %3.0f%%%s", col, bar, clamped, p.reset)
}

// FormatCountdown formats a future reset time as a compact relative countdown.
func FormatCountdown(t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	d := t.Sub(now)
	if d <= 0 {
		return "soon"
	}
	if d < time.Minute {
		return "<1m"
	}
	hours := int(d.Hours())
	mins := int(d.Minutes()) % 60
	if hours >= 48 {
		days := hours / 24
		remHours := hours % 24
		if remHours == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd%dh", days, remHours)
	}
	if hours > 0 {
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func formatBucketSummary(q *provider.QuotaSnapshot, window string, now time.Time) string {
	if q == nil {
		return "-"
	}
	var best *provider.Bucket
	for i := range q.Buckets {
		b := &q.Buckets[i]
		if b.Window != window {
			continue
		}
		if best == nil || b.RemainingPct < best.RemainingPct {
			best = b
		}
	}
	if best == nil {
		return "-"
	}
	reset := FormatCountdown(best.ResetsAt, now)
	if reset == "-" {
		return fmt.Sprintf("%.0f%%", best.RemainingPct)
	}
	return fmt.Sprintf("%.0f%% (%s)", best.RemainingPct, reset)
}

func accountDisplayName(alias, email, id string) string {
	if alias != "" && email != "" {
		return fmt.Sprintf("%s (%s)", alias, email)
	}
	if alias != "" {
		return alias
	}
	if email != "" {
		return email
	}
	return id
}
