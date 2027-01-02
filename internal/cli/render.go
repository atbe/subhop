package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
	"github.com/atbe/subhop/internal/store"
)

type palette struct {
	reset   string
	bold    string
	dim     string
	green   string
	amber   string
	red     string
	cyan    string
	magenta string
	blue    string
	gray    string
	inverse string
}

func makePalette(color bool) palette {
	if !color {
		return palette{}
	}
	return palette{
		reset:   "\x1b[0m",
		bold:    "\x1b[1m",
		dim:     "\x1b[2m",
		green:   "\x1b[32m",
		amber:   "\x1b[33m",
		red:     "\x1b[31m",
		cyan:    "\x1b[36m",
		magenta: "\x1b[35m",
		blue:    "\x1b[34m",
		gray:    "\x1b[90m",
		inverse: "\x1b[7m",
	}
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`xai-[A-Za-z0-9_-]{16,}`),
	regexp.MustCompile(`ya29\.[A-Za-z0-9._-]{8,}`),
	regexp.MustCompile(`1//[A-Za-z0-9._-]{8,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}`),
	regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`subhop-enc:v1:[A-Za-z0-9+/=]{12,}`),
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

// RenderQuotaBar renders a 10-cell color-coded progress bar representing remaining percentage [0..100].
func RenderQuotaBar(remPct float64, p palette) string {
	return RenderQuotaBarWidth(remPct, 10, p)
}

// RenderQuotaBarWidth renders a barWidth-cell color-coded progress bar representing remaining percentage [0..100].
func RenderQuotaBarWidth(remPct float64, barWidth int, p palette) string {
	if barWidth < 4 {
		barWidth = 4
	}
	clamped := remPct
	if clamped < 0 {
		clamped = 0
	}
	if clamped > 100 {
		clamped = 100
	}
	filled := int(math.Round(clamped * float64(barWidth) / 100.0))
	if filled < 0 {
		filled = 0
	}
	if filled > barWidth {
		filled = barWidth
	}
	col := p.green
	if clamped < 20 {
		col = p.red
	} else if clamped < 50 {
		col = p.amber
	}
	fullCells := strings.Repeat("█", filled)
	emptyCells := strings.Repeat("░", barWidth-filled)
	if p.reset == "" {
		return fmt.Sprintf("%s%s %3.0f%%", fullCells, emptyCells, clamped)
	}
	return fmt.Sprintf("%s%s%s%s%s %3.0f%%%s", col, fullCells, p.gray, emptyCells, col, clamped, p.reset)
}

// RenderProviderTag renders a color-coded provider badge (claude / agy / codex / grok).
func RenderProviderTag(prov string, p palette) string {
	name := strings.ToLower(strings.TrimSpace(prov))
	switch name {
	case "claude":
		return p.magenta + p.bold + "claude" + p.reset
	case "agy":
		return p.cyan + p.bold + "agy" + p.reset
	case "codex":
		return p.green + p.bold + "codex" + p.reset
	case "grok":
		return p.amber + p.bold + "grok" + p.reset
	default:
		return p.bold + name + p.reset
	}
}

// RenderPlanBadge renders a compact plan or auth tier tag (e.g. max, pro, consumer, gcp).
func RenderPlanBadge(plan, authMethod string, p palette) string {
	tag := strings.TrimSpace(plan)
	if tag == "" {
		tag = strings.TrimSpace(authMethod)
	}
	if tag == "" {
		return ""
	}
	return fmt.Sprintf("%s[%s]%s", p.dim, strings.ToLower(tag), p.reset)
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
		return fmt.Sprintf("%dd %dh", days, remHours)
	}
	if hours > 0 {
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

// FormatCompactCountdown formats a future reset time without internal spaces (e.g. "6d13h", "2h5m", "55m").
func FormatCompactCountdown(t *time.Time, now time.Time) string {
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

// truncateDisplayWidth truncates plain string s to fit within maxWidth terminal cells,
// appending an ellipsis when trimmed.
func truncateDisplayWidth(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if visibleWidth(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return "…"
	}
	var out strings.Builder
	used := 0
	limit := maxWidth - 1
	for _, r := range s {
		w := runeDisplayWidth(r)
		if used+w > limit {
			break
		}
		out.WriteRune(r)
		used += w
	}
	out.WriteRune('…')
	return out.String()
}

// FormatAge formats how long ago a timestamp occurred.
func FormatAge(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		secs := int(d.Seconds())
		if secs <= 5 {
			return "just now"
		}
		return fmt.Sprintf("%ds ago", secs)
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours())/24)
}

func isPayGoQuota(q *provider.QuotaSnapshot) bool {
	if q == nil {
		return false
	}
	plan := strings.ToLower(strings.TrimSpace(q.Plan))
	src := strings.ToLower(strings.TrimSpace(q.Source))
	return plan == "paygo" || plan == "gcp-paygo" || src == "paygo"
}

// sanitizePayGoQuota clears any synthetic per-model buckets left in
// usage-cache.json by older binaries for GCP Pay-As-You-Go accounts so UI
// and ranking layers treat them as pay-per-token across all models.
func sanitizePayGoQuota(acct store.AccountRecord, q *provider.QuotaSnapshot) {
	if q == nil {
		return
	}
	if !rank.IsPayGoAccount(acct) && !isPayGoQuota(q) {
		return
	}
	q.Plan = "paygo"
	q.Buckets = nil
	q.BindingRemPct = nil
	q.LimitingGroup = ""
	if strings.TrimSpace(q.Error) == "" {
		q.Source = "paygo"
	}
}

// FormatQuotaReason turns a missing, loading, stale, or failed QuotaSnapshot into a short actionable reason.
func FormatQuotaReason(q *provider.QuotaSnapshot, now time.Time) string {
	if q == nil {
		return "not fetched yet"
	}
	if q.Source == "loading" && len(q.Buckets) == 0 {
		return "loading live quota..."
	}
	if len(q.Buckets) == 0 && (strings.EqualFold(strings.TrimSpace(q.Plan), "api-key") || strings.EqualFold(strings.TrimSpace(q.Source), "api-key")) {
		if strings.Contains(strings.ToLower(q.Error), "chatgpt") {
			return "api-key (no chatgpt quota)"
		}
		return "api-key (pay-per-token)"
	}
	if isPayGoQuota(q) {
		if errReason := classifyQuotaError(q.Error, q.BackoffUntil, now); errReason != "" {
			return errReason
		}
		return "all models (pay-as-you-go)"
	}
	errReason := classifyQuotaError(q.Error, q.BackoffUntil, now)
	if len(q.Buckets) > 0 && q.Stale {
		base := "cached " + FormatAge(q.FetchedAt, now)
		if errReason != "" {
			return fmt.Sprintf("%s · %s", base, errReason)
		}
		if q.BackoffUntil != nil && now.Before(*q.BackoffUntil) {
			return fmt.Sprintf("%s · retry %s", base, FormatCountdown(q.BackoffUntil, now))
		}
		return base
	}
	if errReason != "" {
		return errReason
	}
	return "no quota data"
}

func classifyQuotaError(rawErr string, backoffUntil *time.Time, now time.Time) string {
	trimmed := strings.TrimSpace(rawErr)
	if trimmed == "" {
		return ""
	}
	errLow := strings.ToLower(ScrubSecrets(trimmed))
	switch {
	case strings.Contains(errLow, "429") || strings.Contains(errLow, "rate limit"):
		if backoffUntil != nil && now.Before(*backoffUntil) {
			return fmt.Sprintf("rate-limited (retry %s)", FormatCountdown(backoffUntil, now))
		}
		return "rate-limited"
	case strings.Contains(errLow, "setup-token") || strings.Contains(errLow, "user:inference"):
		return "setup-token (no usage scope)"
	case strings.Contains(errLow, "api-key accounts"):
		return "api-key (no chatgpt quota)"
	case strings.Contains(errLow, "oauth client discovery"):
		return "oauth client discovery failed"
	case strings.Contains(errLow, "401") || strings.Contains(errLow, "403") ||
		strings.Contains(errLow, "invalid_grant") || strings.Contains(errLow, "re-login") ||
		strings.Contains(errLow, "expired") || strings.Contains(errLow, "no access token"):
		return "re-auth needed"
	case strings.Contains(errLow, "deadline exceeded") || strings.Contains(errLow, "timeout"):
		return "timed out"
	case strings.Contains(errLow, "no such host") || strings.Contains(errLow, "connection refused") ||
		strings.Contains(errLow, "network") || strings.Contains(errLow, "dial tcp") ||
		strings.Contains(errLow, "unreachable") || strings.Contains(errLow, "eof"):
		return "offline"
	case strings.Contains(errLow, "agy binary not found"):
		return "agy CLI not found"
	case strings.Contains(errLow, "codex binary not found"):
		return "codex CLI not found"
	case strings.Contains(errLow, "grok binary not found"):
		return "grok CLI not found"
	case strings.Contains(errLow, "deferred by cache lease"):
		if backoffUntil != nil && now.Before(*backoffUntil) {
			return fmt.Sprintf("rate-limited (retry %s)", FormatCountdown(backoffUntil, now))
		}
		return "fetch in progress"
	default:
		clean := sanitizeSingleLine(ScrubSecrets(trimmed))
		return truncateDisplayWidth(clean, 44)
	}
}

// sanitizeSingleLine strips terminal escape sequences (CSI/OSC/ESC) and control characters,
// collapsing newlines and tabs into single spaces so untrusted status/error text cannot inject
// terminal escapes or break row-based hitbox geometry.
func sanitizeSingleLine(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	lastSpace := false
	for i := 0; i < len(s); {
		b := s[i]
		if b == 0x1b {
			if i+1 < len(s) && s[i+1] == '[' {
				i += 2
				for i < len(s) {
					ch := s[i]
					i++
					if ch >= '@' && ch <= '~' {
						break
					}
				}
				continue
			}
			if i+1 < len(s) && s[i+1] == ']' {
				i += 2
				for i < len(s) {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
				continue
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !lastSpace && out.Len() > 0 {
				out.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			continue
		}
		out.WriteRune(r)
		lastSpace = false
	}
	return strings.TrimSpace(out.String())
}

// RenderCompactSlotSummary renders a concise inline quota badge (e.g. "████░░ 76% 6d")
// for single-line collapsed account rows on short terminals.
func RenderCompactSlotSummary(q *provider.QuotaSnapshot, p palette, now time.Time) string {
	if q == nil || len(q.Buckets) == 0 || isPayGoQuota(q) {
		reason := FormatQuotaReason(q, now)
		col := p.amber
		if q == nil || q.Source == "loading" {
			col = p.dim
			if q != nil && q.Source == "loading" {
				reason = "loading…"
			}
		}
		return fmt.Sprintf("%s%s%s", col, truncateDisplayWidth(reason, 14), p.reset)
	}
	minIdx := 0
	for i := 1; i < len(q.Buckets); i++ {
		if q.Buckets[i].RemainingPct < q.Buckets[minIdx].RemainingPct ||
			(q.Buckets[i].RemainingPct == q.Buckets[minIdx].RemainingPct && q.Buckets[i].Window == "weekly" && q.Buckets[minIdx].Window != "weekly") {
			minIdx = i
		}
	}
	bar := RenderQuotaBarWidth(q.Buckets[minIdx].RemainingPct, 6, p)
	resetAt := q.Buckets[minIdx].ResetsAt
	if resetAt == nil || resetAt.IsZero() {
		for i := range q.Buckets {
			rt := q.Buckets[i].ResetsAt
			if rt == nil || rt.IsZero() {
				continue
			}
			if resetAt == nil || rt.Before(*resetAt) {
				resetAt = rt
			}
		}
	}
	if resetAt != nil {
		return fmt.Sprintf("%s %s%s%s", bar, p.dim, FormatCompactCountdown(resetAt, now), p.reset)
	}
	return bar
}

func terminalSize(out io.Writer, in io.Reader) (int, int) {
	if f, ok := out.(*os.File); ok {
		if w, h := platformTerminalSize(f.Fd()); w > 0 {
			return w, h
		}
	}
	if f, ok := in.(*os.File); ok {
		if w, h := platformTerminalSize(f.Fd()); w > 0 {
			return w, h
		}
	}
	w, h := 80, 0
	if cols := strings.TrimSpace(os.Getenv("COLUMNS")); cols != "" {
		if parsed, err := strconv.Atoi(cols); err == nil && parsed > 0 {
			w = parsed
		}
	}
	if rows := strings.TrimSpace(os.Getenv("LINES")); rows != "" {
		if parsed, err := strconv.Atoi(rows); err == nil && parsed > 0 {
			h = parsed
		}
	}
	return w, h
}

// runeDisplayWidth returns the terminal cell width (0, 1, or 2) of r.
func runeDisplayWidth(r rune) int {
	if r < 0x20 || (r >= 0x7f && r < 0xa0) {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		r == 0x231A || r == 0x231B ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x23E9 && r <= 0x23EC) ||
		r == 0x23F0 || r == 0x23F3 ||
		r == 0x25FD || r == 0x25FE ||
		r == 0x2614 || r == 0x2615 ||
		(r >= 0x2648 && r <= 0x2653) ||
		r == 0x267F || r == 0x2693 || r == 0x26A1 ||
		r == 0x26AA || r == 0x26AB ||
		r == 0x26BD || r == 0x26BE ||
		r == 0x26C4 || r == 0x26C5 ||
		r == 0x26CE || r == 0x26D4 || r == 0x26EA ||
		r == 0x26F2 || r == 0x26F3 || r == 0x26F5 ||
		r == 0x26FA || r == 0x26FD ||
		r == 0x2705 || r == 0x270A || r == 0x270B ||
		r == 0x2728 || r == 0x274C || r == 0x274E ||
		(r >= 0x2753 && r <= 0x2755) || r == 0x2757 ||
		(r >= 0x2795 && r <= 0x2797) ||
		r == 0x27B0 || r == 0x27BF ||
		r == 0x2B1B || r == 0x2B1C || r == 0x2B50 || r == 0x2B55 ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		r == 0x1F004 || r == 0x1F0CF || r == 0x1F18E ||
		(r >= 0x1F191 && r <= 0x1F19A) ||
		(r >= 0x1F201 && r <= 0x1F202) ||
		r == 0x1F21A || r == 0x1F22F ||
		(r >= 0x1F232 && r <= 0x1F23A) ||
		(r >= 0x1F250 && r <= 0x1F251) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}

// visibleWidth computes the visible terminal columns of s, ignoring ANSI CSI sequences
// and accounting for zero-width combining marks and double-width East Asian/emoji runes.
func visibleWidth(s string) int {
	width := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) {
				b := s[i]
				i++
				if b >= '@' && b <= '~' {
					break
				}
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		width += runeDisplayWidth(r)
	}
	return width
}

// wrappedLineRows returns how many physical rows a single logical line occupies at termWidth,
// matching VT100/DECAWM autowrap including double-width runes at the right margin.
func wrappedLineRows(line string, termWidth int) int {
	if termWidth < 1 {
		termWidth = 80
	}
	rows := 1
	col := 0
	for i := 0; i < len(line); {
		if line[i] == 0x1b && i+1 < len(line) && line[i+1] == '[' {
			i += 2
			for i < len(line) {
				b := line[i]
				i++
				if b >= '@' && b <= '~' {
					break
				}
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(line[i:])
		i += size
		w := runeDisplayWidth(r)
		if w == 0 {
			continue
		}
		if w > termWidth {
			w = termWidth
		}
		if col+w > termWidth {
			rows++
			col = w
		} else {
			col += w
		}
	}
	return rows
}

// physicalRows returns how many terminal rows lines occupy at termWidth columns,
// accounting for soft wrapping so ANSI cursor-up redraws never leave ghost lines.
func physicalRows(lines []string, termWidth int) int {
	if termWidth < 1 {
		termWidth = 80
	}
	total := 0
	for _, line := range lines {
		total += wrappedLineRows(line, termWidth)
	}
	return total
}

type quotaGroupRow struct {
	label  string
	fiveH  *provider.Bucket
	weekly *provider.Bucket
	other  []*provider.Bucket
}

func groupQuotaBuckets(prov string, buckets []provider.Bucket) []quotaGroupRow {
	var order []string
	byKey := make(map[string]*quotaGroupRow)

	addToGroup := func(key, label string, b provider.Bucket) {
		bCopy := b
		row, ok := byKey[key]
		if !ok {
			row = &quotaGroupRow{label: label}
			byKey[key] = row
			order = append(order, key)
		}
		switch bCopy.Window {
		case "5h":
			if row.fiveH == nil || bCopy.RemainingPct < row.fiveH.RemainingPct {
				row.fiveH = &bCopy
			}
		case "weekly":
			if row.weekly == nil || bCopy.RemainingPct < row.weekly.RemainingPct {
				row.weekly = &bCopy
			}
		default:
			row.other = append(row.other, &bCopy)
		}
	}

	if strings.EqualFold(prov, "agy") {
		for _, b := range buckets {
			idLow := strings.ToLower(b.ID)
			grpLow := strings.ToLower(b.Group)
			switch {
			case strings.HasPrefix(idLow, "gemini") || strings.Contains(grpLow, "gemini"):
				addToGroup("gemini", "Gemini", b)
			case strings.HasPrefix(idLow, "3p") || strings.Contains(grpLow, "claude") || strings.Contains(grpLow, "gpt"):
				addToGroup("3p", "Claude/GPT", b)
			default:
				lbl := strings.TrimSpace(b.Group)
				if lbl == "" {
					lbl = b.ID
				}
				addToGroup(strings.ToLower(lbl), lbl, b)
			}
		}
		// Keep deterministic Gemini -> Claude/GPT order when both exist.
		var sorted []quotaGroupRow
		for _, preferred := range []string{"gemini", "3p"} {
			if row, ok := byKey[preferred]; ok {
				sorted = append(sorted, *row)
				delete(byKey, preferred)
			}
		}
		for _, k := range order {
			if row, ok := byKey[k]; ok {
				sorted = append(sorted, *row)
			}
		}
		return sorted
	}

	for _, b := range buckets {
		lbl := strings.TrimSpace(b.Group)
		if lbl == "" {
			if strings.EqualFold(prov, "codex") {
				lbl = "Codex"
			} else if strings.EqualFold(prov, "grok") {
				lbl = "Grok"
			} else {
				lbl = "Claude"
			}
		}
		addToGroup(strings.ToLower(lbl), lbl, b)
	}
	out := make([]quotaGroupRow, 0, len(order))
	for _, k := range order {
		if row, ok := byKey[k]; ok {
			out = append(out, *row)
		}
	}
	return out
}

// FormatResetDisplay formats both relative countdown and exact local reset date/time with timezone.
func FormatResetDisplay(t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	rel := FormatCountdown(t, now)
	localT := t.In(time.Local)
	layout := "Jan 2 15:04 MST"
	if localT.Year() != now.In(time.Local).Year() {
		layout = "Jan 2 2006 15:04 MST"
	}
	abs := localT.Format(layout)
	if rel == "soon" {
		return fmt.Sprintf("resets soon (%s)", abs)
	}
	return fmt.Sprintf("resets in %s (%s)", rel, abs)
}

func renderPaceCue(b *provider.Bucket, p palette, now time.Time) string {
	if b == nil {
		return ""
	}
	pace := rank.ComputePace(b.RemainingPct, b.Window, b.ResetsAt, now)
	badge := pace.FormatPaceBadge()
	if badge == "" {
		return ""
	}
	col := p.dim
	switch pace.Status {
	case rank.PaceFast:
		col = p.amber
	case rank.PaceCritical:
		col = p.red
	case rank.PaceSurplus:
		col = p.dim
	}
	return fmt.Sprintf("  %s· %s%s", col, badge, p.reset)
}

func formatWindowLine(indent, label, winLabel string, b *provider.Bucket, p palette, now time.Time, suffix string) string {
	lbl := label
	if len(lbl) > 10 {
		lbl = lbl[:10]
	}
	bar := RenderQuotaBar(b.RemainingPct, p)
	reset := FormatResetDisplay(b.ResetsAt, now)
	line := fmt.Sprintf("%s%s%-10s%s  %s%-3s%s %s", indent, p.dim, lbl, p.reset, p.dim, winLabel, p.reset, bar)
	if reset != "" {
		line += fmt.Sprintf("  %s%s%s", p.dim, reset, p.reset)
	}
	if paceCue := renderPaceCue(b, p, now); paceCue != "" {
		line += paceCue
	}
	if suffix != "" {
		line += suffix
	}
	return line
}

func formatCompactPaceDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d < time.Minute {
		return "<1m"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if h >= 10 || m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dd", int(d.Hours())/24)
}

func renderCompactPaceCue(b *provider.Bucket, p palette, now time.Time) string {
	if b == nil {
		return ""
	}
	pace := rank.ComputePace(b.RemainingPct, b.Window, b.ResetsAt, now)
	var col string
	switch pace.Status {
	case rank.PaceCritical:
		col = p.red
	case rank.PaceFast:
		col = p.amber
	default:
		return ""
	}
	if pace.EstExhaustIn != nil && *pace.EstExhaustIn > 0 {
		return fmt.Sprintf(" %s~%s%s", col, formatCompactPaceDuration(*pace.EstExhaustIn), p.reset)
	}
	if pace.Status == rank.PaceCritical {
		return fmt.Sprintf(" %scrit%s", col, p.reset)
	}
	return fmt.Sprintf(" %sfast%s", col, p.reset)
}

func formatCompactResetDisplay(t *time.Time, now time.Time, withAbs bool) string {
	if t == nil || t.IsZero() {
		return ""
	}
	rel := FormatCompactCountdown(t, now)
	if !withAbs {
		return rel
	}
	localT := t.In(time.Local)
	abs := localT.Format("Jan 2 15:04")
	if rel == "soon" {
		return fmt.Sprintf("soon (%s)", abs)
	}
	return fmt.Sprintf("%s (%s)", rel, abs)
}

func formatCompactWindowLine(indent, label string, labelWidth int, winLabel string, barWidth int, b *provider.Bucket, p palette, now time.Time, suffix string, termWidth int) string {
	lbl := label
	if labelWidth > 0 && visibleWidth(lbl) > labelWidth {
		lbl = truncateDisplayWidth(lbl, labelWidth)
	}
	pad := ""
	if padCols := labelWidth - visibleWidth(lbl); padCols > 0 {
		pad = strings.Repeat(" ", padCols)
	}
	bar := RenderQuotaBarWidth(b.RemainingPct, barWidth, p)
	line := fmt.Sprintf("%s%s%s%s%s %s%-2s%s %s", indent, p.dim, lbl, pad, p.reset, p.dim, winLabel, p.reset, bar)

	withAbs := termWidth >= 68
	reset := formatCompactResetDisplay(b.ResetsAt, now, withAbs)
	if reset != "" {
		cand := line + fmt.Sprintf(" %s%s%s", p.dim, reset, p.reset)
		if visibleWidth(cand) <= termWidth {
			line = cand
		} else if withAbs {
			shortReset := formatCompactResetDisplay(b.ResetsAt, now, false)
			if shortReset != "" {
				candShort := line + fmt.Sprintf(" %s%s%s", p.dim, shortReset, p.reset)
				if visibleWidth(candShort) <= termWidth {
					line = candShort
				}
			}
		}
	}
	if paceCue := renderCompactPaceCue(b, p, now); paceCue != "" {
		cand := line + paceCue
		if visibleWidth(cand) <= termWidth {
			line = cand
		}
	}
	if suffix != "" {
		cand := line + suffix
		if visibleWidth(cand) <= termWidth {
			line = cand
		}
	}
	return line
}

// RenderQuotaLines renders aligned multi-family / multi-window quota progress bars
// with both relative countdowns and exact local reset timestamps.
func RenderQuotaLines(prov string, q *provider.QuotaSnapshot, p palette, now time.Time, indent string) []string {
	return RenderQuotaLinesForWidth(prov, q, p, now, indent, 0)
}

// RenderQuotaLinesForWidth renders quota progress bars adapted to termWidth.
// On standard/wide terminals (termWidth == 0 or >= 76), it preserves the full detailed layout;
// on narrower terminals (< 76 cols), it switches to a single-line aligned compact layout without awkward wraps.
func RenderQuotaLinesForWidth(prov string, q *provider.QuotaSnapshot, p palette, now time.Time, indent string, termWidth int) []string {
	compact := termWidth > 0 && termWidth < 76
	effIndent := indent
	if compact {
		if termWidth < 66 {
			effIndent = "  "
		} else {
			effIndent = "   "
		}
	}

	if q == nil || len(q.Buckets) == 0 || isPayGoQuota(q) {
		reason := FormatQuotaReason(q, now)
		if compact {
			maxReason := termWidth - visibleWidth(effIndent)
			if maxReason > 8 {
				reason = truncateDisplayWidth(reason, maxReason)
			}
		}
		col := p.amber
		if q == nil || q.Source == "loading" {
			col = p.dim
		}
		return []string{fmt.Sprintf("%s%s%s%s", effIndent, col, reason, p.reset)}
	}

	groups := groupQuotaBuckets(prov, q.Buckets)
	staleNote := ""
	if q.Stale {
		if compact {
			staleNote = fmt.Sprintf(" %s(stale)%s", p.amber, p.reset)
		} else {
			staleNote = fmt.Sprintf(" %s(%s)%s", p.amber, FormatQuotaReason(q, now), p.reset)
		}
	}

	labelWidth := 10
	barWidth := 10
	if compact {
		maxLbl := 0
		for _, g := range groups {
			if w := visibleWidth(g.label); w > maxLbl {
				maxLbl = w
			}
		}
		capLbl := 10
		if termWidth < 44 {
			capLbl = 8
		}
		if maxLbl > capLbl {
			maxLbl = capLbl
		}
		if maxLbl < 5 {
			maxLbl = 5
		}
		labelWidth = maxLbl
		switch {
		case termWidth < 52:
			barWidth = 6
		default:
			barWidth = 8
		}
	}

	var lines []string
	addedStale := false
	for _, g := range groups {
		type winEntry struct {
			winLabel string
			bucket   *provider.Bucket
		}
		var wins []winEntry
		if g.fiveH != nil {
			wins = append(wins, winEntry{winLabel: "5h", bucket: g.fiveH})
		}
		if g.weekly != nil {
			wins = append(wins, winEntry{winLabel: "7d", bucket: g.weekly})
		}
		for _, ob := range g.other {
			winLbl := ob.Window
			if winLbl == "" || winLbl == "other" {
				winLbl = ob.ID
			}
			wins = append(wins, winEntry{winLabel: winLbl, bucket: ob})
		}
		for idx, w := range wins {
			lbl := ""
			if idx == 0 {
				lbl = g.label
			}
			suffix := ""
			if !addedStale && staleNote != "" {
				suffix = staleNote
				addedStale = true
			}
			if compact {
				lines = append(lines, formatCompactWindowLine(effIndent, lbl, labelWidth, w.winLabel, barWidth, w.bucket, p, now, suffix, termWidth))
			} else {
				lines = append(lines, formatWindowLine(indent, lbl, w.winLabel, w.bucket, p, now, suffix))
			}
		}
	}
	if len(lines) == 0 {
		return []string{fmt.Sprintf("%s%s%s%s", effIndent, p.amber, FormatQuotaReason(q, now), p.reset)}
	}
	return lines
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
