package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

type statuslineEntry struct {
	Provider      string     `json:"provider"`
	LoggedIn      bool       `json:"logged_in"`
	AccountID     string     `json:"account_id,omitempty"`
	Alias         string     `json:"alias,omitempty"`
	Email         string     `json:"email,omitempty"`
	Label         string     `json:"label,omitempty"`
	Cached        bool       `json:"cached"`
	RemainingPct  *float64   `json:"remaining_pct,omitempty"`
	LimitingGroup string     `json:"limiting_group,omitempty"`
	ResetsAt      *time.Time `json:"resets_at,omitempty"`
	ResetIn       string     `json:"reset_in,omitempty"`
	Warn          bool       `json:"warn"`
	Stale         bool       `json:"stale,omitempty"`
	FetchedAt     *time.Time `json:"fetched_at,omitempty"`
	BackoffUntil  *time.Time `json:"backoff_until,omitempty"`
	Error         string     `json:"error,omitempty"`
}

// cmdStatusline renders a 0ms strictly cache-only status bar snippet.
// It NEVER performs network calls or mutates UsageCache leases.
func (a *App) cmdStatusline(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("statusline")
	provFlag := fs.String("provider", "", "filter by provider (agy|claude|codex)")
	formatFlag := fs.String("format", "compact", "output format (compact|short|json)")
	warnPctFlag := fs.Float64("warn-pct", 15, "warn when remaining %% is at or below this threshold")
	jsonOut := fs.Bool("json", g.JSON, "output JSON (shorthand for --format json)")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")

	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true,
		"format":   true,
		"warn-pct": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	format := strings.ToLower(strings.TrimSpace(*formatFlag))
	if g.JSON {
		format = "json"
	}
	switch format {
	case "compact", "short", "json":
	default:
		return a.fail(g, 2, fmt.Errorf("unknown format %q (expected compact, short, or json)", *formatFlag))
	}
	if format == "json" {
		g.JSON = true
	}

	if *warnPctFlag < 0 || *warnPctFlag > 100 {
		return a.fail(g, 2, fmt.Errorf("--warn-pct must be between 0 and 100 (got %v)", *warnPctFlag))
	}

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	if provFilter == "" && fs.NArg() == 1 && a.isProviderName(fs.Arg(0)) {
		provFilter = strings.ToLower(fs.Arg(0))
	} else if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	ps, err := a.selectedProviders(provFilter)
	if err != nil {
		return a.fail(g, 2, err)
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}

	now := a.now()
	entries := make([]statuslineEntry, 0, len(ps))
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		live, lerr := p.InspectLive(ctx, accts)
		loggedIn := lerr == nil && live.Found && !live.Wiped

		// When no explicit --provider filter is set, skip unconfigured providers
		// that have neither a live login nor any saved accounts.
		if provFilter == "" && !loggedIn && len(accts) == 0 {
			continue
		}

		entry := statuslineEntry{
			Provider: p.Name(),
			LoggedIn: loggedIn,
		}
		if loggedIn {
			entry.AccountID = strings.TrimSpace(live.MatchedID)
			entry.Email = strings.TrimSpace(live.Email)
			if entry.AccountID != "" {
				if rec, ok := reg.FindAccount(p.Name(), entry.AccountID); ok {
					entry.Alias = strings.TrimSpace(rec.Alias)
					if entry.Email == "" {
						entry.Email = strings.TrimSpace(rec.Email)
					}
				}
			}
			entry.Label = statuslineLabel(entry.Alias, entry.Email, entry.AccountID)
		}

		// Strictly read-only UsageCache.Peek (ZERO network calls, ZERO lease mutation).
		if loggedIn && entry.AccountID != "" && a.Cache != nil {
			key := provider.CacheKey(p.Name(), entry.AccountID)
			if ce, ok, perr := a.Cache.Peek(ctx, key); perr == nil && ok {
				if ce.BackoffUntil != nil && now.Before(*ce.BackoffUntil) {
					bu := ce.BackoffUntil.UTC()
					entry.BackoffUntil = &bu
				}
				if ce.LastGood != nil {
					snap := *ce.LastGood
					entry.Cached = true
					if !snap.FetchedAt.IsZero() {
						ft := snap.FetchedAt.UTC()
						entry.FetchedAt = &ft
					}
					remPtr := snap.BindingRemPct
					limGrp := snap.LimitingGroup
					if remPtr == nil && len(snap.Buckets) > 0 {
						remPtr, limGrp = provider.ComputeBinding(snap.Buckets)
					}
					if remPtr != nil {
						v := *remPtr
						entry.RemainingPct = &v
						entry.LimitingGroup = limGrp
						if v <= *warnPctFlag {
							entry.Warn = true
						}
					}
					if resetAt := limitingResetTime(snap); resetAt != nil {
						rt := resetAt.UTC()
						entry.ResetsAt = &rt
						if rt.After(now) {
							entry.ResetIn = formatCompactCountdown(rt.Sub(now))
						}
					}
					if ce.LastError != "" || snap.Stale {
						entry.Stale = true
						entry.Error = ScrubSecrets(ce.LastError)
					}
				} else if ce.LastError != "" {
					entry.Stale = true
					entry.Error = ScrubSecrets(ce.LastError)
				}
			}
		}

		entries = append(entries, entry)
	}

	if format == "json" {
		return writeJSON(a.Stdout, map[string]any{
			"ok":        true,
			"format":    "json",
			"warn_pct":  *warnPctFlag,
			"providers": entries,
		})
	}

	pal := makePalette(a.useColor(g))
	line := renderStatuslineText(entries, format, *warnPctFlag, pal)
	if line != "" {
		_, _ = fmt.Fprintln(a.Stdout, line)
	}
	return 0
}

func statuslineLabel(alias, email, id string) string {
	if alias != "" {
		return alias
	}
	if email != "" {
		return email
	}
	if id != "" {
		return id
	}
	return "unmanaged"
}

func limitingResetTime(snap provider.QuotaSnapshot) *time.Time {
	if len(snap.Buckets) == 0 {
		return nil
	}
	// Prefer the binding (lowest remaining %) bucket's reset time; fall back to earliest non-zero reset.
	var (
		bestIdx  = -1
		earliest *time.Time
	)
	for i := range snap.Buckets {
		b := snap.Buckets[i]
		if b.ResetsAt == nil || b.ResetsAt.IsZero() {
			continue
		}
		if earliest == nil || b.ResetsAt.Before(*earliest) {
			t := b.ResetsAt.UTC()
			earliest = &t
		}
		if bestIdx == -1 || b.RemainingPct < snap.Buckets[bestIdx].RemainingPct {
			bestIdx = i
		}
	}
	if bestIdx >= 0 && snap.Buckets[bestIdx].ResetsAt != nil {
		t := snap.Buckets[bestIdx].ResetsAt.UTC()
		return &t
	}
	return earliest
}

func formatCompactCountdown(d time.Duration) string {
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

func statuslinePctColor(pct, warnPct float64, pal palette) string {
	if pct <= warnPct {
		return pal.red + pal.bold
	}
	if pct <= 50 {
		return pal.amber
	}
	return pal.green
}

func renderStatuslineText(entries []statuslineEntry, format string, warnPct float64, pal palette) string {
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		parts = append(parts, formatStatuslineEntry(e, format, warnPct, pal))
	}
	sep := " | "
	if pal.dim != "" {
		sep = " " + pal.dim + "|" + pal.reset + " "
	}
	return strings.Join(parts, sep)
}

func formatStatuslineEntry(e statuslineEntry, format string, warnPct float64, pal palette) string {
	if !e.LoggedIn {
		if format == "short" {
			return fmt.Sprintf("%s:%s-%s", e.Provider, pal.dim, pal.reset)
		}
		return fmt.Sprintf("%s:%snone%s", e.Provider, pal.dim, pal.reset)
	}

	var pctToken string
	switch {
	case e.RemainingPct != nil:
		col := statuslinePctColor(*e.RemainingPct, warnPct, pal)
		suffix := "%"
		if e.Warn {
			suffix = "%!"
		}
		pctToken = fmt.Sprintf("%s%.0f%s%s", col, *e.RemainingPct, suffix, pal.reset)
	case e.Error != "":
		pctToken = pal.amber + "!" + pal.reset
	default:
		pctToken = pal.dim + "?" + pal.reset
	}

	if format == "short" {
		return fmt.Sprintf("%s:%s", e.Provider, pctToken)
	}

	segment := fmt.Sprintf("%s:%s %s", e.Provider, e.Label, pctToken)
	if e.ResetIn != "" {
		segment += fmt.Sprintf(" %s(%s)%s", pal.dim, e.ResetIn, pal.reset)
	}
	return segment
}
