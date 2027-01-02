package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	defaultStatuslineWarnPct = 15.0
	defaultStatuslineMaxAge  = 10 * time.Minute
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

func printStatuslineHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  subhop statusline [provider] [flags]

0ms strictly cache-only status bar snippet (never makes network calls or mutates cache leases).

Flags:
  --provider <name>      Filter by provider (agy|claude|codex|grok)
  --format <fmt>         Output format: compact, short, or json (default: compact)
  --warn-pct <0-100>     Warn when remaining % is at or below this threshold (default: config warn_pct or 15)
  --max-age <duration>   Append subtle stale marker (~) when cached quota is older than this duration (default: 10m)
  --json                 Output JSON (shorthand for --format json)
  --no-color             Disable ANSI colors
  --color                Force ANSI colors
  -h, --help             Show this help message and shell/tmux/starship snippets

Snippets:
  tmux (~/.tmux.conf):
    set -g status-interval 15
    set -g status-right '#(subhop statusline --format compact --no-color) | %H:%M'

  zsh (~/.zshrc):
    setopt PROMPT_SUBST
    RPROMPT='$(subhop statusline --format compact --no-color)'

  starship (~/.config/starship.toml):
    [custom.subhop]
    command = "subhop statusline --format compact --no-color"
    when = "command -v subhop"
    format = "[$output]($style) "
`)
}

// cmdStatusline renders a 0ms strictly cache-only status bar snippet.
// It NEVER performs network calls or mutates UsageCache leases.
func (a *App) cmdStatusline(ctx context.Context, g GlobalFlags, args []string) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			printStatuslineHelp(a.Stdout)
			return 0
		}
		if arg == "--" {
			break
		}
	}

	warnDefault := defaultStatuslineWarnPct
	if a.Settings.WarnPct > 0 {
		warnDefault = float64(a.Settings.WarnPct)
	}

	fs := a.newFlagSet("statusline")
	fs.Usage = func() { printStatuslineHelp(a.Stderr) }
	provFlag := fs.String("provider", "", "filter by provider (agy|claude|codex|grok)")
	formatFlag := fs.String("format", "compact", "output format (compact|short|json)")
	warnPctFlag := fs.Float64("warn-pct", warnDefault, "warn when remaining %% is at or below this threshold")
	maxAgeFlag := fs.Duration("max-age", defaultStatuslineMaxAge, "mark cached quota stale (~) when older than duration")
	jsonOut := fs.Bool("json", g.JSON, "output JSON (shorthand for --format json)")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")

	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true,
		"format":   true,
		"warn-pct": true,
		"max-age":  true,
	})); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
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
	if *maxAgeFlag < 0 {
		return a.fail(g, 2, fmt.Errorf("--max-age must be non-negative (got %s)", *maxAgeFlag))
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
		var activeRec store.AccountRecord
		if loggedIn {
			entry.AccountID = strings.TrimSpace(live.MatchedID)
			entry.Email = strings.TrimSpace(live.Email)
			if entry.AccountID != "" {
				if rec, ok := reg.FindAccount(p.Name(), entry.AccountID); ok {
					activeRec = rec
					entry.Alias = strings.TrimSpace(rec.Alias)
					if entry.Email == "" {
						entry.Email = strings.TrimSpace(rec.Email)
					}
				}
			}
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
					sanitizePayGoQuota(activeRec, &snap)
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
					if *maxAgeFlag > 0 && !snap.FetchedAt.IsZero() && now.Sub(snap.FetchedAt) > *maxAgeFlag {
						entry.Stale = true
					}
				} else if ce.LastError != "" {
					entry.Stale = true
					entry.Error = ScrubSecrets(ce.LastError)
				}
			}
		}

		entries = append(entries, entry)
	}

	assignStatuslineLabels(entries)

	if format == "json" {
		return writeJSON(a.Stdout, map[string]any{
			"ok":        true,
			"format":    "json",
			"warn_pct":  *warnPctFlag,
			"max_age":   maxAgeFlag.String(),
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

// assignStatuslineLabels assigns concise labels across active entries:
//   - Prefer alias when set.
//   - Otherwise strip @domain to local-part.
//   - When multiple active entries share a local-part across distinct domains,
//     disambiguate with local@shortdomain (never including .com/.net/.ai/.xyz).
func assignStatuslineLabels(entries []statuslineEntry) {
	domainsByLocal := make(map[string]map[string]struct{})
	for _, e := range entries {
		if !e.LoggedIn || e.Alias != "" || e.Email == "" {
			continue
		}
		local, domain, ok := splitEmailParts(e.Email)
		if !ok {
			continue
		}
		key := strings.ToLower(local)
		if domainsByLocal[key] == nil {
			domainsByLocal[key] = make(map[string]struct{})
		}
		domainsByLocal[key][strings.ToLower(domain)] = struct{}{}
	}

	for i := range entries {
		e := &entries[i]
		if !e.LoggedIn {
			continue
		}
		disambiguate := false
		if e.Alias == "" && e.Email != "" {
			if local, _, ok := splitEmailParts(e.Email); ok {
				if len(domainsByLocal[strings.ToLower(local)]) > 1 {
					disambiguate = true
				}
			}
		}
		e.Label = statuslineLabelCompact(e.Alias, e.Email, e.AccountID, disambiguate)
	}
}

func splitEmailParts(email string) (local, domain string, ok bool) {
	email = strings.TrimSpace(email)
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return "", "", false
	}
	return email[:at], email[at+1:], true
}

func shortDomainLabel(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return ""
	}
	parts := strings.Split(d, ".")
	if len(parts) == 1 {
		return parts[0]
	}
	if len(parts) >= 3 && (parts[0] == "mail" || parts[0] == "www") {
		return parts[1]
	}
	return parts[0]
}

func statuslineLabelCompact(alias, email, id string, disambiguate bool) string {
	if alias != "" {
		return alias
	}
	if email != "" {
		if local, domain, ok := splitEmailParts(email); ok {
			if disambiguate {
				if short := shortDomainLabel(domain); short != "" {
					return local + "@" + short
				}
			}
			return local
		}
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
		if e.Stale {
			suffix += "~"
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
