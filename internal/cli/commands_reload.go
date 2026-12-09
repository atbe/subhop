package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

type reloadRequest struct {
	Provider    string
	MuxKind     string
	Session     string
	PaneIDs     []string
	Force       bool
	IncludeSelf bool
	Prompt      string
	NoPrompt    bool
	DryRun      bool
	Timeout     time.Duration
}

type reloadOutcome struct {
	Provider string      `json:"provider"`
	Skipped  bool        `json:"skipped,omitempty"`
	Note     string      `json:"note,omitempty"`
	Report   *mux.Report `json:"report,omitempty"`
}

func (a *App) openMux(ctx context.Context, kind string) (mux.Multiplexer, error) {
	if a.OpenMux != nil {
		return a.OpenMux(ctx, kind)
	}
	return mux.Open(ctx, kind, a.Getenv)
}

func (a *App) executeReload(ctx context.Context, req reloadRequest) (reloadOutcome, error) {
	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	if prov == "" {
		prov = "agy"
	}
	switch prov {
	case "claude":
		return reloadOutcome{
			Provider: "claude",
			Skipped:  true,
			Note:     "claude reloads credentials natively without restarting sessions",
		}, nil
	case "agy":
		// Supported below.
	default:
		return reloadOutcome{}, fmt.Errorf("unknown provider %q (expected agy or claude)", prov)
	}

	m, err := a.openMux(ctx, req.MuxKind)
	if err != nil {
		return reloadOutcome{}, err
	}

	opts := a.ReloadDefaults
	opts.Session = strings.TrimSpace(req.Session)
	opts.PaneIDs = req.PaneIDs
	opts.Force = req.Force
	opts.IncludeSelf = req.IncludeSelf
	opts.Prompt = req.Prompt
	opts.NoPrompt = req.NoPrompt
	opts.DryRun = req.DryRun
	if req.Timeout > 0 {
		opts.Timeout = req.Timeout
	}
	if opts.BeforeRelaunch == nil && a.Paths.ToolLock != "" && !opts.DryRun {
		opts.BeforeRelaunch = func(bctx context.Context) error {
			h, lerr := lock.AcquireFile(bctx, a.Paths.ToolLock, 5*time.Second)
			if lerr != nil {
				return lerr
			}
			_ = h.Unlock()
			return nil
		}
	}

	rep, err := mux.ReloadAll(ctx, m, opts)
	if err != nil {
		return reloadOutcome{}, err
	}
	return reloadOutcome{
		Provider: "agy",
		Report:   &rep,
	}, nil
}

// PaneSummary captures a lightweight snapshot of live multiplexer panes for TUI badges.
type PaneSummary struct {
	Available  bool
	MuxName    string
	TotalAgy   int
	Idle       int
	Busy       int
	Self       int
	Reloadable int
}

// probePaneSummary performs a fast read-only dry-run discovery to summarize live
// rex/tmux agy panes for non-blocking TUI header/footer badges.
func (a *App) probePaneSummary(ctx context.Context) PaneSummary {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := a.executeReload(probeCtx, reloadRequest{
		Provider: "agy",
		MuxKind:  "auto",
		DryRun:   true,
	})
	if err != nil || out.Report == nil {
		return PaneSummary{}
	}
	rep := out.Report
	sum := PaneSummary{
		Available:  true,
		MuxName:    rep.Mux,
		TotalAgy:   rep.Summary.AgyPanes,
		Reloadable: rep.Summary.WouldReload,
	}
	for _, r := range rep.Results {
		switch r.State {
		case mux.StateIdle:
			sum.Idle++
		case mux.StateBusy:
			sum.Busy++
		case mux.StateSelf:
			sum.Self++
		}
	}
	return sum
}

// FormatPaneBadge renders a concise live multiplexer pane badge (empty when no agy panes exist).
func FormatPaneBadge(s PaneSummary, p palette) string {
	if !s.Available || s.TotalAgy == 0 {
		return ""
	}
	noun := "agy panes"
	if s.TotalAgy == 1 {
		noun = "agy pane"
	}
	var breakdown []string
	if s.Idle > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d idle", s.Idle))
	}
	if s.Busy > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d busy", s.Busy))
	}
	if s.Self > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d self", s.Self))
	}
	text := fmt.Sprintf("%d %s", s.TotalAgy, noun)
	if len(breakdown) > 0 {
		text += " (" + strings.Join(breakdown, ", ") + ")"
	}
	if s.Reloadable > 0 {
		return p.cyan + text + p.reset
	}
	return p.dim + text + p.reset
}

// reloadIdleAgyPanesInline reloads idle/stalled agy panes from inside the TUI without leaving alt-screen.
func (a *App) reloadIdleAgyPanesInline(ctx context.Context) (string, PaneSummary, error) {
	out, err := a.executeReload(ctx, reloadRequest{
		Provider: "agy",
		MuxKind:  "auto",
		Prompt:   mux.DefaultContinuationPrompt,
	})
	if err != nil {
		return "", a.probePaneSummary(ctx), err
	}
	updated := a.probePaneSummary(ctx)
	if out.Skipped {
		return out.Note, updated, nil
	}
	rep := out.Report
	if rep == nil || rep.Summary.AgyPanes == 0 {
		return "No live agy panes found", updated, nil
	}
	if rep.Summary.Reloaded == 0 && rep.Summary.Failed == 0 {
		return fmt.Sprintf("No idle/stalled agy panes to reload (%d total)", rep.Summary.AgyPanes), updated, nil
	}
	noun := "panes"
	if rep.Summary.Reloaded == 1 {
		noun = "pane"
	}
	msg := fmt.Sprintf("Reloaded %d agy %s", rep.Summary.Reloaded, noun)
	if rep.Summary.Failed > 0 {
		msg += fmt.Sprintf(" (%d failed)", rep.Summary.Failed)
	}
	return msg, updated, nil
}

// probeReloadableAgyPanes performs a fast read-only dry-run discovery to count
// live idle/stalled agy panes that can be reloaded inline after an interactive switch.
func (a *App) probeReloadableAgyPanes(ctx context.Context) int {
	return a.probePaneSummary(ctx).Reloadable
}

func (a *App) cmdReload(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("reload")
	provFlag := fs.String("provider", "agy", "provider to reload live sessions for (agy|claude)")
	muxFlag := fs.String("mux", "auto", "terminal multiplexer backend (auto|rex|tmux)")
	sessionFlag := fs.String("session", "", "restrict reload to a specific multiplexer session")
	var paneFlags stringSliceFlag
	fs.Var(&paneFlags, "pane", "target specific pane/block ID (repeatable)")
	fs.Var(&paneFlags, "block", "alias for --pane (repeatable)")
	allFlag := fs.Bool("all", false, "also interrupt and reload busy panes")
	forceFlag := fs.Bool("force", false, "also interrupt and reload busy panes")
	includeSelf := fs.Bool("include-self", false, "include caller's own block/pane if running agy")
	promptFlag := fs.String("prompt", mux.DefaultContinuationPrompt, "continuation prompt sent after resume")
	noPrompt := fs.Bool("no-prompt", false, "skip sending a continuation prompt after resume")
	dryRun := fs.Bool("dry-run", false, "discover and classify panes without sending any terminal input")
	timeoutFlag := fs.Duration("timeout", 0, "per-pane reload timeout override (e.g. 30s)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")

	valueFlags := map[string]bool{
		"provider": true,
		"mux":      true,
		"session":  true,
		"pane":     true,
		"block":    true,
		"prompt":   true,
		"timeout":  true,
	}
	if err := fs.Parse(reorderFlags(args, valueFlags)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	out, err := a.executeReload(ctx, reloadRequest{
		Provider:    *provFlag,
		MuxKind:     *muxFlag,
		Session:     *sessionFlag,
		PaneIDs:     paneFlags,
		Force:       *forceFlag || *allFlag,
		IncludeSelf: *includeSelf,
		Prompt:      *promptFlag,
		NoPrompt:    *noPrompt,
		DryRun:      *dryRun,
		Timeout:     *timeoutFlag,
	})
	if err != nil {
		return a.fail(g, 1, err)
	}

	if out.Skipped {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{
				"ok":       true,
				"provider": out.Provider,
				"skipped":  true,
				"note":     out.Note,
			})
		}
		if !g.Quiet {
			_, _ = fmt.Fprintln(a.Stdout, out.Note)
		}
		return 0
	}

	rep := out.Report
	ok := rep.Summary.Failed == 0
	if g.JSON {
		code := writeJSON(a.Stdout, map[string]any{
			"ok":       ok,
			"provider": out.Provider,
			"mux":      rep.Mux,
			"dry_run":  rep.DryRun,
			"summary":  rep.Summary,
			"results":  rep.Results,
		})
		if code != 0 {
			return code
		}
		if !ok {
			return 1
		}
		return 0
	}

	a.printReloadReport(g, rep)
	if !ok {
		return 1
	}
	return 0
}

func (a *App) printReloadReport(g GlobalFlags, rep *mux.Report) {
	if g.Quiet || rep == nil {
		return
	}
	pal := makePalette(a.useColor(g))
	prefix := ""
	if rep.DryRun {
		prefix = "[dry-run] "
	}
	_, _ = fmt.Fprintf(
		a.Stdout,
		"%sReload (%s): %d agy panes (%d reloaded, %d would reload, %d skipped, %d failed; %d total panes)\n",
		prefix,
		rep.Mux,
		rep.Summary.AgyPanes,
		rep.Summary.Reloaded,
		rep.Summary.WouldReload,
		rep.Summary.Skipped,
		rep.Summary.Failed,
		rep.Summary.TotalPanes,
	)
	for _, r := range rep.Results {
		if r.State == mux.StateOther && r.Status == mux.StatusSkipped {
			continue
		}
		statusColor := pal.dim
		switch r.Status {
		case mux.StatusReloaded:
			statusColor = pal.green
		case mux.StatusWouldReload:
			statusColor = pal.cyan
		case mux.StatusSkipped:
			statusColor = pal.amber
		case mux.StatusFailed:
			statusColor = pal.red
		}
		loc := r.Session
		if loc == "" {
			loc = "-"
		}
		line := fmt.Sprintf("  %s%-12s%s %s (%s) state=%s", statusColor, r.Status, pal.reset, r.PaneID, loc, r.State)
		if r.ConversationID != "" {
			line += " conv=" + r.ConversationID
		}
		if r.RelaunchCommand != "" {
			line += " cmd=" + r.RelaunchCommand
		}
		if r.PromptSent {
			line += " prompt=sent"
		}
		if r.Reason != "" && r.Status != mux.StatusReloaded {
			line += " (" + r.Reason + ")"
		}
		if r.Error != "" {
			line += " error=" + ScrubSecrets(r.Error)
		}
		_, _ = fmt.Fprintln(a.Stdout, line)
	}
}
