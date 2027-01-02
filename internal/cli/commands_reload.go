package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/mux"
	"github.com/atbe/subhop/internal/provider"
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
	Provider           string
	ExpectedActiveID   string
	StaleSourceIDs     map[string]bool
	MuxKind            string
	Mux                mux.Multiplexer
	Panes              []mux.Pane
	Session            string
	PaneIDs            []string
	ExcludePaneIDs     map[string]bool
	Force              bool
	IncludeIdle        bool
	IncludeIdlePaneIDs map[string]bool
	IncludeSelf        bool
	ResumeExited       bool
	RecoverOnly        bool
	RecoveryHints      map[string]mux.RecoveryHint
	Prompt             string
	NoPrompt           bool
	DryRun             bool
	Timeout            time.Duration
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
	case "agy", "codex", "grok":
		// Supported below.
	default:
		return reloadOutcome{}, fmt.Errorf("unknown provider %q (expected agy, codex, grok, or claude)", prov)
	}

	m := req.Mux
	if m == nil {
		var err error
		m, err = a.openMux(ctx, req.MuxKind)
		if err != nil {
			return reloadOutcome{}, err
		}
	}

	opts := a.ReloadDefaults
	opts.Provider = prov
	opts.Session = strings.TrimSpace(req.Session)
	opts.Panes = req.Panes
	opts.PaneIDs = req.PaneIDs
	opts.ExcludePaneIDs = req.ExcludePaneIDs
	opts.Force = req.Force
	opts.IncludeIdle = req.IncludeIdle
	opts.IncludeIdlePaneIDs = req.IncludeIdlePaneIDs
	opts.IncludeSelf = req.IncludeSelf
	opts.ResumeExited = req.ResumeExited
	opts.RecoverOnly = req.RecoverOnly
	opts.RecoveryHints = req.RecoveryHints
	opts.Prompt = req.Prompt
	opts.NoPrompt = req.NoPrompt
	opts.DryRun = req.DryRun
	if req.Timeout > 0 {
		opts.Timeout = req.Timeout
	}
	if opts.BeforeRelaunch == nil && !opts.DryRun {
		expectedID := strings.TrimSpace(req.ExpectedActiveID)
		staleSources := req.StaleSourceIDs
		if a.Paths.ToolLock != "" || (expectedID != "" && prov == "agy" && a.Registry != nil && a.Vault != nil) {
			opts.BeforeRelaunch = func(bctx context.Context) error {
				if a.Paths.ToolLock != "" {
					h, lerr := lock.AcquireFile(bctx, a.Paths.ToolLock, 5*time.Second)
					if lerr != nil {
						return lerr
					}
					_ = h.Unlock()
				}
				if expectedID != "" && prov == "agy" && a.Registry != nil && a.Vault != nil {
					return a.reassertExpectedActiveIfClobbered(bctx, prov, expectedID, staleSources)
				}
				return nil
			}
		}
	}

	rep, err := mux.ReloadAll(ctx, m, opts)
	if err != nil {
		return reloadOutcome{}, err
	}
	return reloadOutcome{
		Provider: prov,
		Report:   &rep,
	}, nil
}

// reassertExpectedActiveIfClobbered ensures a stale background agy process refreshing an
// exhausted/previous account's OAuth token during the reload window does not cause the
// relaunched pane to boot onto an exhausted account. It only heals accounts in staleSources
// (or file-only keyring drift for expectedID), and uses lock-protected CAS guards so
// concurrent `subhop use` switches or healthy manual logins are never overwritten.
func (a *App) reassertExpectedActiveIfClobbered(ctx context.Context, provName, expectedID string, staleSources map[string]bool) error {
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return fmt.Errorf("load vault registry before relaunch: %w", err)
	}
	if strings.TrimSpace(reg.Providers[provName].ActiveID) != expectedID {
		return nil
	}
	p, err := a.providerByName(provName)
	if err != nil {
		return fmt.Errorf("resolve provider %s before relaunch: %w", provName, err)
	}
	live, err := p.InspectLive(ctx, reg.AccountsForProvider(provName))
	if err != nil {
		return fmt.Errorf("inspect live %s credential before relaunch: %w", provName, err)
	}
	if !live.Found || live.Wiped {
		return nil
	}
	var expectLiveID string
	switch {
	case live.KeyringFileDrift && live.MatchedID == expectedID:
		expectLiveID = expectedID
	case live.MatchedID != "" && live.MatchedID != expectedID && staleSources[live.MatchedID]:
		expectLiveID = live.MatchedID
	default:
		return nil
	}
	_, serr := p.Switch(ctx, expectedID, provider.SwitchOptions{
		Target:              a.defaultSwitchTarget(),
		SkipDisabled:        true,
		ExpectVaultActiveID: expectedID,
		ExpectLiveID:        expectLiveID,
	})
	if serr != nil {
		return fmt.Errorf("re-assert active %s account %s: %w", provName, expectedID, serr)
	}
	return nil
}

// PaneSummary captures a lightweight snapshot of live multiplexer panes for TUI badges.
type PaneSummary struct {
	Available       bool
	MuxName         string
	TotalAgy        int
	Stalled         int
	Idle            int
	Busy            int
	Self            int
	Reloadable      int
	CodexTotal      int
	CodexStalled    int
	CodexIdle       int
	CodexBusy       int
	CodexSelf       int
	CodexReloadable int
	GrokTotal       int
	GrokStalled     int
	GrokIdle        int
	GrokBusy        int
	GrokSelf        int
	GrokReloadable  int
}

func (a *App) probeProviderPaneSummary(ctx context.Context, prov string) PaneSummary {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := a.executeReload(probeCtx, reloadRequest{
		Provider: prov,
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
		TotalAgy:   rep.Summary.MatchedPanes,
		Reloadable: rep.Summary.WouldReload,
	}
	for _, r := range rep.Results {
		switch r.State {
		case mux.StateStalled:
			sum.Stalled++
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

// probePaneSummary performs a fast read-only dry-run discovery to summarize live
// rex/tmux agy (and codex, when registered) panes for non-blocking TUI header/footer badges.
func (a *App) probePaneSummary(ctx context.Context) PaneSummary {
	sum := a.probeProviderPaneSummary(ctx, "agy")
	if a.isProviderName("codex") {
		cx := a.probeProviderPaneSummary(ctx, "codex")
		if cx.Available {
			sum.Available = true
			if sum.MuxName == "" {
				sum.MuxName = cx.MuxName
			}
			sum.CodexTotal = cx.TotalAgy
			sum.CodexStalled = cx.Stalled
			sum.CodexIdle = cx.Idle
			sum.CodexBusy = cx.Busy
			sum.CodexSelf = cx.Self
			sum.CodexReloadable = cx.Reloadable
		}
	}
	if a.isProviderName("grok") {
		gx := a.probeProviderPaneSummary(ctx, "grok")
		if gx.Available {
			sum.Available = true
			if sum.MuxName == "" {
				sum.MuxName = gx.MuxName
			}
			sum.GrokTotal = gx.TotalAgy
			sum.GrokStalled = gx.Stalled
			sum.GrokIdle = gx.Idle
			sum.GrokBusy = gx.Busy
			sum.GrokSelf = gx.Self
			sum.GrokReloadable = gx.Reloadable
		}
	}
	return sum
}

func formatProviderPaneSegment(prov string, total, stalled, idle, busy, self int) string {
	if total <= 0 {
		return ""
	}
	noun := prov + " panes"
	if total == 1 {
		noun = prov + " pane"
	}
	var breakdown []string
	if stalled > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d stalled", stalled))
	}
	if idle > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d idle", idle))
	}
	if busy > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d busy", busy))
	}
	if self > 0 {
		breakdown = append(breakdown, fmt.Sprintf("%d self", self))
	}
	text := fmt.Sprintf("%d %s", total, noun)
	if len(breakdown) > 0 {
		text += " (" + strings.Join(breakdown, ", ") + ")"
	}
	return text
}

// FormatPaneBadge renders a concise live multiplexer pane badge (empty when no managed panes exist).
func FormatPaneBadge(s PaneSummary, p palette) string {
	if !s.Available || (s.TotalAgy == 0 && s.CodexTotal == 0 && s.GrokTotal == 0) {
		return ""
	}
	var segs []string
	if seg := formatProviderPaneSegment("agy", s.TotalAgy, s.Stalled, s.Idle, s.Busy, s.Self); seg != "" {
		segs = append(segs, seg)
	}
	if seg := formatProviderPaneSegment("codex", s.CodexTotal, s.CodexStalled, s.CodexIdle, s.CodexBusy, s.CodexSelf); seg != "" {
		segs = append(segs, seg)
	}
	if seg := formatProviderPaneSegment("grok", s.GrokTotal, s.GrokStalled, s.GrokIdle, s.GrokBusy, s.GrokSelf); seg != "" {
		segs = append(segs, seg)
	}
	text := strings.Join(segs, " · ")
	if s.Reloadable > 0 || s.CodexReloadable > 0 || s.GrokReloadable > 0 {
		return p.cyan + text + p.reset
	}
	return p.dim + text + p.reset
}

// reloadStalledPanesInline reloads quota-stalled agy (and codex when active) panes from inside the TUI,
// leaving idle (non-working) and busy panes alone.
func (a *App) reloadStalledPanesInline(ctx context.Context) (string, PaneSummary, error) {
	out, err := a.executeReload(ctx, reloadRequest{
		Provider: "agy",
		MuxKind:  "auto",
		Prompt:   mux.DefaultContinuationPrompt,
	})
	if err != nil {
		return "", a.probePaneSummary(ctx), err
	}

	var msgs []string
	if !out.Skipped && out.Report != nil && out.Report.Summary.MatchedPanes > 0 {
		rep := out.Report
		if rep.Summary.Reloaded > 0 || rep.Summary.Failed > 0 {
			noun := "panes"
			if rep.Summary.Reloaded == 1 {
				noun = "pane"
			}
			m := fmt.Sprintf("Reloaded %d agy %s", rep.Summary.Reloaded, noun)
			if rep.Summary.Failed > 0 {
				m += fmt.Sprintf(" (%d failed)", rep.Summary.Failed)
			}
			msgs = append(msgs, m)
		}
	}

	if a.isProviderName("codex") {
		if cxOut, cxErr := a.executeReload(ctx, reloadRequest{
			Provider: "codex",
			MuxKind:  "auto",
			Prompt:   mux.DefaultContinuationPrompt,
		}); cxErr == nil && !cxOut.Skipped && cxOut.Report != nil && cxOut.Report.Summary.MatchedPanes > 0 {
			rep := cxOut.Report
			if rep.Summary.Reloaded > 0 || rep.Summary.Failed > 0 {
				noun := "panes"
				if rep.Summary.Reloaded == 1 {
					noun = "pane"
				}
				m := fmt.Sprintf("Reloaded %d codex %s", rep.Summary.Reloaded, noun)
				if rep.Summary.Failed > 0 {
					m += fmt.Sprintf(" (%d failed)", rep.Summary.Failed)
				}
				msgs = append(msgs, m)
			}
		}
	}

	if a.isProviderName("grok") {
		if gxOut, gxErr := a.executeReload(ctx, reloadRequest{
			Provider: "grok",
			MuxKind:  "auto",
			Prompt:   mux.DefaultContinuationPrompt,
		}); gxErr == nil && !gxOut.Skipped && gxOut.Report != nil && gxOut.Report.Summary.MatchedPanes > 0 {
			rep := gxOut.Report
			if rep.Summary.Reloaded > 0 || rep.Summary.Failed > 0 {
				noun := "panes"
				if rep.Summary.Reloaded == 1 {
					noun = "pane"
				}
				m := fmt.Sprintf("Reloaded %d grok %s", rep.Summary.Reloaded, noun)
				if rep.Summary.Failed > 0 {
					m += fmt.Sprintf(" (%d failed)", rep.Summary.Failed)
				}
				msgs = append(msgs, m)
			}
		}
	}

	updated := a.probePaneSummary(ctx)
	if len(msgs) > 0 {
		return strings.Join(msgs, "; "), updated, nil
	}
	if updated.TotalAgy == 0 && updated.CodexTotal == 0 && updated.GrokTotal == 0 {
		return "No live agy/codex/grok panes found", updated, nil
	}
	return fmt.Sprintf("No quota-stalled panes to reload (%d total)", updated.TotalAgy+updated.CodexTotal+updated.GrokTotal), updated, nil
}

// probeReloadablePanes performs a fast read-only dry-run discovery to count
// live quota-stalled panes for prov that can be reloaded inline after an interactive switch.
func (a *App) probeReloadablePanes(ctx context.Context, prov string) int {
	return a.probeProviderPaneSummary(ctx, prov).Reloadable
}

func (a *App) cmdReload(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("reload")
	provFlag := fs.String("provider", "agy", "provider to reload live sessions for (agy|codex|grok|claude)")
	muxFlag := fs.String("mux", "auto", "terminal multiplexer backend (auto|rex|tmux)")
	sessionFlag := fs.String("session", "", "restrict reload to a specific multiplexer session")
	var paneFlags stringSliceFlag
	fs.Var(&paneFlags, "pane", "target specific pane/block ID (repeatable)")
	fs.Var(&paneFlags, "block", "alias for --pane (repeatable)")
	allFlag := fs.Bool("all", false, "reload all panes (interrupt busy panes and include idle panes)")
	forceFlag := fs.Bool("force", false, "also interrupt and reload busy panes")
	includeIdle := fs.Bool("include-idle", false, "also reload idle panes that are not currently working")
	includeSelf := fs.Bool("include-self", false, "include caller's own block/pane if running agy/codex/grok")
	resumeExited := fs.Bool("resume-exited", false, "also recover panes where agy/codex/grok exited to a bare shell prompt")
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
		Provider:     *provFlag,
		MuxKind:      *muxFlag,
		Session:      *sessionFlag,
		PaneIDs:      paneFlags,
		Force:        *forceFlag || *allFlag,
		IncludeIdle:  *includeIdle || *allFlag,
		IncludeSelf:  *includeSelf,
		ResumeExited: *resumeExited,
		Prompt:       *promptFlag,
		NoPrompt:     *noPrompt,
		DryRun:       *dryRun,
		Timeout:      *timeoutFlag,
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
	provLabel := rep.Provider
	if provLabel == "" {
		provLabel = "agy"
	}
	matchedCount := rep.Summary.MatchedPanes
	if matchedCount == 0 && rep.Summary.AgyPanes > 0 {
		matchedCount = rep.Summary.AgyPanes
	}
	_, _ = fmt.Fprintf(
		a.Stdout,
		"%sReload (%s): %d %s panes (%d reloaded, %d would reload, %d skipped, %d failed; %d total panes)\n",
		prefix,
		rep.Mux,
		matchedCount,
		provLabel,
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
