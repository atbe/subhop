package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
)

const defaultWatchTickInterval = 5 * time.Second

func (a *App) cmdWatch(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("watch")
	provFlag := fs.String("provider", "", "initial provider tab filter (claude|agy|codex|grok)")
	layoutFlag := fs.String("layout", g.Layout, "initial TUI layout (matrix|table|split|cards|classic)")
	intervalFlag := fs.Duration("interval", defaultWatchTickInterval, "local redraw and cache-cadence poll check interval")
	autoFlag := fs.Bool("auto", false, "automatically switch away when an active account hits its configured limit")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")

	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"provider": true,
		"layout":   true,
		"interval": true,
	})); err != nil {
		return 2
	}
	g.NoColor = *noColor
	g.Color = *forceColor
	initialLayout, lerr := a.resolveTUILayout(*layoutFlag)
	if lerr != nil {
		return a.fail(g, 2, lerr)
	}

	explicitProv := strings.ToLower(strings.TrimSpace(*provFlag))
	if explicitProv == "" && fs.NArg() == 1 && a.isProviderName(fs.Arg(0)) {
		explicitProv = strings.ToLower(fs.Arg(0))
	} else if fs.NArg() > 0 {
		return a.fail(g, 2, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	provFilter := explicitProv
	if provFilter == "" {
		provFilter = strings.ToLower(strings.TrimSpace(a.Settings.DefaultProvider))
	}
	if provFilter != "" {
		if _, err := a.selectedProviders(provFilter); err != nil {
			return a.fail(g, 2, err)
		}
	}
	if *intervalFlag <= 0 {
		return a.fail(g, 2, fmt.Errorf("--interval must be positive (got %s)", *intervalFlag))
	}
	if !a.IsTTY() {
		return a.fail(g, 2, errors.New("subhop watch requires an interactive terminal (TTY)"))
	}

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	watchProviders := a.Registry.All()
	reg = a.autoAdoptLiveProviders(ctx, reg, watchProviders)

	// 0ms first frame from cache; background fetches strictly honor UsageCache floors & 429 backoffs.
	cachedSlots, _, _ := a.buildSlotsWithOptions(ctx, reg, watchProviders, true, quotaFetchOptions{
		AutoFetch:    false,
		ForceRefresh: false,
		ShowProgress: false,
	})

	var initialFetch func(context.Context) ([]provider.Slot, error)
	if a.needsAnyQuotaFetch(ctx, watchProviders, reg) {
		initialFetch = func(fctx context.Context) ([]provider.Slot, error) {
			latestReg, lerr := a.Vault.LoadRegistry()
			if lerr != nil {
				return nil, lerr
			}
			fresh, _, _ := a.buildSlotsWithOptions(fctx, latestReg, watchProviders, true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: false,
				ShowProgress: false,
			})
			return fresh, nil
		}
	}

	initialTab, explicitTab := a.resolveTUITab(explicitProv)
	initialSort := a.resolveTUISort()
	title := "subhop watch"
	if *autoFlag {
		title = "subhop watch [auto]"
	}
	err = RunWatchTUI(ctx, a.Stdin, a.Stdout, PickOptions{
		HeaderTitle:    title,
		InitialFilter:  initialTab,
		DefaultFilter:  a.Settings.DefaultProvider,
		ExplicitFilter: explicitTab,
		InitialLayout:  initialLayout,
		InitialSort:    initialSort,
		OnViewChange:   a.persistTUIView,
		ProviderNames:  a.Registry.Names(),
		Slots:          cachedSlots,
		UseColor:       a.useColor(g),
		Now:            a.Now,
		TickInterval:   *intervalFlag,
		InitialFetch:   initialFetch,
		// AutoRefresh checks UsageCache.NeedsFetch(..., force=false) so watch NEVER busts
		// 180s Claude floor, 60s Agy floor, or active 429 backoffs.
		AutoRefresh: func(actx context.Context) ([]provider.Slot, bool, error) {
			latestReg, lerr := a.Vault.LoadRegistry()
			if lerr != nil {
				return nil, false, lerr
			}
			needsFetch := a.needsAnyQuotaFetch(actx, watchProviders, latestReg)
			updated, _, _ := a.buildSlotsWithOptions(actx, latestReg, watchProviders, true, quotaFetchOptions{
				AutoFetch:    needsFetch,
				ForceRefresh: false,
				ShowProgress: false,
			})
			if *autoFlag {
				autoOpts := a.defaultAutoTickOptions(a.Settings)
				if provFilter != "" {
					autoOpts.Providers = []string{provFilter}
				}
				if rep, aerr := a.executeAutoTick(actx, autoOpts); aerr == nil && rep.SwitchedCount > 0 {
					if afterReg, rerr := a.Vault.LoadRegistry(); rerr == nil {
						updated, _, _ = a.buildSlotsWithOptions(actx, afterReg, watchProviders, true, quotaFetchOptions{
							AutoFetch:    false,
							ForceRefresh: false,
							ShowProgress: false,
						})
					}
					return updated, true, nil
				}
			}
			return updated, needsFetch, nil
		},
		// Manual 'r' refresh still honors active HTTP 429 backoffs inside UsageCache.Reserve.
		Refresh: func(rctx context.Context) ([]provider.Slot, error) {
			latestReg, lerr := a.Vault.LoadRegistry()
			if lerr != nil {
				return nil, lerr
			}
			refreshed, _, _ := a.buildSlotsWithOptions(rctx, latestReg, watchProviders, true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: true,
				ShowProgress: false,
			})
			return refreshed, nil
		},
		OnSwitch: func(sctx context.Context, slot provider.Slot) (string, []provider.Slot, error) {
			p, perr := a.providerByName(slot.Record.Provider)
			if perr != nil {
				return "", nil, perr
			}
			res, serr := p.Switch(sctx, slot.Record.ID, provider.SwitchOptions{
				Target: a.defaultSwitchTarget(),
			})
			if serr != nil {
				return "", nil, serr
			}
			latestReg, lerr := a.Vault.LoadRegistry()
			if lerr != nil {
				return "", nil, lerr
			}
			updated, _, _ := a.buildSlotsWithOptions(sctx, latestReg, watchProviders, true, quotaFetchOptions{
				AutoFetch:    false,
				ForceRefresh: false,
				ShowProgress: false,
			})
			toLabel := res.ToDesc
			if toLabel == "" {
				toLabel = accountDisplayName(slot.Record.Alias, slot.Record.Email, slot.Record.ID)
			}
			if !res.Switched {
				return fmt.Sprintf("%s already active: %s", res.Provider, toLabel), updated, nil
			}
			return fmt.Sprintf("Switched %s -> %s", res.Provider, toLabel), updated, nil
		},
		OnBest: func(bctx context.Context, provName string) (string, []provider.Slot, error) {
			p, perr := a.providerByName(provName)
			if perr != nil {
				return "", nil, perr
			}
			latestReg, lerr := a.Vault.LoadRegistry()
			if lerr != nil {
				return "", nil, lerr
			}
			slots, liveByProv, _ := a.buildSlotsWithOptions(bctx, latestReg, watchProviders, true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: false,
				ShowProgress: false,
			})
			bestRes := a.rankProviderSlots(p.Name(), latestReg, slots, liveByProv, rank.Options{
				Strategy: a.defaultRankStrategy(),
				MinPct:   rank.DefaultMinPct,
			})
			if !bestRes.Found || bestRes.Best == nil {
				return fmt.Sprintf("%s: %s", p.Name(), bestRes.Reason), slots, nil
			}
			name := accountDisplayName(bestRes.Best.Record.Alias, bestRes.Best.Record.Email, bestRes.Best.Record.ID)
			if bestRes.AlreadyBest {
				if bestRes.Best.RemainingPct != nil {
					return fmt.Sprintf("%s already on best: %s (%.0f%%)", p.Name(), name, *bestRes.Best.RemainingPct), slots, nil
				}
				return fmt.Sprintf("%s already on best: %s (api-key)", p.Name(), name), slots, nil
			}
			swRes, serr := p.Switch(bctx, bestRes.Best.Record.ID, provider.SwitchOptions{
				Target:       a.defaultSwitchTarget(),
				SkipDisabled: true,
			})
			if serr != nil {
				return "", slots, serr
			}
			afterReg, _ := a.Vault.LoadRegistry()
			if afterReg != nil {
				slots, _, _ = a.buildSlotsWithOptions(bctx, afterReg, watchProviders, true, quotaFetchOptions{
					AutoFetch:    false,
					ForceRefresh: false,
					ShowProgress: false,
				})
			}
			toLabel := swRes.ToDesc
			if toLabel == "" {
				toLabel = name
			}
			if bestRes.Best.RemainingPct != nil {
				return fmt.Sprintf("Switched %s to best: %s (%.0f%%)", p.Name(), toLabel, *bestRes.Best.RemainingPct), slots, nil
			}
			return fmt.Sprintf("Switched %s to best: %s (api-key)", p.Name(), toLabel), slots, nil
		},
		OnAlias: func(actx context.Context, slot provider.Slot, newAlias string) (string, []provider.Slot, error) {
			return a.tuiUpdateAlias(actx, watchProviders, slot, newAlias)
		},
		OnToggleDisabled: func(dctx context.Context, slot provider.Slot) (string, []provider.Slot, error) {
			return a.tuiToggleDisabled(dctx, watchProviders, slot)
		},
		ProbePanes:  a.probePaneSummary,
		ReloadPanes: a.reloadStalledPanesInline,
	})
	if err != nil {
		return a.fail(g, 1, err)
	}
	return 0
}
