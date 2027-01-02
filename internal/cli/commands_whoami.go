package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

type whoamiRow struct {
	Provider      string                  `json:"provider"`
	LoggedIn      bool                    `json:"logged_in"`
	Email         string                  `json:"email,omitempty"`
	Alias         string                  `json:"alias,omitempty"`
	AccountID     string                  `json:"account_id,omitempty"`
	Plan          string                  `json:"plan,omitempty"`
	AuthMethod    string                  `json:"auth_method,omitempty"`
	Source        string                  `json:"source,omitempty"`
	Drifted       bool                    `json:"drifted,omitempty"`
	VaultExpected string                  `json:"vault_expected,omitempty"`
	Wiped         bool                    `json:"wiped,omitempty"`
	Quota         *provider.QuotaSnapshot `json:"quota,omitempty"`
}

func (a *App) cmdWhoami(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("whoami")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "filter by provider (claude|agy|codex|grok)")
	withQuota := fs.Bool("quota", false, "include compact live/cached quota suffix")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	ps, err := a.selectedProviders(*provFlag)
	if err != nil {
		return a.fail(g, 2, err)
	}
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}

	var quotaByProv map[string]*provider.QuotaSnapshot
	if *withQuota {
		slots, _, _ := a.buildSlotsWithOptions(ctx, reg, ps, true, quotaFetchOptions{
			AutoFetch:    true,
			ForceRefresh: false,
			ShowProgress: false,
		})
		quotaByProv = make(map[string]*provider.QuotaSnapshot, len(ps))
		for i := range slots {
			if slots[i].Active && slots[i].Quota != nil {
				quotaByProv[slots[i].Record.Provider] = slots[i].Quota
			}
		}
	}

	rows := make([]whoamiRow, 0, len(ps))
	for _, p := range ps {
		accts := reg.AccountsForProvider(p.Name())
		live, lerr := p.InspectLive(ctx, accts)
		row := whoamiRow{
			Provider: p.Name(),
		}
		if lerr == nil && live.Found && !live.Wiped {
			row.LoggedIn = true
			row.Email = strings.TrimSpace(live.Email)
			row.AccountID = strings.TrimSpace(live.MatchedID)
			row.AuthMethod = strings.TrimSpace(live.AuthMethod)
			row.Source = strings.TrimSpace(live.Source)
			if row.AccountID != "" {
				if rec, ok := reg.FindAccount(p.Name(), row.AccountID); ok {
					row.Alias = strings.TrimSpace(rec.Alias)
					if row.Email == "" {
						row.Email = strings.TrimSpace(rec.Email)
					}
					row.Plan = strings.TrimSpace(rec.Plan)
					if row.AuthMethod == "" {
						row.AuthMethod = strings.TrimSpace(rec.AuthMethod)
					}
				}
			}
		} else if lerr == nil && live.Wiped {
			row.Wiped = true
		}

		expectedID := ""
		if st, ok := reg.Providers[p.Name()]; ok {
			expectedID = strings.TrimSpace(st.ActiveID)
		}
		if expectedID != "" && row.AccountID != expectedID {
			row.Drifted = true
			if expRec, ok := reg.FindAccount(p.Name(), expectedID); ok {
				row.VaultExpected = whoamiAccountLabel(expRec)
			} else {
				row.VaultExpected = expectedID
			}
		}
		if *withQuota && quotaByProv != nil {
			row.Quota = quotaByProv[p.Name()]
		}
		rows = append(rows, row)
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":        true,
			"providers": rows,
		})
	}

	pal := makePalette(a.useColor(g))
	now := a.now()
	for _, r := range rows {
		var parts []string
		if !r.LoggedIn {
			label := "(not logged in)"
			if r.Wiped {
				label = "(logged out / wiped)"
			}
			parts = append(parts, pal.dim+label+pal.reset)
		} else {
			ident := r.Email
			if ident == "" {
				ident = r.AccountID
			}
			if ident == "" {
				ident = "(unmanaged login)"
			}
			if r.Alias != "" && r.Alias != ident {
				ident = fmt.Sprintf("%s (%s)", r.Alias, ident)
			}
			parts = append(parts, ident)
			tag := r.Plan
			if tag == "" {
				tag = r.AuthMethod
			}
			if tag != "" {
				parts = append(parts, pal.dim+"["+tag+"]"+pal.reset)
			}
		}
		if r.Drifted {
			parts = append(parts, pal.amber+fmt.Sprintf("(drifted from vault: %s)", r.VaultExpected)+pal.reset)
		}
		if *withQuota && r.Quota != nil {
			if qSummary := compactWhoamiQuota(r.Quota, now); qSummary != "" {
				parts = append(parts, pal.dim+qSummary+pal.reset)
			}
		}
		_, _ = fmt.Fprintf(a.Stdout, "%-7s %s\n", r.Provider, strings.Join(parts, " "))
	}
	return 0
}

func whoamiAccountLabel(rec store.AccountRecord) string {
	if strings.TrimSpace(rec.Alias) != "" {
		return strings.TrimSpace(rec.Alias)
	}
	if strings.TrimSpace(rec.Email) != "" {
		return strings.TrimSpace(rec.Email)
	}
	return rec.ID
}

func compactWhoamiQuota(q *provider.QuotaSnapshot, now time.Time) string {
	if q == nil {
		return ""
	}
	if isPayGoQuota(q) {
		if q.Error != "" {
			return "(" + classifyQuotaError(q.Error, q.BackoffUntil, now) + ")"
		}
		return "(pay-as-you-go)"
	}
	if q.Error != "" && len(q.Buckets) == 0 {
		return "(" + classifyQuotaError(q.Error, q.BackoffUntil, now) + ")"
	}
	if q.BindingRemPct != nil {
		if q.LimitingGroup != "" {
			return fmt.Sprintf("%.0f%% (%s)", *q.BindingRemPct, q.LimitingGroup)
		}
		return fmt.Sprintf("%.0f%%", *q.BindingRemPct)
	}
	return ""
}
