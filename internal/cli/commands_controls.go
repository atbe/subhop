package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/store"
)

func (a *App) cmdDisable(ctx context.Context, g GlobalFlags, args []string) int {
	return a.cmdSetDisabled(ctx, g, args, true)
}

func (a *App) cmdEnable(ctx context.Context, g GlobalFlags, args []string) int {
	return a.cmdSetDisabled(ctx, g, args, false)
}

func (a *App) cmdSetDisabled(ctx context.Context, g GlobalFlags, args []string, disabled bool) int {
	verb := "enable"
	if disabled {
		verb = "disable"
	}
	fs := a.newFlagSet(verb)
	provFlag := fs.String("provider", "", "provider (claude|agy|codex|grok)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := fs.Args()
	var target string
	switch len(pos) {
	case 1:
		target = pos[0]
	case 2:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra argument when --provider is already set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q", pos[0]))
		}
		provFilter = strings.ToLower(pos[0])
		target = pos[1]
	default:
		return a.fail(g, 2, fmt.Errorf("usage: subhop %s [provider] <alias|email|id>", verb))
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}

	changed := rec.Disabled != disabled
	if changed {
		rec.Disabled = disabled
		reg.UpsertAccount(rec)
		if err := a.Vault.SaveRegistry(reg); err != nil {
			return a.fail(g, 1, err)
		}
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"provider": rec.Provider,
			"id":       rec.ID,
			"disabled": rec.Disabled,
			"changed":  changed,
			"account":  rec,
		})
	}
	if !g.Quiet {
		name := accountDisplayName(rec.Alias, rec.Email, rec.ID)
		if disabled {
			if changed {
				_, _ = fmt.Fprintf(a.Stdout, "Disabled %s account %s (skipped by best/rotate; explicit 'subhop use' still works)\n", rec.Provider, name)
			} else {
				_, _ = fmt.Fprintf(a.Stdout, "%s account %s is already disabled\n", rec.Provider, name)
			}
		} else {
			if changed {
				_, _ = fmt.Fprintf(a.Stdout, "Enabled %s account %s\n", rec.Provider, name)
			} else {
				_, _ = fmt.Fprintf(a.Stdout, "%s account %s is already enabled\n", rec.Provider, name)
			}
		}
	}
	return 0
}

func (a *App) cmdPriority(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("priority")
	provFlag := fs.String("provider", "", "provider (claude|agy|codex|grok)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	// Separate flags from positionals while keeping negative numbers (e.g. "-1")
	// as positionals so Go's flag package does not reject them as unknown flags.
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 && (arg[1] < '0' || arg[1] > '9') {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") && strings.TrimLeft(arg, "-") == "provider" && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, arg)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.ToLower(strings.TrimSpace(*provFlag))
	pos := append(fs.Args(), posArgs...)
	var target, prioRaw string
	switch len(pos) {
	case 2:
		target = pos[0]
		prioRaw = strings.TrimSpace(pos[1])
	case 3:
		if provFilter != "" {
			return a.fail(g, 2, errors.New("unexpected extra argument when --provider is already set"))
		}
		if !a.isProviderName(pos[0]) {
			return a.fail(g, 2, fmt.Errorf("unknown provider %q", pos[0]))
		}
		provFilter = strings.ToLower(pos[0])
		target = pos[1]
		prioRaw = strings.TrimSpace(pos[2])
	default:
		return a.fail(g, 2, errors.New("usage: subhop priority [provider] <alias|email|id> <0-1000>"))
	}

	prio, err := strconv.Atoi(prioRaw)
	if err != nil || prio < store.MinPriority || prio > store.MaxPriority {
		return a.fail(g, 2, fmt.Errorf("invalid priority %q (expected integer between %d and %d)", prioRaw, store.MinPriority, store.MaxPriority))
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := a.resolveAccount(reg, provFilter, target)
	if err != nil {
		return a.fail(g, 1, err)
	}

	prev := rec.Priority
	changed := prev != prio
	if changed {
		rec.Priority = prio
		reg.UpsertAccount(rec)
		if err := a.Vault.SaveRegistry(reg); err != nil {
			return a.fail(g, 1, err)
		}
	}

	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":                true,
			"provider":          rec.Provider,
			"id":                rec.ID,
			"priority":          rec.Priority,
			"previous_priority": prev,
			"changed":           changed,
			"account":           rec,
		})
	}
	if !g.Quiet {
		name := accountDisplayName(rec.Alias, rec.Email, rec.ID)
		if changed {
			_, _ = fmt.Fprintf(a.Stdout, "Updated priority for %s account %s: %d -> %d\n", rec.Provider, name, prev, rec.Priority)
		} else {
			_, _ = fmt.Fprintf(a.Stdout, "Priority for %s account %s is already %d\n", rec.Provider, name, rec.Priority)
		}
	}
	return 0
}
