package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func (a *App) cmdInit(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("init")
	dryRun := fs.Bool("dry-run", false, "preview onboarding actions without modifying files")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	type initAction struct {
		Step   string `json:"step"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	var actions []initAction

	// 1) Starter config.json
	_, statErr := os.Stat(a.Paths.ConfigFile)
	cfgExists := statErr == nil
	switch {
	case cfgExists:
		actions = append(actions, initAction{Step: "config", Status: "ok", Detail: a.Paths.ConfigFile + " (already exists)"})
	case *dryRun:
		actions = append(actions, initAction{Step: "config", Status: "dry-run", Detail: "would create " + a.Paths.ConfigFile})
	default:
		if err := config.SaveSettings(a.Paths.ConfigFile, config.DefaultSettings()); err != nil {
			return a.fail(g, 1, err)
		}
		actions = append(actions, initAction{Step: "config", Status: "created", Detail: a.Paths.ConfigFile})
	}

	// 2) Adopt live sessions per registered provider if present and not already managed.
	reg, err := a.Vault.LoadRegistry()
	if err != nil {
		return a.fail(g, 1, err)
	}
	for _, p := range a.Registry.All() {
		accts := reg.AccountsForProvider(p.Name())
		live, err := p.InspectLive(ctx, accts)
		if err != nil {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "warn", Detail: ScrubError(err)})
			continue
		}
		if !live.Found {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "skip", Detail: "no active login detected"})
			continue
		}
		if live.MatchedID != "" {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "ok", Detail: "already managed (" + live.MatchedID + ")"})
			continue
		}
		if *dryRun {
			desc := live.Email
			if desc == "" {
				desc = live.Source
			}
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "dry-run", Detail: "would adopt live session (" + desc + ")"})
			continue
		}
		rec, err := p.CaptureLive(ctx, "")
		if err != nil {
			actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "warn", Detail: ScrubError(err)})
			continue
		}
		actions = append(actions, initAction{Step: "adopt:" + p.Name(), Status: "adopted", Detail: accountDisplayName(rec.Alias, rec.Email, rec.ID)})
	}

	if !*dryRun {
		if latestReg, rerr := a.Vault.LoadRegistry(); rerr == nil && latestReg != nil {
			for _, p := range a.Registry.All() {
				if len(latestReg.AccountsForProvider(p.Name())) == 0 {
					continue
				}
				if sp, ok := p.(provider.AccountSyncProvider); ok {
					_ = sp.SyncLocalConfig(ctx)
				}
			}
		}
	}

	// 3) Warm live quotas concurrently for managed accounts (best-effort, non-fatal).
	var initSlots []provider.Slot
	if !*dryRun {
		if latestReg, rerr := a.Vault.LoadRegistry(); rerr == nil && len(latestReg.Accounts) > 0 {
			initSlots, _, _ = a.buildSlotsWithOptions(ctx, latestReg, a.Registry.All(), true, quotaFetchOptions{
				AutoFetch:    true,
				ForceRefresh: false,
				ShowProgress: !g.JSON && !g.Quiet,
			})
		}
	}

	// 4) Read-only doctor summary.
	checks := a.collectDoctorChecks(ctx, "")
	hasFail := false
	for _, c := range checks {
		if c.Status == "fail" {
			hasFail = true
		}
	}

	if g.JSON {
		out := map[string]any{
			"ok":      !hasFail,
			"dry_run": *dryRun,
			"actions": actions,
			"checks":  checks,
		}
		if len(initSlots) > 0 {
			out["accounts"] = initSlots
		}
		code := writeJSON(a.Stdout, out)
		if hasFail {
			return 1
		}
		return code
	}

	pal := makePalette(a.useColor(g))
	_, _ = fmt.Fprintln(a.Stdout, "1) Onboarding")
	for _, act := range actions {
		_, _ = fmt.Fprintf(a.Stdout, "   [%s] %s: %s\n", act.Status, act.Step, act.Detail)
	}
	if len(initSlots) > 0 {
		now := a.now()
		_, _ = fmt.Fprintln(a.Stdout, "\n2) Live quotas")
		for _, s := range initSlots {
			name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
			_, _ = fmt.Fprintf(a.Stdout, "   %s  %s%s%s\n", RenderProviderTag(s.Record.Provider, pal), pal.bold, name, pal.reset)
			for _, ql := range RenderQuotaLines(s.Record.Provider, s.Quota, pal, now, "     ") {
				_, _ = fmt.Fprintln(a.Stdout, ql)
			}
		}
		_, _ = fmt.Fprintln(a.Stdout, "\n3) Health checks")
	} else {
		_, _ = fmt.Fprintln(a.Stdout, "\n2) Health checks")
	}
	a.renderDoctorChecks(checks, a.useColor(g))
	if hasFail {
		return 1
	}
	return 0
}

func (a *App) collectDoctorChecks(ctx context.Context, provFilter string) []provider.DoctorCheck {
	return a.collectDoctorChecksWithOptions(ctx, provFilter, false)
}

func (a *App) collectDoctorChecksWithOptions(ctx context.Context, provFilter string, readOnly bool) []provider.DoctorCheck {
	var checks []provider.DoctorCheck

	// Vault directory permissions.
	if info, err := os.Lstat(a.Paths.DataDir); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s does not exist yet", a.Paths.DataDir),
			Remediation: "subhop init",
		})
	} else if info.Mode()&os.ModeSymlink != 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir",
			Status:      "fail",
			Detail:      fmt.Sprintf("%s is a symlink", a.Paths.DataDir),
			Remediation: "Replace SUBHOP_HOME with a regular private directory (chmod 0700)",
		})
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.dir.perms",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s has permissive mode %04o (expected 0700)", a.Paths.DataDir, info.Mode().Perm()),
			Remediation: fmt.Sprintf("chmod 0700 %q", a.Paths.DataDir),
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "vault.dir",
			Status: "ok",
			Detail: fmt.Sprintf("%s (%04o)", a.Paths.DataDir, info.Mode().Perm()),
		})
	}

	// Sensitive vault files: encryption.key, config.json, registry.json.
	for _, item := range []struct {
		name string
		path string
	}{
		{"vault.encryption_key", a.Paths.EncryptionKey},
		{"vault.config", a.Paths.ConfigFile},
		{"vault.registry", a.Paths.RegistryFile},
	} {
		info, err := os.Lstat(item.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			checks = append(checks, provider.DoctorCheck{
				Name:   item.name,
				Status: "fail",
				Detail: ScrubError(err),
			})
			continue
		}
		if !info.Mode().IsRegular() {
			checks = append(checks, provider.DoctorCheck{
				Name:        item.name,
				Status:      "fail",
				Detail:      fmt.Sprintf("%s is not a regular file", item.path),
				Remediation: fmt.Sprintf("Remove symlink/special file at %q and run 'subhop rebuild'", item.path),
			})
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			checks = append(checks, provider.DoctorCheck{
				Name:        item.name,
				Status:      "warn",
				Detail:      fmt.Sprintf("%s has mode %04o (expected 0600)", item.path, info.Mode().Perm()),
				Remediation: fmt.Sprintf("chmod 0600 %q", item.path),
			})
			continue
		}
		checks = append(checks, provider.DoctorCheck{
			Name:   item.name,
			Status: "ok",
			Detail: fmt.Sprintf("%s (%04o)", filepath.Base(item.path), info.Mode().Perm()),
		})
	}

	// Pending switch journals (per-provider namespaced + legacy).
	if a.Vault != nil {
		journals, err := a.Vault.PendingJournals()
		if err != nil {
			checks = append(checks, provider.DoctorCheck{
				Name:        "vault.journal",
				Status:      "fail",
				Detail:      "corrupt journal file: " + ScrubError(err),
				Remediation: "Inspect backups with 'subhop backup list' then run 'subhop rebuild'",
			})
		} else {
			matched := 0
			for _, j := range journals {
				if provFilter != "" && !strings.EqualFold(j.Provider, provFilter) {
					continue
				}
				matched++
				checkName := "vault.journal"
				if j.Provider != "" {
					checkName = "vault.journal." + j.Provider
				}
				checks = append(checks, provider.DoctorCheck{
					Name:        checkName,
					Status:      "warn",
					Detail:      fmt.Sprintf("pending switch journal for %s (phase=%s, target=%s)", j.Provider, j.Phase, j.TargetID),
					Remediation: "subhop rebuild --recover-journal",
				})
			}
			if matched == 0 {
				checks = append(checks, provider.DoctorCheck{
					Name:   "vault.journal",
					Status: "ok",
					Detail: "no pending crash journal",
				})
			}
		}
	}

	// Load registry & check unresolved refresh intents.
	var reg *store.Registry
	if a.Vault != nil {
		var err error
		reg, err = a.Vault.LoadRegistry()
		if err != nil {
			checks = append(checks, provider.DoctorCheck{
				Name:        "vault.registry.parse",
				Status:      "fail",
				Detail:      ScrubError(err),
				Remediation: "subhop rebuild",
			})
			reg = store.NewRegistry()
		}
	} else {
		reg = store.NewRegistry()
	}

	ps, err := a.selectedProviders(provFilter)
	if err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:   "providers",
			Status: "fail",
			Detail: ScrubError(err),
		})
		return checks
	}

	for _, p := range ps {
		if a.Vault != nil {
			for _, acct := range reg.AccountsForProvider(p.Name()) {
				if intent, err := a.Vault.ReadRefreshIntent(p.Name(), acct.ID); err == nil && intent != nil {
					checks = append(checks, provider.DoctorCheck{
						Name:        fmt.Sprintf("vault.refresh_intent.%s.%s", p.Name(), acct.ID),
						Status:      "warn",
						Detail:      fmt.Sprintf("unresolved refresh intent since %s", intent.StartedAt.Format("2006-01-02T15:04:05Z")),
						Remediation: fmt.Sprintf("Re-authenticate %s account %s: subhop login --provider %s", p.Name(), accountDisplayName(acct.Alias, acct.Email, acct.ID), p.Name()),
					})
				}
			}
		}
		var provChecks []provider.DoctorCheck
		if readOnly {
			if rop, ok := p.(provider.DoctorReadOnlyProvider); ok {
				provChecks = rop.DoctorReadOnly(ctx, reg)
			} else {
				provChecks = p.Doctor(ctx, reg)
			}
		} else {
			provChecks = p.Doctor(ctx, reg)
		}
		for _, c := range provChecks {
			c.Detail = ScrubSecrets(c.Detail)
			c.Remediation = ScrubSecrets(c.Remediation)
			checks = append(checks, c)
		}
	}
	if staleLocks := a.findStaleVaultLocks(); len(staleLocks) > 0 {
		names := make([]string, 0, len(staleLocks))
		for _, sl := range staleLocks {
			names = append(names, filepath.Base(sl.path))
		}
		sort.Strings(names)
		checks = append(checks, provider.DoctorCheck{
			Name:        "vault.locks",
			Status:      "warn",
			Detail:      "stale lock(s) detected: " + strings.Join(names, ", "),
			Remediation: "subhop doctor --fix",
		})
	}
	return checks
}

type staleLockCandidate struct {
	path       string
	staleAfter time.Duration
	isDir      bool
}

// findStaleVaultLocks returns verified empty, stale proper-lockfile directories in DataDir.
// Advisory flock anchor files (.subhop.lock, .usage-cache.lock) and active .takeover dirs
// are intentionally never unlinked so concurrent mutual exclusion is preserved.
func (a *App) findStaleVaultLocks() []staleLockCandidate {
	if a.Paths.DataDir == "" {
		return nil
	}
	entries, err := os.ReadDir(a.Paths.DataDir)
	if err != nil {
		return nil
	}
	var out []staleLockCandidate
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".lock") {
			continue
		}
		full := filepath.Join(a.Paths.DataDir, name)
		info, lerr := os.Lstat(full)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			continue
		}
		staleAfter := lock.ClaudeCredentialsStaleness
		if time.Since(info.ModTime()) > staleAfter {
			if sub, rerr := os.ReadDir(full); rerr == nil && len(sub) == 0 {
				out = append(out, staleLockCandidate{path: full, staleAfter: staleAfter, isDir: true})
			}
		}
	}
	return out
}

type doctorSummary struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}

type doctorRepairAction struct {
	Category string `json:"category"`
	Target   string `json:"target"`
	Status   string `json:"status"` // "fixed" | "dry-run" | "failed"
	Detail   string `json:"detail"`
}

func summarizeDoctorChecks(checks []provider.DoctorCheck) doctorSummary {
	var s doctorSummary
	for _, c := range checks {
		switch c.Status {
		case "ok":
			s.OK++
		case "warn":
			s.Warn++
		case "fail":
			s.Fail++
		}
	}
	return s
}

func (a *App) runDoctorRepairs(ctx context.Context, provFilter string, dryRun bool) []doctorRepairAction {
	var actions []doctorRepairAction
	ps, err := a.selectedProviders(provFilter)
	if err != nil {
		return []doctorRepairAction{{
			Category: "providers",
			Target:   provFilter,
			Status:   "failed",
			Detail:   ScrubError(err),
		}}
	}

	// (a) Tighten loose Unix permissions on vault dirs/files and provider credential files.
	if runtime.GOOS != "windows" {
		seen := make(map[string]bool)
		checkPerm := func(path string, want os.FileMode, isDir bool) {
			if path == "" || seen[path] {
				return
			}
			seen[path] = true
			info, lerr := os.Lstat(path)
			if lerr != nil || info.Mode()&os.ModeSymlink != 0 {
				return
			}
			if isDir {
				if !info.IsDir() {
					return
				}
			} else {
				if !info.Mode().IsRegular() {
					return
				}
			}
			cur := info.Mode().Perm()
			if cur&0o077 == 0 {
				return
			}
			if dryRun {
				actions = append(actions, doctorRepairAction{
					Category: "permissions",
					Target:   path,
					Status:   "dry-run",
					Detail:   fmt.Sprintf("would tighten mode %04o -> %04o", cur, want),
				})
				return
			}
			if cerr := chmodNoFollow(path, want, isDir); cerr != nil {
				actions = append(actions, doctorRepairAction{
					Category: "permissions",
					Target:   path,
					Status:   "failed",
					Detail:   fmt.Sprintf("chmod %04o failed: %s", want, ScrubError(cerr)),
				})
				return
			}
			actions = append(actions, doctorRepairAction{
				Category: "permissions",
				Target:   path,
				Status:   "fixed",
				Detail:   fmt.Sprintf("tightened mode %04o -> %04o", cur, want),
			})
		}

		for _, dir := range []string{a.Paths.DataDir, a.Paths.AccountsDir, a.Paths.BackupsDir, a.Paths.SessionsDir} {
			checkPerm(dir, config.PrivateDirMode(), true)
		}
		for _, f := range []string{a.Paths.EncryptionKey, a.Paths.ConfigFile, a.Paths.RegistryFile, a.Paths.UsageCache} {
			checkPerm(f, config.PrivateFileMode(), false)
		}
		for _, tree := range []string{a.Paths.AccountsDir, a.Paths.BackupsDir} {
			if _, serr := os.Lstat(tree); serr != nil {
				continue
			}
			_ = filepath.WalkDir(tree, func(p string, d os.DirEntry, werr error) error {
				if werr != nil {
					return werr
				}
				if p == tree {
					return nil
				}
				if d.Type()&os.ModeSymlink != 0 {
					return nil
				}
				if d.IsDir() {
					checkPerm(p, config.PrivateDirMode(), true)
				} else if d.Type().IsRegular() {
					checkPerm(p, config.PrivateFileMode(), false)
				}
				return nil
			})
		}
		for _, p := range ps {
			if fp, ok := p.(provider.DoctorFixProvider); ok {
				for _, t := range fp.DoctorPermissionTargets() {
					checkPerm(t.Path, t.Mode, t.IsDir)
				}
			}
		}
	}

	// (b) Clean verified empty stale proper-lockfile directories via serialized .takeover protocol.
	// Advisory flock anchor files are intentionally never unlinked so concurrent waiters never split inodes.
	seenLocks := make(map[string]bool)
	cleanLock := func(cand staleLockCandidate) {
		if cand.path == "" || !cand.isDir || seenLocks[cand.path] {
			return
		}
		seenLocks[cand.path] = true
		info, lerr := os.Lstat(cand.path)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return
		}
		age := time.Since(info.ModTime()).Round(time.Second)
		if age <= cand.staleAfter {
			return
		}
		sub, rerr := os.ReadDir(cand.path)
		if rerr != nil || len(sub) > 0 {
			return
		}
		if dryRun {
			actions = append(actions, doctorRepairAction{
				Category: "locks",
				Target:   cand.path,
				Status:   "dry-run",
				Detail:   fmt.Sprintf("would remove stale lock dir (age %s > %s)", age, cand.staleAfter),
			})
			return
		}
		if lock.RemoveStaleProperLock(cand.path, cand.staleAfter) {
			actions = append(actions, doctorRepairAction{
				Category: "locks",
				Target:   cand.path,
				Status:   "fixed",
				Detail:   fmt.Sprintf("removed stale lock dir (age %s > %s)", age, cand.staleAfter),
			})
		} else {
			actions = append(actions, doctorRepairAction{
				Category: "locks",
				Target:   cand.path,
				Status:   "failed",
				Detail:   "stale lock dir could not be removed cleanly",
			})
		}
	}

	for _, vl := range a.findStaleVaultLocks() {
		cleanLock(vl)
	}
	for _, p := range ps {
		if fp, ok := p.(provider.DoctorFixProvider); ok {
			for _, lt := range fp.DoctorLockTargets() {
				cleanLock(staleLockCandidate{
					path:       lt.Path,
					staleAfter: lt.StaleAfter,
					isDir:      lt.IsDir,
				})
			}
		}
	}

	// (c) Recover pending crash journals safely via RecoverJournal.
	if a.Vault != nil {
		if journals, jerr := a.Vault.PendingJournals(); jerr == nil {
			for _, j := range journals {
				if provFilter != "" && !strings.EqualFold(j.Provider, provFilter) {
					continue
				}
				p, perr := a.providerByName(j.Provider)
				if perr != nil {
					actions = append(actions, doctorRepairAction{
						Category: "journal",
						Target:   j.Provider,
						Status:   "failed",
						Detail:   ScrubError(perr),
					})
					continue
				}
				if dryRun {
					actions = append(actions, doctorRepairAction{
						Category: "journal",
						Target:   j.Provider,
						Status:   "dry-run",
						Detail:   fmt.Sprintf("would recover pending switch journal (phase=%s, target=%s)", j.Phase, j.TargetID),
					})
					continue
				}
				if rerr := p.RecoverJournal(ctx, j); rerr != nil {
					actions = append(actions, doctorRepairAction{
						Category: "journal",
						Target:   j.Provider,
						Status:   "failed",
						Detail:   ScrubError(rerr),
					})
					continue
				}
				actions = append(actions, doctorRepairAction{
					Category: "journal",
					Target:   j.Provider,
					Status:   "fixed",
					Detail:   fmt.Sprintf("recovered pending switch journal (target=%s)", j.TargetID),
				})
			}
		}
	}

	// (d) Adopt unregistered live CLI accounts cleanly.
	if a.Vault != nil {
		for _, p := range ps {
			reg, rerr := a.Vault.LoadRegistry()
			if rerr != nil {
				continue
			}
			live, lerr := p.InspectLive(ctx, reg.AccountsForProvider(p.Name()))
			if lerr != nil || !live.Found || live.Wiped || live.KeyringFileDrift || live.MatchedID != "" {
				continue
			}
			desc := live.Email
			if desc == "" {
				desc = live.Source
			}
			if dryRun {
				actions = append(actions, doctorRepairAction{
					Category: "adopt",
					Target:   p.Name(),
					Status:   "dry-run",
					Detail:   fmt.Sprintf("would adopt unregistered live account (%s)", desc),
				})
				continue
			}
			rec, cerr := p.CaptureLive(ctx, "")
			if cerr != nil {
				actions = append(actions, doctorRepairAction{
					Category: "adopt",
					Target:   p.Name(),
					Status:   "failed",
					Detail:   ScrubError(cerr),
				})
				continue
			}
			actions = append(actions, doctorRepairAction{
				Category: "adopt",
				Target:   p.Name(),
				Status:   "fixed",
				Detail:   fmt.Sprintf("adopted live account %s (%s)", accountDisplayName(rec.Alias, rec.Email, rec.ID), rec.ID),
			})
		}
	}

	// (e) Clear provably false quarantine when live credentials are healthy and reconciled.
	if a.Vault != nil {
		for _, p := range ps {
			reg, rerr := a.Vault.LoadRegistry()
			if rerr != nil {
				continue
			}
			accts := reg.AccountsForProvider(p.Name())
			live, lerr := p.InspectLive(ctx, accts)
			if lerr != nil || !live.Found || live.Wiped || live.KeyringFileDrift || live.MatchedID == "" {
				continue
			}
			rec, ok := reg.FindAccount(p.Name(), live.MatchedID)
			if !ok || !rec.Quarantined {
				continue
			}
			targetDesc := fmt.Sprintf("%s/%s", p.Name(), accountDisplayName(rec.Alias, rec.Email, rec.ID))
			if dryRun {
				actions = append(actions, doctorRepairAction{
					Category: "quarantine",
					Target:   targetDesc,
					Status:   "dry-run",
					Detail:   "would clear false quarantine after verifying healthy live credentials",
				})
				continue
			}
			if fp, hasFix := p.(provider.DoctorFixProvider); hasFix {
				healed, herr := fp.ReconcileQuarantinedLive(ctx, rec.ID)
				if herr != nil {
					actions = append(actions, doctorRepairAction{
						Category: "quarantine",
						Target:   targetDesc,
						Status:   "failed",
						Detail:   ScrubError(herr),
					})
					continue
				}
				if healed {
					actions = append(actions, doctorRepairAction{
						Category: "quarantine",
						Target:   targetDesc,
						Status:   "fixed",
						Detail:   "reconciled healthy live credentials and cleared false quarantine",
					})
				}
				continue
			}
			h, herr := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
			if herr != nil {
				actions = append(actions, doctorRepairAction{
					Category: "quarantine",
					Target:   targetDesc,
					Status:   "failed",
					Detail:   ScrubError(herr),
				})
				continue
			}
			curReg, lerr2 := a.Vault.LoadRegistry()
			if lerr2 == nil {
				if curRec, found := curReg.FindAccount(p.Name(), rec.ID); found && curRec.Quarantined {
					curRec.Quarantined = false
					curRec.QuarantineMsg = ""
					curRec.QuarantineAt = nil
					curReg.UpsertAccount(curRec)
					if serr := a.Vault.SaveRegistry(curReg); serr != nil {
						actions = append(actions, doctorRepairAction{
							Category: "quarantine",
							Target:   targetDesc,
							Status:   "failed",
							Detail:   ScrubError(serr),
						})
					} else {
						actions = append(actions, doctorRepairAction{
							Category: "quarantine",
							Target:   targetDesc,
							Status:   "fixed",
							Detail:   "cleared false quarantine for healthy live account",
						})
					}
				}
			}
			_ = h.Unlock()
		}
	}

	// (f) Sync missing local CLI configuration (for example, Antigravity cache/onboarding.json).
	for _, p := range ps {
		lcp, ok := p.(provider.DoctorLocalConfigProvider)
		if !ok {
			continue
		}
		needed, detail := lcp.NeedsLocalConfigSync(ctx)
		if !needed {
			continue
		}
		if dryRun {
			actions = append(actions, doctorRepairAction{
				Category: "local_config",
				Target:   p.Name(),
				Status:   "dry-run",
				Detail:   fmt.Sprintf("would sync local %s config (%s)", p.Name(), ScrubSecrets(detail)),
			})
			continue
		}
		if serr := lcp.SyncLocalConfig(ctx); serr != nil {
			actions = append(actions, doctorRepairAction{
				Category: "local_config",
				Target:   p.Name(),
				Status:   "failed",
				Detail:   ScrubError(serr),
			})
			continue
		}
		actions = append(actions, doctorRepairAction{
			Category: "local_config",
			Target:   p.Name(),
			Status:   "fixed",
			Detail:   fmt.Sprintf("synced local %s config (%s)", p.Name(), ScrubSecrets(detail)),
		})
	}

	return actions
}

func (a *App) renderDoctorChecks(checks []provider.DoctorCheck, useColor bool) {
	pal := makePalette(useColor)
	for _, c := range checks {
		tag := "[ok]"
		col := pal.green
		switch c.Status {
		case "warn":
			tag = "[warn]"
			col = pal.amber
		case "fail":
			tag = "[fail]"
			col = pal.red
		}
		_, _ = fmt.Fprintf(a.Stdout, "  %s%-6s%s %-30s %s\n", col, tag, pal.reset, c.Name, ScrubSecrets(c.Detail))
		if c.Remediation != "" {
			_, _ = fmt.Fprintf(a.Stdout, "         %sfix: %s%s\n", pal.dim, ScrubSecrets(c.Remediation), pal.reset)
		}
	}
}

func (a *App) cmdDoctor(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("doctor")
	provFlag := fs.String("provider", "", "limit provider checks to claude, agy, or codex")
	fixFlag := fs.Bool("fix", false, "safely repair deterministic local issues (permissions, stale locks, journals, live adoption, false quarantine)")
	dryRunFlag := fs.Bool("dry-run", false, "preview --fix repairs without modifying files or state")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	noColor := fs.Bool("no-color", g.NoColor, "disable ANSI colors")
	forceColor := fs.Bool("color", g.Color, "force ANSI colors")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	g.NoColor = *noColor
	g.Color = *forceColor

	fixMode := *fixFlag || *dryRunFlag
	if !fixMode {
		checks := a.collectDoctorChecks(ctx, *provFlag)
		summary := summarizeDoctorChecks(checks)

		if g.JSON {
			rc := writeJSON(a.Stdout, map[string]any{
				"ok":      summary.Fail == 0,
				"summary": summary,
				"checks":  checks,
			})
			if summary.Fail > 0 {
				return 1
			}
			return rc
		}

		a.renderDoctorChecks(checks, a.useColor(g))
		_, _ = fmt.Fprintf(a.Stdout, "\nSummary: %d ok, %d warn, %d fail\n", summary.OK, summary.Warn, summary.Fail)
		if summary.Fail > 0 {
			return 1
		}
		return 0
	}

	beforeChecks := a.collectDoctorChecksWithOptions(ctx, *provFlag, true)
	beforeSum := summarizeDoctorChecks(beforeChecks)
	repairs := a.runDoctorRepairs(ctx, *provFlag, *dryRunFlag)

	afterChecks := beforeChecks
	if !*dryRunFlag {
		afterChecks = a.collectDoctorChecksWithOptions(ctx, *provFlag, true)
	}
	afterSum := summarizeDoctorChecks(afterChecks)

	fixedCount, dryCount, failedRepairs := 0, 0, 0
	for _, r := range repairs {
		switch r.Status {
		case "fixed":
			fixedCount++
		case "dry-run":
			dryCount++
		case "failed":
			failedRepairs++
		}
	}
	ok := afterSum.Fail == 0 && failedRepairs == 0

	if g.JSON {
		rc := writeJSON(a.Stdout, map[string]any{
			"ok":      ok,
			"fix":     true,
			"dry_run": *dryRunFlag,
			"before":  beforeSum,
			"after":   afterSum,
			"summary": afterSum,
			"repairs": repairs,
			"checks":  afterChecks,
		})
		if !ok {
			return 1
		}
		return rc
	}

	pal := makePalette(a.useColor(g))
	if *dryRunFlag {
		_, _ = fmt.Fprintf(a.Stdout, "%sRepairs (dry-run):%s\n", pal.bold, pal.reset)
	} else {
		_, _ = fmt.Fprintf(a.Stdout, "%sRepairs:%s\n", pal.bold, pal.reset)
	}
	if len(repairs) == 0 {
		_, _ = fmt.Fprintf(a.Stdout, "  %sNo repairable local issues found.%s\n", pal.dim, pal.reset)
	} else {
		for _, r := range repairs {
			col := pal.green
			switch r.Status {
			case "dry-run":
				col = pal.cyan
			case "failed":
				col = pal.red
			}
			_, _ = fmt.Fprintf(a.Stdout, "  %s[%-7s]%s %-12s %s: %s\n", col, r.Status, pal.reset, r.Category, r.Target, ScrubSecrets(r.Detail))
		}
	}
	_, _ = fmt.Fprintf(a.Stdout, "\n%sHealth checks:%s\n", pal.bold, pal.reset)
	a.renderDoctorChecks(afterChecks, a.useColor(g))
	_, _ = fmt.Fprintf(a.Stdout, "\nBefore: %d ok, %d warn, %d fail\n", beforeSum.OK, beforeSum.Warn, beforeSum.Fail)
	if *dryRunFlag {
		_, _ = fmt.Fprintf(a.Stdout, "After:  %d ok, %d warn, %d fail (%d repair(s) planned)\n", afterSum.OK, afterSum.Warn, afterSum.Fail, dryCount)
	} else {
		_, _ = fmt.Fprintf(a.Stdout, "After:  %d ok, %d warn, %d fail (%d fixed, %d failed)\n", afterSum.OK, afterSum.Warn, afterSum.Fail, fixedCount, failedRepairs)
	}
	if !ok {
		return 1
	}
	return 0
}

func configKeyList() []string {
	return []string{
		"auto_reload",
		"default_provider",
		"default_strategy",
		"tui_layout",
		"tui_tab",
		"tui_sort",
		"storage_mode",
		"agy_desktop_sync",
		"claude_auto_approve_moves",
		"warn_pct",
		"usage_freshness_sec",
		"encrypt_snapshots",
		"no_color",
		"no_update_check",
		"share_history_on_run",
		"rotate_threshold_pct",
		"min_backup_quota_pct",
		"backup_retention",
		"auto_failover",
		"auto_providers",
		"auto_strategy",
		"auto_bucket",
		"auto_trigger_pct",
		"auto_min_pct",
		"auto_min_gain_pct",
		"auto_cooldown_sec",
		"auto_max_switches_per_hour",
		"auto_interval_sec",
		"auto_failover_reload",
		"auto_include_api_key",
		"auto_include_3p",
	}
}

func canonicalConfigKey(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	k = strings.ReplaceAll(k, "-", "_")
	switch k {
	case "auto_reload":
		return "auto_reload", nil
	case "default_provider":
		return "default_provider", nil
	case "default_strategy":
		return "default_strategy", nil
	case "tui_layout", "layout":
		return "tui_layout", nil
	case "tui_tab", "tab":
		return "tui_tab", nil
	case "tui_sort", "sort":
		return "tui_sort", nil
	case "storage_mode", "agy_storage_mode":
		return "storage_mode", nil
	case "agy_desktop_sync":
		return "agy_desktop_sync", nil
	case "claude_auto_approve_moves":
		return "claude_auto_approve_moves", nil
	case "warn_pct":
		return "warn_pct", nil
	case "usage_freshness_sec":
		return "usage_freshness_sec", nil
	case "encrypt_snapshots":
		return "encrypt_snapshots", nil
	case "no_color":
		return "no_color", nil
	case "no_update_check":
		return "no_update_check", nil
	case "share_history_on_run":
		return "share_history_on_run", nil
	case "rotate_threshold_pct", "rotate_threshold":
		return "rotate_threshold_pct", nil
	case "min_backup_quota_pct", "min_backup_quota":
		return "min_backup_quota_pct", nil
	case "backup_retention":
		return "backup_retention", nil
	case "auto_failover":
		return "auto_failover", nil
	case "auto_providers":
		return "auto_providers", nil
	case "auto_strategy":
		return "auto_strategy", nil
	case "auto_bucket":
		return "auto_bucket", nil
	case "auto_trigger_pct":
		return "auto_trigger_pct", nil
	case "auto_min_pct":
		return "auto_min_pct", nil
	case "auto_min_gain_pct":
		return "auto_min_gain_pct", nil
	case "auto_cooldown_sec":
		return "auto_cooldown_sec", nil
	case "auto_max_switches_per_hour":
		return "auto_max_switches_per_hour", nil
	case "auto_interval_sec":
		return "auto_interval_sec", nil
	case "auto_failover_reload":
		return "auto_failover_reload", nil
	case "auto_include_api_key":
		return "auto_include_api_key", nil
	case "auto_include_3p":
		return "auto_include_3p", nil
	default:
		return "", fmt.Errorf("unknown config key %q (valid keys: %s)", raw, strings.Join(configKeyList(), ", "))
	}
}

func getConfigValue(s config.Settings, key string) (any, string) {
	switch key {
	case "auto_reload":
		return s.AutoReload, strconv.FormatBool(s.AutoReload)
	case "default_provider":
		return s.DefaultProvider, s.DefaultProvider
	case "default_strategy":
		return s.DefaultStrategy, s.DefaultStrategy
	case "tui_layout":
		return s.TUILayout, s.TUILayout
	case "tui_tab":
		return s.TUITab, s.TUITab
	case "tui_sort":
		return s.TUISort, s.TUISort
	case "storage_mode":
		return s.AgyStorageMode, s.AgyStorageMode
	case "agy_desktop_sync":
		return s.AgyDesktopSync, strconv.FormatBool(s.AgyDesktopSync)
	case "claude_auto_approve_moves":
		return s.ClaudeAutoApproveMoves, strconv.FormatBool(s.ClaudeAutoApproveMoves)
	case "warn_pct":
		return s.WarnPct, strconv.Itoa(s.WarnPct)
	case "usage_freshness_sec":
		return s.UsageFreshnessSec, strconv.Itoa(s.UsageFreshnessSec)
	case "encrypt_snapshots":
		return s.EncryptSnapshots, strconv.FormatBool(s.EncryptSnapshots)
	case "no_color":
		return s.NoColor, strconv.FormatBool(s.NoColor)
	case "no_update_check":
		return s.NoUpdateCheck, strconv.FormatBool(s.NoUpdateCheck)
	case "share_history_on_run":
		return s.ShareHistoryOnRun, strconv.FormatBool(s.ShareHistoryOnRun)
	case "rotate_threshold_pct":
		return s.RotateThreshold, strconv.Itoa(s.RotateThreshold)
	case "min_backup_quota_pct":
		return s.MinBackupQuota, strconv.Itoa(s.MinBackupQuota)
	case "backup_retention":
		return s.BackupRetention, strconv.Itoa(s.BackupRetention)
	case "auto_failover":
		return s.AutoFailover, strconv.FormatBool(s.AutoFailover)
	case "auto_providers":
		return s.AutoProviders, s.AutoProviders
	case "auto_strategy":
		return s.AutoStrategy, s.AutoStrategy
	case "auto_bucket":
		return s.AutoBucket, s.AutoBucket
	case "auto_trigger_pct":
		return s.AutoTriggerPct, strconv.Itoa(s.AutoTriggerPct)
	case "auto_min_pct":
		return s.AutoMinPct, strconv.Itoa(s.AutoMinPct)
	case "auto_min_gain_pct":
		return s.AutoMinGainPct, strconv.Itoa(s.AutoMinGainPct)
	case "auto_cooldown_sec":
		return s.AutoCooldownSec, strconv.Itoa(s.AutoCooldownSec)
	case "auto_max_switches_per_hour":
		return s.AutoMaxSwitchesPerHour, strconv.Itoa(s.AutoMaxSwitchesPerHour)
	case "auto_interval_sec":
		return s.AutoIntervalSec, strconv.Itoa(s.AutoIntervalSec)
	case "auto_failover_reload":
		return s.AutoFailoverReload, strconv.FormatBool(s.AutoFailoverReload)
	case "auto_include_api_key":
		return s.AutoIncludeAPIKey, strconv.FormatBool(s.AutoIncludeAPIKey)
	case "auto_include_3p":
		return s.AutoInclude3P, strconv.FormatBool(s.AutoInclude3P)
	default:
		return nil, ""
	}
}

func parseConfigBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q (expected true or false)", raw)
	}
}

func applyConfigValue(s *config.Settings, key, rawVal string) error {
	val := strings.TrimSpace(rawVal)
	switch key {
	case "auto_reload":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AutoReload = b
	case "default_provider":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset":
			s.DefaultProvider = ""
		case "claude", "agy", "codex", "grok":
			s.DefaultProvider = v
		default:
			return fmt.Errorf("invalid default_provider %q (expected claude, agy, codex, grok, or none)", rawVal)
		}
	case "default_strategy":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset":
			s.DefaultStrategy = ""
		case "most-headroom", "weekly-first", "5h-first", "priority-weekly-first":
			s.DefaultStrategy = v
		default:
			return fmt.Errorf("invalid default_strategy %q (expected most-headroom, weekly-first, 5h-first, priority-weekly-first, or none)", rawVal)
		}
	case "tui_layout":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset", "default":
			s.TUILayout = ""
		case "matrix", "table", "split", "cards", "classic":
			s.TUILayout = v
		default:
			return fmt.Errorf("invalid tui_layout %q (expected matrix, table, split, cards, classic, or default)", rawVal)
		}
	case "tui_tab":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset", "default":
			s.TUITab = ""
		case "all", "claude", "agy", "codex", "grok":
			s.TUITab = v
		default:
			return fmt.Errorf("invalid tui_tab %q (expected all, claude, agy, codex, grok, or default)", rawVal)
		}
	case "tui_sort":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset", "default":
			s.TUISort = ""
		case "headroom", "reset":
			s.TUISort = v
		default:
			return fmt.Errorf("invalid tui_sort %q (expected default, headroom, or reset)", rawVal)
		}
	case "storage_mode":
		v := strings.ToLower(val)
		switch v {
		case "auto", "file", "keyring":
			s.AgyStorageMode = v
		default:
			return fmt.Errorf("invalid storage_mode %q (expected auto, file, or keyring)", rawVal)
		}
	case "agy_desktop_sync":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AgyDesktopSync = b
	case "claude_auto_approve_moves":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.ClaudeAutoApproveMoves = b
	case "warn_pct":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 100 {
			return fmt.Errorf("invalid warn_pct %q (expected integer 0..100; 0 uses default 15)", rawVal)
		}
		s.WarnPct = n
	case "usage_freshness_sec":
		n, err := strconv.Atoi(val)
		if err != nil || (n != 0 && (n < 60 || n > 86400)) {
			return fmt.Errorf("invalid usage_freshness_sec %q (expected 0 for provider defaults or 60..86400)", rawVal)
		}
		s.UsageFreshnessSec = n
	case "encrypt_snapshots":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.EncryptSnapshots = b
	case "no_color":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.NoColor = b
	case "no_update_check":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.NoUpdateCheck = b
	case "share_history_on_run":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.ShareHistoryOnRun = b
	case "rotate_threshold_pct":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 99 {
			return fmt.Errorf("invalid rotate_threshold_pct %q (expected integer 1..99)", rawVal)
		}
		s.RotateThreshold = n
	case "min_backup_quota_pct":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 100 {
			return fmt.Errorf("invalid min_backup_quota_pct %q (expected integer 1..100)", rawVal)
		}
		s.MinBackupQuota = n
	case "backup_retention":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 100 {
			return fmt.Errorf("invalid backup_retention %q (expected integer 1..100)", rawVal)
		}
		s.BackupRetention = n
	case "auto_failover":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AutoFailover = b
	case "auto_providers":
		v := strings.ToLower(val)
		if v == "" || v == "all" || v == "none" || v == "unset" {
			s.AutoProviders = ""
			return nil
		}
		var cleaned []string
		for _, part := range strings.Split(v, ",") {
			p := strings.TrimSpace(part)
			switch p {
			case "claude", "agy", "codex", "grok":
				cleaned = append(cleaned, p)
			default:
				return fmt.Errorf("invalid auto_providers entry %q (expected claude, agy, codex, grok, or all)", p)
			}
		}
		s.AutoProviders = strings.Join(cleaned, ",")
	case "auto_strategy":
		v := strings.ToLower(val)
		switch v {
		case "", "none", "unset":
			s.AutoStrategy = ""
		case "most-headroom", "weekly-first", "5h-first", "priority-weekly-first":
			s.AutoStrategy = v
		default:
			return fmt.Errorf("invalid auto_strategy %q (expected most-headroom, weekly-first, 5h-first, priority-weekly-first, or none)", rawVal)
		}
	case "auto_bucket":
		v := strings.ToLower(val)
		if v == "none" || v == "unset" {
			s.AutoBucket = ""
		} else {
			s.AutoBucket = v
		}
	case "auto_trigger_pct":
		n, err := parseConfigIntRange(val, "auto_trigger_pct", 0, 99)
		if err != nil {
			return err
		}
		s.AutoTriggerPct = n
	case "auto_min_pct":
		n, err := parseConfigIntRange(val, "auto_min_pct", 1, 100)
		if err != nil {
			return err
		}
		s.AutoMinPct = n
	case "auto_min_gain_pct":
		n, err := parseConfigIntRange(val, "auto_min_gain_pct", 1, 100)
		if err != nil {
			return err
		}
		s.AutoMinGainPct = n
	case "auto_cooldown_sec":
		n, err := parseConfigIntRange(val, "auto_cooldown_sec", 30, 86400)
		if err != nil {
			return err
		}
		s.AutoCooldownSec = n
	case "auto_max_switches_per_hour":
		n, err := parseConfigIntRange(val, "auto_max_switches_per_hour", 1, 60)
		if err != nil {
			return err
		}
		s.AutoMaxSwitchesPerHour = n
	case "auto_interval_sec":
		n, err := parseConfigIntRange(val, "auto_interval_sec", 15, 3600)
		if err != nil {
			return err
		}
		s.AutoIntervalSec = n
	case "auto_failover_reload":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AutoFailoverReload = b
	case "auto_include_api_key":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AutoIncludeAPIKey = b
	case "auto_include_3p":
		b, err := parseConfigBool(val)
		if err != nil {
			return err
		}
		s.AutoInclude3P = b
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

func (a *App) cmdConfigResetView(g GlobalFlags, args []string) int {
	fs := a.newFlagSet("config reset-view")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	if fs.NArg() != 0 {
		return a.fail(g, 2, errors.New("usage: subhop config reset-view [--json]"))
	}
	if strings.TrimSpace(a.Paths.ConfigFile) == "" {
		return a.fail(g, 1, errors.New("config file path is not configured"))
	}
	if err := a.persistTUIView(TUIViewPatch{
		SetLayout: true, Layout: "",
		SetTab: true, Tab: "",
		SetSort: true, Sort: "",
	}); err != nil {
		return a.fail(g, 1, err)
	}
	effectiveTab := "all"
	if dp := strings.ToLower(strings.TrimSpace(a.Settings.DefaultProvider)); dp != "" {
		effectiveTab = dp
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":         true,
			"path":       a.Paths.ConfigFile,
			"tui_layout": defaultAppTUILayout,
			"tui_tab":    effectiveTab,
			"tui_sort":   "default",
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Reset TUI view preferences to defaults (layout=%s, tab=%s, sort=default)\n", defaultAppTUILayout, effectiveTab)
	return 0
}

func (a *App) cmdConfig(ctx context.Context, g GlobalFlags, args []string) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		switch sub {
		case "get":
			return a.cmdConfigGet(g, args[1:])
		case "set":
			return a.cmdConfigSet(ctx, g, args[1:])
		case "reset-view", "reset_view":
			return a.cmdConfigResetView(g, args[1:])
		default:
			return a.fail(g, 2, fmt.Errorf("unknown config subcommand %q (expected get, set, or reset-view)", args[0]))
		}
	}

	fs := a.newFlagSet("config")
	initCfg := fs.Bool("init", false, "write starter config.json if missing")
	force := fs.Bool("force", false, "overwrite existing config.json when used with --init")
	pathOnly := fs.Bool("path", false, "print only the config file path")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	if *pathOnly {
		_, _ = fmt.Fprintln(a.Stdout, a.Paths.ConfigFile)
		return 0
	}

	_, statErr := os.Stat(a.Paths.ConfigFile)
	exists := statErr == nil
	created := false
	if *initCfg && (!exists || *force) {
		if err := config.SaveSettings(a.Paths.ConfigFile, config.DefaultSettings()); err != nil {
			return a.fail(g, 1, err)
		}
		exists = true
		created = true
	}

	settings, err := config.LoadSettings(a.Paths.ConfigFile)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":       true,
			"path":     a.Paths.ConfigFile,
			"data_dir": a.Paths.DataDir,
			"exists":   exists,
			"created":  created,
			"settings": settings,
		})
	}
	status := "missing (using defaults)"
	if created {
		status = "created"
	} else if exists {
		status = "present"
	}
	strategyLabel := settings.DefaultStrategy
	if strategyLabel == "" {
		strategyLabel = "most-headroom (default)"
	}
	layoutLabel := settings.TUILayout
	if layoutLabel == "" {
		layoutLabel = defaultAppTUILayout + " (default)"
	}
	tabLabel := settings.TUITab
	if tabLabel == "" {
		if settings.DefaultProvider != "" {
			tabLabel = settings.DefaultProvider + " (default_provider)"
		} else {
			tabLabel = "all (default)"
		}
	}
	sortLabel := settings.TUISort
	if sortLabel == "" {
		sortLabel = "default"
	}
	warnLabel := "15% (default)"
	if settings.WarnPct > 0 {
		warnLabel = fmt.Sprintf("%d%%", settings.WarnPct)
	}
	freshnessLabel := "provider defaults"
	if settings.UsageFreshnessSec > 0 {
		freshnessLabel = fmt.Sprintf("%ds", settings.UsageFreshnessSec)
	}
	_, _ = fmt.Fprintf(a.Stdout, "Config file:      %s (%s)\n", a.Paths.ConfigFile, status)
	_, _ = fmt.Fprintf(a.Stdout, "Data directory:   %s\n", a.Paths.DataDir)
	_, _ = fmt.Fprintf(a.Stdout, "Encrypt vault:    %v\n", settings.EncryptSnapshots)
	_, _ = fmt.Fprintf(a.Stdout, "Agy storage mode: %s\n", settings.AgyStorageMode)
	_, _ = fmt.Fprintf(a.Stdout, "Agy desktop sync: %v\n", settings.AgyDesktopSync)
	_, _ = fmt.Fprintf(a.Stdout, "Claude moves:     %v\n", settings.ClaudeAutoApproveMoves)
	_, _ = fmt.Fprintf(a.Stdout, "Auto reload:      %v\n", settings.AutoReload)
	_, _ = fmt.Fprintf(a.Stdout, "Auto failover:    %v (trigger<=%d%%, min>=%d%%, cooldown=%ds, reload=%v, include-3p=%v, include-api-key=%v)\n",
		settings.AutoFailover, settings.AutoTriggerPct, settings.AutoMinPct, settings.AutoCooldownSec, settings.AutoFailoverReload, settings.AutoInclude3P, settings.AutoIncludeAPIKey)
	_, _ = fmt.Fprintf(a.Stdout, "Default strategy: %s\n", strategyLabel)
	_, _ = fmt.Fprintf(a.Stdout, "TUI view:         layout=%s, tab=%s, sort=%s\n", layoutLabel, tabLabel, sortLabel)
	_, _ = fmt.Fprintf(a.Stdout, "Warn threshold:   %s\n", warnLabel)
	_, _ = fmt.Fprintf(a.Stdout, "Usage freshness:  %s\n", freshnessLabel)
	_, _ = fmt.Fprintf(a.Stdout, "Rotate threshold: %d%% (min backup: %d%%)\n", settings.RotateThreshold, settings.MinBackupQuota)
	return 0
}

func (a *App) cmdConfigGet(g GlobalFlags, args []string) int {
	fs := a.newFlagSet("config get")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	if fs.NArg() != 1 {
		return a.fail(g, 2, errors.New("usage: subhop config get <key> [--json]"))
	}
	key, err := canonicalConfigKey(fs.Arg(0))
	if err != nil {
		return a.fail(g, 2, err)
	}
	settings, err := config.LoadSettings(a.Paths.ConfigFile)
	if err != nil {
		return a.fail(g, 1, err)
	}
	typedVal, strVal := getConfigValue(settings, key)
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":    true,
			"key":   key,
			"value": typedVal,
			"path":  a.Paths.ConfigFile,
		})
	}
	_, _ = fmt.Fprintln(a.Stdout, strVal)
	return 0
}

func (a *App) cmdConfigSet(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("config set")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut
	if fs.NArg() != 2 {
		return a.fail(g, 2, errors.New("usage: subhop config set <key> <value> [--json]"))
	}
	key, err := canonicalConfigKey(fs.Arg(0))
	if err != nil {
		return a.fail(g, 2, err)
	}
	rawVal := fs.Arg(1)

	var stored config.Settings
	var exitCode int
	var saveErr error
	func() {
		h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
		if err != nil {
			exitCode, saveErr = 1, err
			return
		}
		defer func() { _ = h.Unlock() }()

		stored, err = config.LoadSettingsStored(a.Paths.ConfigFile)
		if err != nil {
			exitCode, saveErr = 1, err
			return
		}
		wasEncrypted := stored.EncryptSnapshots
		if err := applyConfigValue(&stored, key, rawVal); err != nil {
			exitCode, saveErr = 2, err
			return
		}
		if key == "encrypt_snapshots" && !wasEncrypted && stored.EncryptSnapshots && store.VaultHasPlaintextFiles(a.Paths) {
			exitCode, saveErr = 2, errors.New("cannot enable encrypt_snapshots while plaintext vault snapshots exist; export accounts, re-initialize encrypted vault, and import")
			return
		}
		if err := config.SaveSettings(a.Paths.ConfigFile, stored); err != nil {
			exitCode, saveErr = 1, err
			return
		}
		if reloaded, lerr := config.LoadSettings(a.Paths.ConfigFile); lerr == nil {
			a.Settings = reloaded
		} else {
			a.Settings = stored.Normalize()
		}
	}()
	if saveErr != nil {
		return a.fail(g, exitCode, saveErr)
	}

	var warnings []string
	if key == "claude_auto_approve_moves" && stored.ClaudeAutoApproveMoves && a.Settings.ClaudeAutoApproveMoves && a.Registry != nil {
		if p, ok := a.Registry.Get("claude"); ok {
			if sp, ok := p.(provider.AccountSyncProvider); ok {
				if serr := sp.SyncLocalConfig(ctx); serr != nil {
					warnings = append(warnings, fmt.Sprintf("sync %s local config: %s", p.Name(), ScrubError(serr)))
				}
			}
		}
	}

	typedVal, strVal := getConfigValue(stored, key)
	if g.JSON {
		out := map[string]any{
			"ok":       true,
			"key":      key,
			"value":    typedVal,
			"path":     a.Paths.ConfigFile,
			"settings": stored,
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Set %s = %s\n", key, strVal)
	}
	return 0
}

func (a *App) cmdExport(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("export")
	outFlag := fs.String("out", "", "output path for encrypted archive")
	outShort := fs.String("o", "", "output path for encrypted archive")
	provFlag := fs.String("provider", "", "export only accounts for one provider (claude|agy|codex|grok)")
	provShort := fs.String("p", "", "export only accounts for one provider (claude|agy|codex|grok)")
	passFile := fs.String("passphrase-file", "", "read passphrase from regular file")
	passStdin := fs.Bool("passphrase-stdin", false, "read passphrase from stdin")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"out": true, "o": true, "provider": true, "p": true, "passphrase-file": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.TrimSpace(*provFlag)
	if provFilter == "" {
		provFilter = strings.TrimSpace(*provShort)
	}
	if provFilter != "" {
		p, err := a.providerByName(provFilter)
		if err != nil {
			return a.fail(g, 2, err)
		}
		provFilter = p.Name()
	}

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		outPath = strings.TrimSpace(*outShort)
	}
	if outPath == "" && fs.NArg() > 0 {
		outPath = strings.TrimSpace(fs.Arg(0))
	}
	if outPath == "" {
		return a.fail(g, 2, errors.New("output path required (usage: subhop export [-p claude|agy] -o <file> [--passphrase-file <path> | --passphrase-stdin])"))
	}

	passphrase, err := ReadPassphrase(a.Stdin, a.Stderr, *passFile, *passStdin, a.Getenv, a.IsTTY(), true)
	if err != nil {
		return a.fail(g, 1, err)
	}

	h, err := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
	if err != nil {
		return a.fail(g, 1, err)
	}
	defer func() { _ = h.Unlock() }()

	res, err := store.ExportBundleWithOptions(a.Vault, passphrase, outPath, store.ExportOptions{Provider: provFilter})
	if err != nil {
		return a.fail(g, 1, err)
	}
	var warnings []string
	if res.Providers["claude"] > 0 {
		warnings = append(warnings, fmt.Sprintf("archive includes %d Claude account(s): Anthropic refresh tokens are single-use and must not be active on multiple machines simultaneously (use --provider agy for cross-machine sync)", res.Providers["claude"]))
	}
	if res.Providers["codex"] > 0 {
		warnings = append(warnings, fmt.Sprintf("archive includes %d Codex account(s): OpenAI OAuth refresh tokens are single-use and must not be active on multiple machines simultaneously", res.Providers["codex"]))
	}
	if res.Providers["grok"] > 0 {
		warnings = append(warnings, fmt.Sprintf("archive includes %d Grok account(s): xAI/Grok OAuth refresh tokens may rotate on refresh and should not be active on multiple machines simultaneously", res.Providers["grok"]))
	}
	if g.JSON {
		out := map[string]any{
			"ok":        true,
			"path":      outPath,
			"format":    "subhop-export:v1",
			"count":     res.Count,
			"providers": res.Providers,
		}
		if provFilter != "" {
			out["provider"] = provFilter
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Exported %d account(s) to %s\n", res.Count, outPath)
	}
	return 0
}

func (a *App) cmdImport(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("import")
	inFlag := fs.String("in", "", "input path of encrypted archive")
	inShort := fs.String("i", "", "input path of encrypted archive")
	provFlag := fs.String("provider", "", "import only accounts for one provider (claude|agy|codex|grok)")
	provShort := fs.String("p", "", "import only accounts for one provider (claude|agy|codex|grok)")
	purge := fs.Bool("purge", false, "replace existing vault accounts (scoped to --provider when set) with imported archive")
	yes := fs.Bool("yes", false, "confirm destructive --purge without prompting")
	yesShort := fs.Bool("y", false, "confirm destructive --purge without prompting")
	passFile := fs.String("passphrase-file", "", "read passphrase from regular file")
	passStdin := fs.Bool("passphrase-stdin", false, "read passphrase from stdin")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"in": true, "i": true, "provider": true, "p": true, "passphrase-file": true,
	})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provFilter := strings.TrimSpace(*provFlag)
	if provFilter == "" {
		provFilter = strings.TrimSpace(*provShort)
	}
	if provFilter != "" {
		p, err := a.providerByName(provFilter)
		if err != nil {
			return a.fail(g, 2, err)
		}
		provFilter = p.Name()
	}

	inPath := strings.TrimSpace(*inFlag)
	if inPath == "" {
		inPath = strings.TrimSpace(*inShort)
	}
	if inPath == "" && fs.NArg() > 0 {
		inPath = strings.TrimSpace(fs.Arg(0))
	}
	if inPath == "" {
		return a.fail(g, 2, errors.New("input archive path required (usage: subhop import [-p claude|agy] <file> [--purge --yes])"))
	}

	if *purge {
		prompt := "Purge all existing vault accounts and replace from archive?"
		if provFilter != "" {
			prompt = fmt.Sprintf("Purge existing %s vault accounts and replace from archive?", provFilter)
		}
		ok, err := Confirm(a.Stdin, a.Stderr, prompt, *yes || *yesShort, a.IsTTY())
		if err != nil {
			return a.fail(g, 1, err)
		}
		if !ok {
			if g.JSON {
				return writeJSON(a.Stdout, map[string]any{"ok": true, "imported": 0, "cancelled": true})
			}
			_, _ = fmt.Fprintln(a.Stdout, "Cancelled.")
			return 0
		}
	}

	passphrase, err := ReadPassphrase(a.Stdin, a.Stderr, *passFile, *passStdin, a.Getenv, a.IsTTY(), false)
	if err != nil {
		return a.fail(g, 1, err)
	}

	var res store.ImportResult
	err = func() error {
		h, lerr := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
		if lerr != nil {
			return lerr
		}
		defer func() { _ = h.Unlock() }()

		var ierr error
		res, ierr = store.ImportBundleWithOptions(a.Vault, passphrase, inPath, store.ImportOptions{
			Provider: provFilter,
			Purge:    *purge,
		})
		return ierr
	}()
	if err != nil {
		return a.fail(g, 1, err)
	}
	var warnings []string
	if res.Providers["claude"] > 0 {
		warnings = append(warnings, fmt.Sprintf("imported %d Claude account(s): Anthropic refresh tokens are single-use and must not be active on multiple machines simultaneously", res.Providers["claude"]))
	}
	for _, p := range a.Registry.All() {
		if res.Providers[p.Name()] <= 0 {
			continue
		}
		if sp, ok := p.(provider.AccountSyncProvider); ok {
			if serr := sp.SyncLocalConfig(ctx); serr != nil {
				warnings = append(warnings, fmt.Sprintf("sync %s local config: %s", p.Name(), ScrubError(serr)))
			}
		}
	}
	if g.JSON {
		out := map[string]any{
			"ok":        true,
			"imported":  res.Imported,
			"skipped":   res.Skipped,
			"purged":    *purge,
			"providers": res.Providers,
		}
		if provFilter != "" {
			out["provider"] = provFilter
		}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	if !g.Quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Imported %d account(s) from %s\n", res.Imported, inPath)
	}
	return 0
}

func (a *App) cmdBackup(ctx context.Context, g GlobalFlags, args []string) int {
	sub := "list"
	rest := args
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		sub = strings.ToLower(rest[0])
		rest = rest[1:]
	}
	switch sub {
	case "list", "ls":
		fs := a.newFlagSet("backup list")
		provFlag := fs.String("provider", "", "filter backups by provider (claude|agy)")
		jsonOut := fs.Bool("json", g.JSON, "output JSON")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"provider": true})); err != nil {
			return 2
		}
		g.JSON = *jsonOut
		backups, err := a.Vault.ListBackups(strings.ToLower(strings.TrimSpace(*provFlag)))
		if err != nil {
			return a.fail(g, 1, err)
		}
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "backups": backups})
		}
		if len(backups) == 0 {
			_, _ = fmt.Fprintln(a.Stdout, "No backups found.")
			return 0
		}
		for _, b := range backups {
			_, _ = fmt.Fprintln(a.Stdout, b)
		}
		return 0

	case "create":
		fs := a.newFlagSet("backup create")
		provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider whose active snapshot to back up (claude|agy)")
		jsonOut := fs.Bool("json", g.JSON, "output JSON")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"provider": true})); err != nil {
			return 2
		}
		g.JSON = *jsonOut
		p, err := a.providerByName(*provFlag)
		if err != nil {
			return a.fail(g, 2, err)
		}
		reg, err := a.Vault.LoadRegistry()
		if err != nil {
			return a.fail(g, 1, err)
		}
		activeID := ""
		if live, err := p.InspectLive(ctx, reg.AccountsForProvider(p.Name())); err == nil && live.MatchedID != "" {
			activeID = live.MatchedID
		}
		if activeID == "" {
			activeID = reg.Providers[p.Name()].ActiveID
		}
		if activeID == "" {
			return a.fail(g, 1, fmt.Errorf("no active %s account found to back up", p.Name()))
		}
		snap, err := a.Vault.ReadSnapshot(p.Name(), activeID)
		if err != nil {
			return a.fail(g, 1, err)
		}
		rel, err := a.Vault.SaveBackup("active", p.Name(), snap)
		if err != nil {
			return a.fail(g, 1, err)
		}
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "provider": p.Name(), "account_id": activeID, "backup": rel})
		}
		_, _ = fmt.Fprintf(a.Stdout, "Created backup: %s\n", rel)
		return 0

	case "restore":
		return a.cmdRestore(ctx, g, rest)

	default:
		return a.fail(g, 2, fmt.Errorf("unknown backup subcommand %q (expected list, create, or restore)", sub))
	}
}

func (a *App) cmdRestore(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("restore")
	provFlag := fs.String("provider", a.Settings.DefaultProvider, "provider for the backup (claude|agy)")
	latest := fs.Bool("latest", false, "restore the newest backup for the provider")
	yes := fs.Bool("yes", false, "skip confirmation prompt")
	yesShort := fs.Bool("y", false, "skip confirmation prompt")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"provider": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	provName := strings.ToLower(strings.TrimSpace(*provFlag))
	var relPath string
	if fs.NArg() > 0 {
		relPath = strings.TrimSpace(fs.Arg(0))
	}
	if relPath == "" && *latest {
		backups, err := a.Vault.ListBackups(provName)
		if err != nil {
			return a.fail(g, 1, err)
		}
		if len(backups) == 0 {
			return a.fail(g, 1, errors.New("no backups available to restore"))
		}
		relPath = backups[0]
	}
	if relPath == "" {
		return a.fail(g, 2, errors.New("backup path or --latest is required (run 'subhop backup list')"))
	}
	if !strings.HasPrefix(relPath, "backups"+string(os.PathSeparator)) && !strings.HasPrefix(relPath, "backups/") {
		relPath = filepath.Join("backups", relPath)
	}
	if provName == "" {
		for _, cand := range a.Registry.Names() {
			if strings.Contains(relPath, "-"+cand+"-") {
				provName = cand
				break
			}
		}
	}
	p, err := a.providerByName(provName)
	if err != nil {
		return a.fail(g, 2, err)
	}

	ok, err := Confirm(a.Stdin, a.Stderr, fmt.Sprintf("Restore %s snapshot from %s into vault?", p.Name(), relPath), *yes || *yesShort, a.IsTTY())
	if err != nil {
		return a.fail(g, 1, err)
	}
	if !ok {
		if g.JSON {
			return writeJSON(a.Stdout, map[string]any{"ok": true, "restored": false, "cancelled": true})
		}
		_, _ = fmt.Fprintln(a.Stdout, "Cancelled.")
		return 0
	}

	raw, err := a.Vault.ReadBackup(relPath)
	if err != nil {
		return a.fail(g, 1, err)
	}
	rec, err := p.RebuildAccountFromSnapshot("restored", raw)
	if err != nil {
		return a.fail(g, 1, err)
	}
	if err := a.Vault.ValidateID(rec.ID); err != nil {
		return a.fail(g, 1, err)
	}

	err = func() error {
		h, lerr := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
		if lerr != nil {
			return lerr
		}
		defer func() { _ = h.Unlock() }()

		if err := a.Vault.WriteSnapshot(p.Name(), rec.ID, raw); err != nil {
			return err
		}
		reg, err := a.Vault.LoadRegistry()
		if err != nil {
			return err
		}
		reg.UpsertAccount(rec)
		return a.Vault.SaveRegistry(reg)
	}()
	if err != nil {
		return a.fail(g, 1, err)
	}
	var warnings []string
	if sp, ok := p.(provider.AccountSyncProvider); ok {
		if serr := sp.SyncLocalConfig(ctx); serr != nil {
			warnings = append(warnings, fmt.Sprintf("sync %s local config: %s", p.Name(), ScrubError(serr)))
		}
	}
	if g.JSON {
		out := map[string]any{"ok": true, "restored": true, "backup": relPath, "account": rec}
		if len(warnings) > 0 {
			out["warnings"] = warnings
		}
		return writeJSON(a.Stdout, out)
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "Warning: %s\n", w)
	}
	_, _ = fmt.Fprintf(a.Stdout, "Restored %s account %s from %s (run 'subhop use %s %s' to activate)\n",
		p.Name(), accountDisplayName(rec.Alias, rec.Email, rec.ID), relPath, p.Name(), rec.ID)
	return 0
}

func (a *App) cmdRebuild(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("rebuild")
	recoverJournal := fs.Bool("recover-journal", false, "also recover any pending switch journal first")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	recovered := false
	if *recoverJournal {
		journals, err := a.Vault.PendingJournals()
		if err != nil {
			return a.fail(g, 1, err)
		}
		for _, j := range journals {
			p, err := a.providerByName(j.Provider)
			if err != nil {
				return a.fail(g, 1, err)
			}
			// RecoverJournal acquires ToolLock and re-reads its journal authoritatively under lock.
			if err := p.RecoverJournal(ctx, j); err != nil {
				return a.fail(g, 1, err)
			}
			recovered = true
		}
	}

	var reg *store.Registry
	var warnings []string
	err := func() error {
		h, lerr := lock.AcquireFile(ctx, a.Paths.ToolLock, toolLockTimeout)
		if lerr != nil {
			return lerr
		}
		defer func() { _ = h.Unlock() }()

		var rerr error
		reg, warnings, rerr = a.Vault.RebuildRegistry(a.Registry.Names(), func(provName, id string, plaintext []byte) (store.AccountRecord, error) {
			p, ok := a.Registry.Get(provName)
			if !ok {
				return store.AccountRecord{}, fmt.Errorf("unknown provider %q", provName)
			}
			return p.RebuildAccountFromSnapshot(id, plaintext)
		})
		return rerr
	}()
	if err != nil {
		return a.fail(g, 1, err)
	}
	for _, p := range a.Registry.All() {
		if len(reg.AccountsForProvider(p.Name())) == 0 {
			continue
		}
		if sp, ok := p.(provider.AccountSyncProvider); ok {
			if serr := sp.SyncLocalConfig(ctx); serr != nil {
				warnings = append(warnings, fmt.Sprintf("sync %s local config: %s", p.Name(), ScrubError(serr)))
			}
		}
	}
	if g.JSON {
		return writeJSON(a.Stdout, map[string]any{
			"ok":                true,
			"recovered_journal": recovered,
			"accounts_count":    len(reg.Accounts),
			"warnings":          warnings,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Rebuilt registry with %d account(s).\n", len(reg.Accounts))
	if recovered {
		_, _ = fmt.Fprintln(a.Stdout, "Recovered pending switch journal.")
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(a.Stderr, "warning: %s\n", ScrubSecrets(w))
	}
	return 0
}
