package codex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

var (
	sharedConfigEntries = []string{
		"AGENTS.md",
		"instructions.md",
		"skills",
		"rules",
		"plugins",
	}
	sharedHistoryEntries = []string{
		"sessions",
		"history.jsonl",
	}
)

type sharedManifest struct {
	Entries []string `json:"entries"`
}

// Login runs `codex login` inside an isolated temporary CODEX_HOME (with file
// storage forced in config.toml) and imports the resulting auth.json into the
// vault without disturbing the user's active ~/.codex/auth.json or OS keyring.
func (p *Provider) Login(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	return p.IsolatedNativeLogin(ctx, opts)
}

// IsolatedNativeLogin executes `codex login` in a private temporary CODEX_HOME
// and imports the captured auth.json cleanly into the subhop vault.
func (p *Provider) IsolatedNativeLogin(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	if p.codexBin == "" {
		return store.AccountRecord{}, errors.New("codex binary not configured")
	}
	bin, err := exec.LookPath(p.codexBin)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("codex binary not found in PATH: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "subhop-codex-login-*")
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("create login scratch dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpDir, 0o700)
	}

	// Force file storage in the scratch CODEX_HOME so `codex login` writes auth.json
	// locally inside tmpDir and never pollutes the user's OS keyring.
	scratchCfg := filepath.Join(tmpDir, "config.toml")
	if err := p.writeFileAtomic(scratchCfg, []byte("cli_auth_credentials_store = \"file\"\n"), 0o600); err != nil {
		return store.AccountRecord{}, fmt.Errorf("prepare scratch codex config: %w", err)
	}

	loginArgs := []string{"login"}
	if opts.NoBrowser {
		loginArgs = append(loginArgs, "--device-auth")
	}
	cmd := exec.CommandContext(ctx, bin, loginArgs...)
	cmd.Stdin = p.stdin
	cmd.Stdout = p.stdout
	cmd.Stderr = p.stderr
	cmd.Env = buildIsolatedCodexEnv(p.baseEnv(), tmpDir, true)

	if err := cmd.Run(); err != nil {
		return store.AccountRecord{}, fmt.Errorf("codex login failed: %w", err)
	}

	scratchPaths := ResolveCodexPaths(p.paths.Home, func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return tmpDir, true
		}
		return p.envLookup(k)
	})

	authBytes, existed, err := readFileIfPresent(scratchPaths.AuthFile)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("read login auth.json: %w", err)
	}
	if !existed && p.keyring != nil && p.keyring.Available() {
		if krBytes, kerr := p.keyring.Get(ctx, scratchPaths.KeyringService, scratchPaths.KeyringAccount); kerr == nil && len(bytes.TrimSpace(krBytes)) > 0 {
			authBytes = krBytes
			existed = true
			_ = p.keyring.Delete(ctx, scratchPaths.KeyringService, scratchPaths.KeyringAccount)
		}
	}
	if !existed || len(bytes.TrimSpace(authBytes)) == 0 {
		return store.AccountRecord{}, errors.New("codex login completed but produced no auth.json")
	}

	parsed, err := ParseAuthJSON(authBytes)
	if err != nil || parsed.IsWiped() {
		return store.AccountRecord{}, errors.New("codex login produced empty or invalid auth.json")
	}

	rec, err := p.saveCapturedAccount(ctx, captureInput{
		Alias:   opts.Alias,
		Auth:    parsed,
		RawAuth: authBytes,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, CollectSecrets(parsed)...)
	}

	if opts.Activate {
		if _, err := p.Switch(ctx, rec.ID, provider.SwitchOptions{}); err != nil {
			return rec, fmt.Errorf("imported account %s but activation failed: %w", rec.ID, err)
		}
	}
	return rec, nil
}

// RunIsolated launches `codex` inside an isolated per-account CODEX_HOME under
// <DataDir>/sessions/codex/<id>/, seeding auth.json and mirroring user config.toml
// (with file credential storage) while syncing rotated tokens back on exit.
//
// If acct is already the active default account (with no drift), runs plain `codex`
// directly to avoid duplicate refresh-token divergence.
func (p *Provider) RunIsolated(ctx context.Context, acct store.AccountRecord, args []string, shareHistory bool) (int, error) {
	if err := p.vault.ValidateID(acct.ID); err != nil {
		return 1, err
	}
	if p.codexBin == "" {
		return 1, errors.New("codex binary not configured")
	}
	bin, err := exec.LookPath(p.codexBin)
	if err != nil {
		return 1, fmt.Errorf("codex binary not found in PATH: %w", err)
	}

	reg, _ := p.vault.LoadRegistry()
	var known []store.AccountRecord
	if reg != nil {
		known = reg.AccountsForProvider(ProviderName)
	}
	if liveID, inspectErr := p.InspectLive(ctx, known); inspectErr == nil && liveID.Found && !liveID.Wiped && !liveID.KeyringFileDrift && liveID.MatchedID == acct.ID {
		return p.execCodex(ctx, bin, args, p.baseEnv())
	}

	sessionDir := p.sessionDirFor(acct.ID)
	if err := config.EnsurePrivateDir(sessionDir); err != nil {
		return 1, fmt.Errorf("ensure codex session dir: %w", err)
	}

	// Coordinate with RefreshAccount using the per-slot consume lock BEFORE taking
	// the long-lived session lock so an in-flight OAuth refresh finishes cleanly and
	// never races with seeding sessionDir/auth.json.
	consumeLockPath := filepath.Join(p.paths.AccountsDir, ProviderName, ".consume-"+acct.ID+".lock")
	seedConsumeLock, err := lock.AcquireFile(ctx, consumeLockPath, p.lockTimeout)
	if err != nil {
		return 1, fmt.Errorf("acquire consume lock for %s: %w", acct.ID, err)
	}
	sessLock, err := lock.AcquireFile(ctx, p.sessionLockPath(acct.ID), p.lockTimeout)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("acquire session lock for %s: %w", acct.ID, err)
	}
	defer func() { _ = sessLock.Unlock() }()

	sessAuthPath := filepath.Join(sessionDir, "auth.json")
	// Reconcile any rotated credentials stranded in sessionDir/auth.json by a prior
	// crash or interrupted sync BEFORE reseeding from the vault.
	if err := p.syncBackSessionCredentials(ctx, acct.ID, sessAuthPath, ""); err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("reconcile prior session credentials for %s: %w", acct.ID, err)
	}

	snap, err := p.readSnapshot(acct.ID)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("read snapshot for %s: %w", acct.ID, err)
	}
	parsedSnap, err := snap.ParseAuth()
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("invalid snapshot for %s: %w", acct.ID, err)
	}
	beforeFP := snap.Fingerprint()

	cp := p.codexPaths()

	existingSessAuth, _, err := readFileIfPresent(sessAuthPath)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("read session auth.json: %w", err)
	}
	mergedAuth, err := MergeAuthPayload(existingSessAuth, snap.AuthJSON)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("prepare session auth.json: %w", err)
	}
	if err := p.writeFileAtomic(sessAuthPath, mergedAuth, 0o600); err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("write session auth.json: %w", err)
	}

	// Mirror user's config.toml into sessionDir, forcing file storage so isolated
	// Codex reads the session auth.json instead of colliding with OS keyring.
	sessCfgPath := filepath.Join(sessionDir, "config.toml")
	cfgBytes := buildIsolatedCodexConfig(cp.ConfigFile)
	if err := p.writeFileAtomic(sessCfgPath, cfgBytes, 0o600); err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("write session config.toml: %w", err)
	}

	if err := syncSharedSessionLinks(cp.CodexHome, sessionDir, shareHistory); err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("sync shared codex session links: %w", err)
	}

	// Release consume lock while child codex runs; sessLock remains held to block
	// concurrent background refreshes on this slot.
	_ = seedConsumeLock.Unlock()

	stripAPIKey := !parsedSnap.IsAPIKeyMode()
	exitCode, runErr := p.execCodex(ctx, bin, args, buildIsolatedCodexEnv(p.baseEnv(), sessionDir, stripAPIKey))

	// Serialize post-exit sync-back under consumeLock and surface any sync error.
	syncCtx := context.WithoutCancel(ctx)
	if postConsumeLock, lerr := lock.AcquireFile(syncCtx, consumeLockPath, p.lockTimeout); lerr == nil {
		syncErr := p.syncBackSessionCredentials(syncCtx, acct.ID, sessAuthPath, beforeFP)
		_ = postConsumeLock.Unlock()
		if syncErr != nil {
			if runErr == nil && exitCode == 0 {
				return 1, fmt.Errorf("sync rotated codex session credentials: %w", syncErr)
			}
			_, _ = fmt.Fprintf(p.stderr, "warning: failed to sync rotated codex session credentials: %v\n", redactSecrets(syncErr))
		}
	} else if runErr == nil && exitCode == 0 {
		return 1, fmt.Errorf("acquire consume lock for session sync-back: %w", lerr)
	}
	return exitCode, runErr
}

func (p *Provider) execCodex(ctx context.Context, bin string, args, env []string) (int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = p.stdin
	cmd.Stdout = p.stdout
	cmd.Stderr = p.stderr
	cmd.Env = env
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func (p *Provider) syncBackSessionCredentials(ctx context.Context, acctID, sessAuthPath, beforeFP string) error {
	authBytes, existed, err := readFileIfPresent(sessAuthPath)
	if err != nil || !existed {
		return err
	}
	parsed, err := ParseAuthJSON(authBytes)
	if err != nil || parsed.IsWiped() {
		return nil
	}
	newFP := CredentialFingerprint(parsed, authBytes)
	if newFP == "" || newFP == beforeFP {
		return nil
	}

	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = tl.Unlock() }()

	snap, err := p.readSnapshot(acctID)
	if err != nil {
		return err
	}
	curFP := snap.Fingerprint()
	if newFP == curFP || snap.IsSpentAncestor(newFP) {
		return nil
	}
	// Require matching auth mode so an API-key login never replaces a ChatGPT OAuth slot (or vice versa).
	expectedAuthMethod := snap.AuthMethod
	if expectedAuthMethod == "" {
		if prevParsed, pErr := snap.ParseAuth(); pErr == nil {
			expectedAuthMethod = prevParsed.EffectiveAuthMethod()
		}
	}
	if expectedAuthMethod != "" && parsed.EffectiveAuthMethod() != expectedAuthMethod {
		_, _ = p.vault.SaveBackup("foreign", ProviderName, authBytes)
		return nil
	}
	// API-key credentials do not rotate in-place; a different API key is foreign.
	if parsed.IsAPIKeyMode() {
		_, _ = p.vault.SaveBackup("foreign", ProviderName, authBytes)
		return nil
	}
	// Require positive verified identity ownership (matching account ID, subject, or email)
	// before adopting a rotated session token.
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return err
	}
	rec, ok := reg.FindAccount(ProviderName, acctID)
	if !ok {
		return nil
	}
	liveView := &LiveCredentials{
		Found:        true,
		RawAuthBytes: authBytes,
		Auth:         parsed,
		Fingerprint:  newFP,
	}
	if cls := ClassifyOutgoing(liveView, &rec, snap, reg.AccountsForProvider(ProviderName)); cls.Class != ClassOwnRotated {
		_, _ = p.vault.SaveBackup("foreign", ProviderName, authBytes)
		return nil
	}

	snap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(authBytes)...))
	if parsed.Email != "" {
		snap.Email = parsed.Email
	}
	if plan := parsed.EffectivePlan(); plan != "" {
		snap.Plan = plan
	}
	snap.Generation++
	if beforeFP != "" {
		snap.RecordSpentAncestor(beforeFP)
	} else if curFP != "" {
		snap.RecordSpentAncestor(curFP)
	}
	snap.UpdatedAt = p.clock()

	if err := p.writeSnapshot(snap); err != nil {
		return err
	}
	rec.Fingerprint = newFP
	rec.Generation = snap.Generation
	rec.LastUsedAt = p.clock()
	if snap.Plan != "" {
		rec.Plan = snap.Plan
	}
	reg.UpsertAccount(rec)
	return p.vault.SaveRegistry(reg)
}

func (p *Provider) sessionDirFor(acctID string) string {
	return filepath.Join(p.paths.SessionsDir, ProviderName, acctID)
}

func (p *Provider) sessionLockPath(acctID string) string {
	return filepath.Join(p.sessionDirFor(acctID), ".subhop-session.lock")
}

func (p *Provider) isIsolatedSessionRunning(acctID string) bool {
	lockPath := p.sessionLockPath(acctID)
	if _, err := os.Lstat(lockPath); err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	h, err := lock.AcquireFile(probeCtx, lockPath, 50*time.Millisecond)
	if err != nil {
		return true
	}
	_ = h.Unlock()
	return false
}

func buildIsolatedCodexEnv(base []string, codexHome string, stripAPIKey bool) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "CODEX_HOME":
			continue
		case "OPENAI_API_KEY":
			if stripAPIKey {
				continue
			}
			out = append(out, kv)
		default:
			out = append(out, kv)
		}
	}
	out = append(out, "CODEX_HOME="+codexHome)
	return out
}

// buildIsolatedCodexConfig copies sourceConfigPath (if present) and ensures
// top-level `cli_auth_credentials_store = "file"` is set so isolated sessions
// always read auth.json from CODEX_HOME.
func buildIsolatedCodexConfig(sourceConfigPath string) []byte {
	raw, existed, err := readFileIfPresent(sourceConfigPath)
	if err != nil || !existed || len(bytes.TrimSpace(raw)) == 0 {
		return []byte("cli_auth_credentials_store = \"file\"\n")
	}

	var outLines []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	inTopLevel := true
	replaced := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if inTopLevel && !replaced {
				outLines = append(outLines, `cli_auth_credentials_store = "file"`)
				replaced = true
			}
			inTopLevel = false
		}
		if inTopLevel {
			if k, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(k) == "cli_auth_credentials_store" {
				outLines = append(outLines, `cli_auth_credentials_store = "file"`)
				replaced = true
				continue
			}
		}
		outLines = append(outLines, line)
	}
	if !replaced {
		outLines = append([]string{`cli_auth_credentials_store = "file"`}, outLines...)
	}
	return []byte(strings.Join(outLines, "\n") + "\n")
}

func syncSharedSessionLinks(sourceDir, sessionDir string, shareHistory bool) error {
	manifestPath := filepath.Join(sessionDir, ".subhop-shared.json")
	var prev sharedManifest
	if data, ok, err := readFileIfPresent(manifestPath); err == nil && ok {
		_ = json.Unmarshal(data, &prev)
	}

	desired := make([]string, 0, len(sharedConfigEntries)+len(sharedHistoryEntries))
	desired = append(desired, sharedConfigEntries...)
	if shareHistory {
		desired = append(desired, sharedHistoryEntries...)
	}
	desiredSet := make(map[string]struct{}, len(desired))
	for _, name := range desired {
		desiredSet[name] = struct{}{}
	}

	for _, oldName := range prev.Entries {
		if _, keep := desiredSet[oldName]; keep {
			continue
		}
		dst := filepath.Join(sessionDir, oldName)
		if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(dst)
		}
	}

	var linked []string
	for _, name := range desired {
		src := filepath.Join(sourceDir, name)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dst := filepath.Join(sessionDir, name)
		if info, err := os.Lstat(dst); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				curTarget, readErr := os.Readlink(dst)
				if readErr == nil && curTarget == src {
					linked = append(linked, name)
					continue
				}
				_ = os.Remove(dst)
			} else {
				continue
			}
		}
		if err := os.Symlink(src, dst); err != nil {
			if runtime.GOOS == "windows" {
				continue
			}
			return fmt.Errorf("symlink %s -> %s: %w", dst, src, err)
		}
		linked = append(linked, name)
	}

	encoded, err := json.MarshalIndent(sharedManifest{Entries: linked}, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(manifestPath, append(encoded, '\n'), 0o600)
}
