package grok

import (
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
		"config.toml",
		"trusted_folders.toml",
		"installed-plugins",
		"managed-skills",
		"mcp_credentials.json",
	}
	sharedHistoryEntries = []string{
		"sessions",
	}
)

var _ provider.ManagedRunner = (*Provider)(nil)

// Login runs `grok login` inside an isolated temporary GROK_HOME and imports
// the resulting auth.json into the vault without disturbing active ~/.grok/auth.json.
func (p *Provider) Login(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	return p.IsolatedNativeLogin(ctx, opts)
}

// IsolatedNativeLogin executes `grok login` in a private temporary GROK_HOME
// and imports the captured auth.json cleanly into the subhop vault.
func (p *Provider) IsolatedNativeLogin(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	if p.grokBin == "" {
		return store.AccountRecord{}, errors.New("grok binary not configured")
	}
	bin, err := exec.LookPath(p.grokBin)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("grok binary not found in PATH: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "subhop-grok-login-*")
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("create login scratch dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpDir, 0o700)
	}

	loginArgs := []string{"login"}
	if opts.NoBrowser {
		loginArgs = append(loginArgs, "--device-auth")
	} else if strings.EqualFold(strings.TrimSpace(opts.Method), "oauth") {
		loginArgs = append(loginArgs, "--oauth")
	}
	cmd := exec.CommandContext(ctx, bin, loginArgs...)
	cmd.Stdin = p.stdin
	cmd.Stdout = p.stdout
	cmd.Stderr = p.stderr
	cmd.Env = buildIsolatedGrokEnv(p.baseEnv(), tmpDir, "")

	if err := cmd.Run(); err != nil {
		return store.AccountRecord{}, fmt.Errorf("grok login failed: %w", err)
	}

	authBytes, existed, err := readFileIfPresent(filepath.Join(tmpDir, "auth.json"))
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("read login auth.json: %w", err)
	}
	if !existed || len(bytes.TrimSpace(authBytes)) == 0 {
		return store.AccountRecord{}, errors.New("grok login completed but produced no auth.json")
	}

	parsed, err := ParseAuthJSON(authBytes)
	if err != nil || parsed.IsWiped() {
		return store.AccountRecord{}, errors.New("grok login produced empty or invalid auth.json")
	}

	if parsed.CursorAccessToken != "" && (parsed.EffectiveEmail() == "" || parsed.EffectivePlan() == "") {
		ectx, cancel := context.WithTimeout(ctx, 4*time.Second)
		if me, mErr := p.fetchCursorProfile(ectx, parsed); mErr == nil && me != nil {
			if parsed.EffectiveEmail() == "" && strings.TrimSpace(me.Email) != "" {
				parsed.Email = strings.TrimSpace(me.Email)
			}
			if parsed.EffectivePlan() == "" && strings.TrimSpace(me.MembershipType) != "" {
				parsed.Plan = strings.ToLower(strings.TrimSpace(me.MembershipType))
			}
			if parsed.EffectiveSubject() == "" && strings.TrimSpace(me.AuthID) != "" {
				parsed.CursorUserID = strings.TrimSpace(me.AuthID)
			}
		}
		cancel()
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

// RunIsolated launches `grok` inside an isolated per-account GROK_HOME under
// <DataDir>/sessions/grok/<id>/, seeding auth.json while syncing rotated tokens
// back on exit.
func (p *Provider) RunIsolated(ctx context.Context, acct store.AccountRecord, args []string, shareHistory bool) (int, error) {
	if err := p.vault.ValidateID(acct.ID); err != nil {
		return 1, err
	}
	if p.grokBin == "" {
		return 1, errors.New("grok binary not configured")
	}
	bin, err := exec.LookPath(p.grokBin)
	if err != nil {
		return 1, fmt.Errorf("grok binary not found in PATH: %w", err)
	}

	snap, err := p.readSnapshot(acct.ID)
	if err != nil {
		return 1, fmt.Errorf("read grok snapshot %s: %w", acct.ID, err)
	}
	parsed, err := snap.ParseAuth()
	if err != nil {
		return 1, fmt.Errorf("invalid grok snapshot %s: %w", acct.ID, err)
	}

	// If acct is already live and clean (and not API-key-only), run directly to avoid
	// duplicate refresh-token divergence.
	if !parsed.IsAPIKeyMode() {
		reg, _ := p.vault.LoadRegistry()
		var known []store.AccountRecord
		if reg != nil {
			known = reg.AccountsForProvider(ProviderName)
		}
		if liveID, inspectErr := p.InspectLive(ctx, known); inspectErr == nil && liveID.Found && !liveID.Wiped && liveID.MatchedID == acct.ID {
			return p.execGrok(ctx, bin, args, stripEnvKey(p.baseEnv(), "XAI_API_KEY"))
		}
	}

	sessionDir := p.sessionDirFor(acct.ID)
	if err := config.EnsurePrivateDir(sessionDir); err != nil {
		return 1, fmt.Errorf("ensure grok session dir: %w", err)
	}

	consumeLockPath := filepath.Join(p.paths.AccountsDir, ProviderName, ".consume-"+acct.ID+".lock")
	seedConsumeLock, err := lock.AcquireFile(ctx, consumeLockPath, p.lockTimeout)
	if err != nil {
		return 1, fmt.Errorf("acquire grok consume lock: %w", err)
	}

	sessionLock, err := lock.AcquireFile(ctx, filepath.Join(sessionDir, ".session.lock"), 500*time.Millisecond)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("an isolated grok session is already running for %s", acct.ID)
	}
	defer func() { _ = sessionLock.Unlock() }()

	// Re-read snapshot after acquiring locks.
	snap, err = p.readSnapshot(acct.ID)
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, err
	}
	parsed, err = snap.ParseAuth()
	if err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, err
	}

	gp := p.grokPaths()
	linkSharedEntries(gp.GrokHome, sessionDir, sharedConfigEntries)
	if shareHistory {
		linkSharedEntries(gp.GrokHome, sessionDir, sharedHistoryEntries)
	}

	seedAuth := append(bytes.TrimSpace(snap.AuthJSON), '\n')
	sessionAuthPath := filepath.Join(sessionDir, "auth.json")
	if err := p.writeFileAtomic(sessionAuthPath, seedAuth, 0o600); err != nil {
		_ = seedConsumeLock.Unlock()
		return 1, fmt.Errorf("seed isolated grok auth.json: %w", err)
	}
	seedFP := snap.Fingerprint()
	_ = seedConsumeLock.Unlock()

	apiKeyVal := ""
	if parsed.IsAPIKeyMode() {
		apiKeyVal = parsed.APIKey
	}
	env := buildIsolatedGrokEnv(p.baseEnv(), sessionDir, apiKeyVal)
	exitCode, runErr := p.execGrok(ctx, bin, args, env)

	// Sync back any rotated auth.json from the isolated session into the vault.
	if !parsed.IsAPIKeyMode() {
		p.syncIsolatedSessionAuthBack(context.Background(), acct.ID, sessionAuthPath, seedFP)
	}
	return exitCode, runErr
}

// Run executes an isolated Grok session with optional FollowActive generation handoff.
func (p *Provider) Run(ctx context.Context, acct store.AccountRecord, opts provider.RunOptions) (int, error) {
	current := acct
	for iter := 0; ; iter++ {
		runArgs := append([]string(nil), opts.Args...)
		if opts.ResumeID != "" && !hasResumeArg(runArgs) && (iter == 0 || opts.CrossAccountResume) {
			runArgs = append(runArgs, "--resume", opts.ResumeID)
		}
		var startGen uint64
		if opts.FollowActive {
			if reg, err := p.vault.LoadRegistry(); err == nil && reg != nil {
				startGen = reg.ActiveGen(ProviderName)
			}
		}
		code, err := p.RunIsolated(ctx, current, runArgs, opts.ShareHistory)
		if !opts.FollowActive || code != 0 || err != nil || ctx.Err() != nil {
			return code, err
		}
		reg, rerr := p.vault.LoadRegistry()
		if rerr != nil {
			return code, rerr
		}
		if reg == nil {
			return code, nil
		}
		newGen := reg.ActiveGen(ProviderName)
		newActiveID := strings.TrimSpace(reg.Providers[ProviderName].ActiveID)
		if newGen == startGen || newActiveID == "" || newActiveID == current.ID {
			return code, nil
		}
		nextRec, ok := reg.FindAccount(ProviderName, newActiveID)
		if !ok {
			return code, nil
		}
		current = nextRec
	}
}

func (p *Provider) syncIsolatedSessionAuthBack(ctx context.Context, acctID, sessionAuthPath, seedFP string) {
	raw, existed, err := readFileIfPresent(sessionAuthPath)
	if err != nil || !existed || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	parsed, err := ParseAuthJSON(raw)
	if err != nil || parsed.IsWiped() {
		return
	}
	newFP := CredentialFingerprint(parsed, raw)
	if newFP == "" || newFP == seedFP {
		return
	}

	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return
	}
	defer func() { _ = tl.Unlock() }()

	snap, err := p.readSnapshot(acctID)
	if err != nil || snap == nil {
		return
	}
	if snap.Fingerprint() == newFP || snap.IsSpentAncestor(newFP) {
		return
	}
	reg, rErr := p.vault.LoadRegistry()
	if rErr != nil || reg == nil {
		return
	}
	rec, ok := reg.FindAccount(ProviderName, acctID)
	if !ok {
		return
	}
	if parsed.IsAPIKeyMode() {
		_, _ = p.vault.SaveBackup("foreign", ProviderName, raw)
		return
	}
	sessionLive := &LiveCredentials{
		Found:        true,
		Source:       "file",
		FileExisted:  true,
		RawFileBytes: raw,
		RawAuthBytes: bytes.TrimSpace(raw),
		Auth:         parsed,
		Fingerprint:  newFP,
	}
	class := ClassifyOutgoing(sessionLive, &rec, snap, reg.AccountsForProvider(ProviderName))
	if class.Class != ClassOwnRotated {
		if class.Class == ClassForeign || class.Class == ClassUnverified {
			_, _ = p.vault.SaveBackup("foreign", ProviderName, raw)
		}
		return
	}

	oldFP := snap.Fingerprint()
	snap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(raw)...))
	snap.Generation++
	snap.RecordSpentAncestor(oldFP)
	snap.UpdatedAt = p.clock()
	if err := p.writeSnapshot(snap); err != nil {
		return
	}
	rec.Fingerprint = newFP
	rec.Generation = snap.Generation
	reg.UpsertAccount(rec)
	_ = p.vault.SaveRegistry(reg)
}

func (p *Provider) sessionDirFor(acctID string) string {
	return filepath.Join(p.paths.DataDir, "sessions", ProviderName, acctID)
}

func (p *Provider) isIsolatedSessionRunning(acctID string) bool {
	lockPath := filepath.Join(p.sessionDirFor(acctID), ".session.lock")
	if _, err := os.Lstat(lockPath); err != nil {
		return false
	}
	h, err := lock.AcquireFile(context.Background(), lockPath, 20*time.Millisecond)
	if err != nil {
		return true
	}
	_ = h.Unlock()
	return false
}

func (p *Provider) execGrok(ctx context.Context, bin string, args, env []string) (int, error) {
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

func linkSharedEntries(srcDir, dstDir string, names []string) {
	for _, name := range names {
		src := filepath.Join(srcDir, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(dstDir, name)
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		_ = os.Symlink(src, dst)
	}
}

func buildIsolatedGrokEnv(base []string, grokHome, apiKey string) []string {
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "GROK_HOME" || k == "XAI_API_KEY" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "GROK_HOME="+grokHome)
	if strings.TrimSpace(apiKey) != "" {
		out = append(out, "XAI_API_KEY="+strings.TrimSpace(apiKey))
	}
	return out
}

func stripEnvKey(base []string, key string) []string {
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && k == key {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func hasResumeArg(args []string) bool {
	for _, a := range args {
		if a == "-r" || a == "--resume" || strings.HasPrefix(a, "--resume=") || a == "-c" || a == "--continue" {
			return true
		}
	}
	return false
}
