package agy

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

const (
	agyProfileDirName        = "agy-profiles"
	agyLastConversationFile  = ".subhop-last-conversation-id"
	agySharedManifestFile    = ".subhop-shared.json"
	maxManagedHandoffRounds  = 64
	sharedConversationsEntry = "conversations"
)

type sharedSessionManifest struct {
	Entries []string `json:"entries"`
}

// RunIsolated launches `agy` inside an isolated per-account profile home under
// <DataDir>/sessions/agy-profiles/<account-id>/ with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1.
// Refreshed tokens sync back strictly to the owning account's vault slot and
// never touch the native ~/.gemini/antigravity-cli/antigravity-oauth-token file.
func (p *Provider) RunIsolated(ctx context.Context, acct store.AccountRecord, args []string, shareHistory bool) (int, error) {
	return p.Run(ctx, acct, provider.RunOptions{
		Args:         args,
		ShareHistory: shareHistory,
	})
}

// Run executes `agy` in an isolated per-account profile with anti-clobber token
// sync-back and optional generation-aware handoff on clean exit.
func (p *Provider) Run(ctx context.Context, acct store.AccountRecord, opts provider.RunOptions) (int, error) {
	if err := p.vault.ValidateID(acct.ID); err != nil {
		return 1, err
	}
	bin, err := p.resolveAgyBinary()
	if err != nil {
		return 1, err
	}

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return 1, fmt.Errorf("load registry: %w", err)
	}
	lastGen := reg.ActiveGen("agy")

	curAcct := acct
	trackedResumeID := strings.TrimSpace(opts.ResumeID)
	if trackedResumeID == "" {
		trackedResumeID = extractResumeFlagValue(opts.Args)
	}

	activeResumeID := trackedResumeID
	isHandoff := false
	crossAccountResumeActive := false
	var prevAcct store.AccountRecord

	for round := 0; round < maxManagedHandoffRounds; round++ {
		if err := p.vault.ValidateID(curAcct.ID); err != nil {
			return 1, err
		}

		exitCode, capturedConvID, runErr := p.runSingleIsolatedTurn(
			ctx,
			bin,
			curAcct,
			opts,
			activeResumeID,
			isHandoff,
		)
		if capturedConvID != "" {
			trackedResumeID = capturedConvID
		}

		if !opts.FollowActive {
			return exitCode, runErr
		}

		if runErr != nil || exitCode != 0 {
			if crossAccountResumeActive {
				p.writeStderrf("subhop: cross-account --resume %q failed on %s; original conversation preserved on %s\n",
					activeResumeID, describeAccount(curAcct), describeAccount(prevAcct))
			}
			return exitCode, runErr
		}

		// Re-read registry after clean exit to detect any account switch committed
		// while this session was running (automatically skipping intermediate switches).
		latestReg, regErr := p.vault.LoadRegistry()
		if regErr != nil {
			return 0, fmt.Errorf("reload registry after agy exit: %w", regErr)
		}
		newGen := latestReg.ActiveGen("agy")
		if newGen <= lastGen {
			return 0, nil
		}

		nextID := latestReg.Providers["agy"].ActiveID
		if nextID == "" {
			return 0, nil
		}
		nextRec, found := latestReg.FindAccount("agy", nextID)
		if !found {
			return 0, nil
		}

		prevAcct = curAcct
		lastGen = newGen
		curAcct = nextRec
		isHandoff = true
		crossAccountResumeActive = false

		switch {
		case trackedResumeID == "":
			activeResumeID = ""
		case nextRec.ID == prevAcct.ID:
			// Same-account credential replacement: safe to resume exact conversation ID.
			activeResumeID = trackedResumeID
		case opts.CrossAccountResume:
			activeResumeID = trackedResumeID
			crossAccountResumeActive = true
		default:
			p.writeStderrf("subhop: switched to %s; omitted cross-account --resume %q (pass --cross-account-resume to opt in)\n",
				describeAccount(nextRec), trackedResumeID)
			activeResumeID = ""
		}
	}

	return 0, nil
}

func (p *Provider) runSingleIsolatedTurn(
	ctx context.Context,
	bin string,
	acct store.AccountRecord,
	opts provider.RunOptions,
	resumeID string,
	isHandoff bool,
) (int, string, error) {
	profileHome := p.profileHomeFor(acct.ID)
	if err := config.EnsurePrivateDir(profileHome); err != nil {
		return 1, "", fmt.Errorf("ensure agy profile dir: %w", err)
	}

	sessLock, err := lock.AcquireFile(ctx, p.profileLockPath(acct.ID), lock.DefaultLockTimeout)
	if err != nil {
		return 1, "", fmt.Errorf("acquire agy profile lock for %s: %w", acct.ID, err)
	}
	defer func() { _ = sessLock.Unlock() }()

	rawSnap, err := p.vault.ReadSnapshot("agy", acct.ID)
	if err != nil {
		return 1, "", fmt.Errorf("read agy snapshot for %s: %w", acct.ID, err)
	}
	env, err := ParseSnapshot(rawSnap)
	if err != nil {
		return 1, "", fmt.Errorf("parse agy snapshot for %s: %w", acct.ID, err)
	}
	tf := env.Credential
	if tf.IsWiped() {
		return 1, "", fmt.Errorf("agy snapshot for %s contains empty tokens", acct.ID)
	}
	beforeFP := tf.Fingerprint()

	profPaths := resolveIsolatedProfilePaths(profileHome, p.paths.DataDir)
	if err := p.seedIsolatedProfile(acct, tf, profPaths, opts.ShareHistory); err != nil {
		return 1, "", err
	}

	// Clear any stale conversation marker from a previous run in this profile dir.
	convMarkerPath := filepath.Join(profileHome, agyLastConversationFile)
	_ = os.Remove(convMarkerPath)

	childArgs := buildAgyChildArgs(opts.Args, resumeID, isHandoff)
	childEnv := buildIsolatedAgyEnv(p.baseEnv(), profileHome, acct.ID)

	exitCode, runErr := p.execAgy(ctx, bin, childArgs, childEnv)

	capturedConvID := readConversationMarker(convMarkerPath)

	// Always sync back refreshed tokens strictly to acct's own vault slot,
	// never mutating the shared native token file or any other account's slot.
	_ = p.syncBackSessionToken(ctx, acct, profPaths, beforeFP)

	return exitCode, capturedConvID, runErr
}

func (p *Provider) seedIsolatedProfile(acct store.AccountRecord, tf TokenFile, profPaths AgyPaths, shareHistory bool) error {
	if err := config.EnsurePrivateDir(profPaths.CLIDir); err != nil {
		return fmt.Errorf("ensure isolated agy cli dir: %w", err)
	}

	// Pre-seed keyring bypass markers inside the isolated HOME so agy never
	// falls back to or mutates the host OS keyring during token refresh.
	future := p.clock().Add(365 * 24 * time.Hour)
	for _, marker := range profPaths.BypassMarkers {
		if mkErr := os.MkdirAll(filepath.Dir(marker), 0o700); mkErr == nil {
			_ = os.WriteFile(marker, []byte("isolated-profile\n"), 0o600)
			_ = os.Chtimes(marker, future, future)
		}
	}

	tokenBytes, err := MarshalTokenFile(tf)
	if err != nil {
		return fmt.Errorf("marshal isolated agy token: %w", err)
	}
	if tf.Unified {
		if err := store.WriteFileAtomic(profPaths.UnifiedCLITokenFile, tokenBytes, 0o600); err != nil {
			return fmt.Errorf("write isolated agy unified token: %w", err)
		}
		for _, marker := range profPaths.UnifiedSessionFiles() {
			if err := store.WriteFileAtomic(marker, []byte{}, 0o600); err != nil {
				return fmt.Errorf("write isolated agy unified session marker: %w", err)
			}
		}
		_ = os.Remove(profPaths.CLITokenFile)
	} else {
		if err := store.WriteFileAtomic(profPaths.CLITokenFile, tokenBytes, 0o600); err != nil {
			return fmt.Errorf("write isolated agy token: %w", err)
		}
		for _, marker := range profPaths.UnifiedSessionFiles() {
			_ = os.Remove(marker)
		}
		_ = os.Remove(profPaths.UnifiedCLITokenFile)
	}

	reg, _ := p.vault.LoadRegistry()
	var known []store.AccountRecord
	if reg != nil {
		known = reg.Accounts
	}
	claimed := ClaimedInstallIDs(p.vault, known, acct.ID)
	installID, err := EnsureAccountInstallID(p.vault, acct.ID, "", claimed)
	if err != nil {
		return fmt.Errorf("ensure isolated installation_id: %w", err)
	}
	if err := WriteInstallID(profPaths.InstallIDFile, installID); err != nil {
		return fmt.Errorf("write isolated installation_id: %w", err)
	}

	// Seed non-GCP settings (e.g. trustedWorkspaces) from live settings.json on first creation.
	if _, statErr := os.Lstat(profPaths.SettingsFile); errors.Is(statErr, os.ErrNotExist) {
		if liveSettings, rerr := store.ReadFileNoFollow(p.agyPaths.SettingsFile, 1<<20); rerr == nil && len(bytes.TrimSpace(liveSettings)) > 0 {
			var doc map[string]any
			if json.Unmarshal(liveSettings, &doc) == nil && doc != nil {
				delete(doc, "gcp")
				if encoded, merr := json.MarshalIndent(doc, "", "  "); merr == nil {
					_ = store.WriteFileAtomic(profPaths.SettingsFile, append(encoded, '\n'), 0o600)
				}
			}
		}
	}
	if err := SyncSettingsJSON(profPaths.SettingsFile, tf.CanonicalAuthMethod(), tf.ProjectID, tf.Region); err != nil {
		return fmt.Errorf("sync isolated agy settings.json: %w", err)
	}

	if err := syncAgySharedLinks(p.agyPaths.CLIDir, profPaths.CLIDir, shareHistory); err != nil {
		return fmt.Errorf("sync isolated agy shared links: %w", err)
	}
	return nil
}

// syncBackSessionToken persists a refreshed token from an isolated profile back
// ONLY into acct's own vault slot, never touching the native token file or the
// registry's ActiveID / ActivationGen pointers.
func (p *Provider) syncBackSessionToken(ctx context.Context, acct store.AccountRecord, profPaths AgyPaths, beforeFP string) error {
	var (
		raw       []byte
		isUnified bool
		err       error
	)
	unifiedActive, err := profPaths.UnifiedSessionActive()
	if err != nil {
		return err
	}
	if unifiedActive {
		raw, err = store.ReadFileNoFollow(profPaths.UnifiedCLITokenFile, 1<<20)
		isUnified = true
	} else {
		raw, err = store.ReadFileNoFollow(profPaths.CLITokenFile, 1<<20)
	}
	if err != nil {
		return err
	}
	tf, err := ParseTokenFile(raw)
	if err != nil || tf.IsWiped() {
		return err
	}
	if isUnified {
		tf.Unified = true
	}
	populateGCPFromSettings(profPaths.SettingsFile, &tf)
	newFP := tf.Fingerprint()
	if newFP == "" || newFP == beforeFP {
		return nil
	}

	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()

	// Guard against foreign account sign-in inside the isolated profile.
	// Check subject, email, auth method, and GCP project so tokens without an
	// OIDC id_token (e.g. unified GCP PayGo) cannot overwrite another slot.
	if isForeignSessionToken(tf, acct) {
		_, _ = p.vault.SaveBackup("foreign", "agy", raw)
		return nil
	}

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return err
	}
	curRec, ok := reg.FindAccount("agy", acct.ID)
	if !ok {
		return nil
	}
	if isForeignSessionToken(tf, curRec) {
		_, _ = p.vault.SaveBackup("foreign", "agy", raw)
		return nil
	}
	if tf.CanonicalAuthMethod() == AuthMethodGCP {
		if strings.TrimSpace(tf.ProjectID) == "" && strings.TrimSpace(curRec.ProjectID) != "" {
			tf.ProjectID = strings.TrimSpace(curRec.ProjectID)
		}
		if strings.TrimSpace(tf.Region) == "" && strings.TrimSpace(curRec.Region) != "" {
			tf.Region = strings.TrimSpace(curRec.Region)
		}
	}

	nextGen := curRec.Generation + 1
	env := SnapshotEnvelope{
		SchemaVersion: 1,
		SlotID:        curRec.ID,
		Generation:    nextGen,
		CapturedAt:    p.clock(),
		Credential:    tf,
	}
	encodedSnap, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if err := p.vault.WriteSnapshot("agy", curRec.ID, encodedSnap); err != nil {
		return err
	}

	curRec.Fingerprint = newFP
	curRec.Generation = nextGen
	curRec.LastUsedAt = p.clock()
	if email := tf.Email(); email != "" {
		curRec.Email = email
	}
	if sub := tf.Subject(); sub != "" && curRec.Subject == "" {
		curRec.Subject = sub
	}
	reg.UpsertAccount(curRec)
	// Intentionally preserve reg.Providers["agy"].ActiveID and ActivationGen unchanged.
	return p.vault.SaveRegistry(reg)
}

func isForeignSessionToken(tf TokenFile, expected store.AccountRecord) bool {
	if newSub := strings.TrimSpace(tf.Subject()); newSub != "" && strings.TrimSpace(expected.Subject) != "" && newSub != strings.TrimSpace(expected.Subject) {
		return true
	}
	if newEmail := strings.TrimSpace(tf.Email()); newEmail != "" && strings.TrimSpace(expected.Email) != "" && !strings.EqualFold(newEmail, strings.TrimSpace(expected.Email)) {
		return true
	}
	if expAuth := strings.TrimSpace(expected.AuthMethod); expAuth != "" && tf.CanonicalAuthMethod() != expAuth {
		return true
	}
	if strings.TrimSpace(expected.AuthMethod) == AuthMethodGCP &&
		strings.TrimSpace(expected.ProjectID) != "" &&
		strings.TrimSpace(tf.ProjectID) != "" &&
		strings.TrimSpace(tf.ProjectID) != strings.TrimSpace(expected.ProjectID) {
		return true
	}
	return false
}

func (p *Provider) profileHomeFor(acctID string) string {
	return filepath.Join(p.paths.SessionsDir, agyProfileDirName, acctID)
}

func (p *Provider) profileLockPath(acctID string) string {
	return filepath.Join(p.profileHomeFor(acctID), ".subhop-session.lock")
}

func (p *Provider) resolveAgyBinary() (string, error) {
	if strings.TrimSpace(p.agyBin) == "" {
		bin, err := exec.LookPath("agy")
		if err != nil {
			return "", fmt.Errorf("agy binary not found in PATH: %w", err)
		}
		return bin, nil
	}
	if filepath.IsAbs(p.agyBin) {
		if _, err := os.Stat(p.agyBin); err != nil {
			return "", fmt.Errorf("agy binary not accessible at %s: %w", p.agyBin, err)
		}
		return p.agyBin, nil
	}
	bin, err := exec.LookPath(p.agyBin)
	if err != nil {
		return "", fmt.Errorf("agy binary not found in PATH: %w", err)
	}
	return bin, nil
}

func (p *Provider) baseEnv() []string {
	if p.envList != nil {
		return p.envList()
	}
	return os.Environ()
}

func (p *Provider) execAgy(ctx context.Context, bin string, args, env []string) (int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if p.stdin != nil {
		cmd.Stdin = p.stdin
	} else {
		cmd.Stdin = os.Stdin
	}
	if p.stdout != nil {
		cmd.Stdout = p.stdout
	} else {
		cmd.Stdout = os.Stdout
	}
	if p.stderr != nil {
		cmd.Stderr = p.stderr
	} else {
		cmd.Stderr = os.Stderr
	}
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

func (p *Provider) writeStderrf(format string, args ...any) {
	w := p.stderr
	if w == nil {
		w = os.Stderr
	}
	_, _ = fmt.Fprintf(w, format, args...)
}

// resolveIsolatedProfilePaths constructs paths strictly rooted at profileHome,
// ignoring SUBHOP_AGY_TOKEN_FILE so an isolated session can never alias the live path.
func resolveIsolatedProfilePaths(profileHome, dataDir string) AgyPaths {
	profileHome = filepath.Clean(profileHome)
	cliDir := filepath.Join(profileHome, ".gemini", "antigravity-cli")
	tokenFile := filepath.Join(cliDir, "antigravity-oauth-token")
	return AgyPaths{
		Home:                 profileHome,
		CLIDir:               cliDir,
		CLITokenFile:         tokenFile,
		UnifiedCLITokenFile:  tokenFile + "-unified",
		UnifiedSessionFile:   tokenFile + "-unified-session",
		UnifiedSessionMarker: filepath.Join(profileHome, ".gemini", "antigravity-unified-session"),
		SettingsFile:         filepath.Join(cliDir, "settings.json"),
		InstallIDFile:        filepath.Join(cliDir, "installation_id"),
		IDETokenFile:         filepath.Join(profileHome, ".gemini", "antigravity", "antigravity-oauth-token"),
		JetskiTokenFile:      filepath.Join(profileHome, ".gemini", "jetski-standalone-oauth-token"),
		DefaultProjectFile:   filepath.Join(cliDir, "cache", "default_project_id.txt"),
		SessionLockFile:      filepath.Join(dataDir, ".agy-session.lock"),
		BypassMarkers: []string{
			filepath.Join(profileHome, ".gemini", "cache", "antigravity-keyring-unavailable"),
			filepath.Join(cliDir, "cache", "antigravity-keyring-unavailable"),
			filepath.Join(profileHome, ".gemini", "antigravity", "cache", "antigravity-keyring-unavailable"),
		},
	}
}

func buildIsolatedAgyEnv(base []string, profileHome, acctID string) []string {
	drop := map[string]bool{
		"HOME":                             true,
		"GEMINI_HOME":                      true,
		"XDG_CONFIG_HOME":                  true,
		"XDG_DATA_HOME":                    true,
		"XDG_CACHE_HOME":                   true,
		"XDG_RUNTIME_DIR":                  true,
		"DBUS_SESSION_BUS_ADDRESS":         true,
		"ANTIGRAVITY_APP_DATA_DIR":         true,
		"JETSKI_APP_DATA_DIR":              true,
		"JETSKI_OAUTH_TOKEN":               true,
		"SUBHOP_AGY_TOKEN_FILE":            true,
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": true,
		"SUBHOP_AGY_PROFILE_ID":            true,
	}
	out := make([]string, 0, len(base)+8)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"HOME="+profileHome,
		"GEMINI_HOME="+filepath.Join(profileHome, ".gemini"),
		"XDG_CONFIG_HOME="+filepath.Join(profileHome, ".config"),
		"XDG_DATA_HOME="+filepath.Join(profileHome, ".local", "share"),
		"XDG_CACHE_HOME="+filepath.Join(profileHome, ".cache"),
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
		"SUBHOP_AGY_PROFILE_ID="+acctID,
	)
	return out
}

func extractResumeFlagValue(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		for _, prefix := range []string{"--resume=", "--conversation=", "-r="} {
			if strings.HasPrefix(a, prefix) {
				return strings.TrimSpace(strings.TrimPrefix(a, prefix))
			}
		}
		if (a == "--resume" || a == "--conversation" || a == "-r") && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
	}
	return ""
}

// buildAgyChildArgs prepares child arguments, stripping ambiguous --continue/-c
// flags on handoff and replacing or appending exact --resume <id> when present.
func buildAgyChildArgs(baseArgs []string, resumeID string, isHandoff bool) []string {
	out := make([]string, 0, len(baseArgs)+2)
	for i := 0; i < len(baseArgs); i++ {
		a := baseArgs[i]
		if isHandoff && (a == "-c" || a == "--continue") {
			continue
		}
		if a == "--resume" || a == "--conversation" || a == "-r" {
			if i+1 < len(baseArgs) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--resume=") || strings.HasPrefix(a, "--conversation=") || strings.HasPrefix(a, "-r=") {
			continue
		}
		out = append(out, a)
	}
	if resumeID != "" {
		out = append(out, "--resume", resumeID)
	}
	return out
}

func readConversationMarker(path string) string {
	raw, err := store.ReadFileNoFollow(path, 256)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func syncAgySharedLinks(sourceCLIDir, profileCLIDir string, shareHistory bool) error {
	manifestPath := filepath.Join(profileCLIDir, agySharedManifestFile)
	var prev sharedSessionManifest
	if raw, err := store.ReadFileNoFollow(manifestPath, 64*1024); err == nil {
		_ = json.Unmarshal(raw, &prev)
	}

	var desired []string
	if shareHistory {
		desired = append(desired, sharedConversationsEntry)
	}
	desiredSet := make(map[string]struct{}, len(desired))
	for _, name := range desired {
		desiredSet[name] = struct{}{}
	}

	for _, oldName := range prev.Entries {
		if _, keep := desiredSet[oldName]; keep {
			continue
		}
		dst := filepath.Join(profileCLIDir, oldName)
		if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(dst)
		}
	}

	var linked []string
	for _, name := range desired {
		src := filepath.Join(sourceCLIDir, name)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dst := filepath.Join(profileCLIDir, name)
		if info, err := os.Lstat(dst); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if cur, rerr := os.Readlink(dst); rerr == nil && cur == src {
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

	encoded, err := json.MarshalIndent(sharedSessionManifest{Entries: linked}, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(manifestPath, append(encoded, '\n'), 0o600)
}
