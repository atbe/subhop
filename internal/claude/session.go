package claude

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
		"keybindings.json",
		"CLAUDE.md",
		"skills",
		"commands",
		"agents",
		"rules",
	}
	sharedHistoryEntries = []string{
		"projects",
		"history.jsonl",
	}
)

type sharedManifest struct {
	Entries []string `json:"entries"`
}

// Login runs `claude auth login` inside an isolated scratch CLAUDE_CONFIG_DIR
// (with CLAUDE_SECURESTORAGE_CONFIG_DIR unset) and imports the resulting
// credentials safely into the subhop vault without speaking OAuth directly.
func (p *Provider) Login(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	if p.claudeBin == "" {
		return store.AccountRecord{}, errors.New("claude binary not configured")
	}
	bin, err := exec.LookPath(p.claudeBin)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("claude binary not found in PATH: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "subhop-claude-login-*")
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("create login scratch dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpDir, 0o700)
	}

	cmd := exec.CommandContext(ctx, bin, "auth", "login")
	cmd.Stdin = p.stdin
	cmd.Stdout = p.stdout
	cmd.Stderr = p.stderr
	cmd.Env = buildIsolatedClaudeEnv(p.baseEnv(), tmpDir)

	if err := cmd.Run(); err != nil {
		return store.AccountRecord{}, fmt.Errorf("claude auth login failed: %w", err)
	}

	// Read credentials and metadata produced in the isolated scratch dir.
	scratchPaths := ResolveClaudePaths(p.paths.Home, func(k string) (string, bool) {
		switch k {
		case "CLAUDE_CONFIG_DIR":
			return tmpDir, true
		case "CLAUDE_SECURESTORAGE_CONFIG_DIR":
			return "", false
		default:
			return p.envLookup(k)
		}
	})

	credBytes, credExisted, err := readFileIfPresent(scratchPaths.CredentialsFile)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("read login credentials: %w", err)
	}
	if !credExisted {
		// On macOS, claude auth login may have stored into Keychain under the hashed service.
		if p.keychain != nil && p.keychain.Available() {
			kcBytes, kcFound, kcErr := p.keychain.Read(ctx, scratchPaths.KeychainService, scratchPaths.KeychainAccount)
			if kcErr == nil && kcFound {
				credBytes = kcBytes
				credExisted = true
				_ = p.keychain.Delete(ctx, scratchPaths.KeychainService, scratchPaths.KeychainAccount)
			}
		}
	}
	if !credExisted || len(bytes.TrimSpace(credBytes)) == 0 {
		return store.AccountRecord{}, errors.New("claude auth login completed but produced no credentials")
	}

	oauth, rawOAuth, err := extractClaudeAiOAuth(credBytes)
	if err != nil || len(rawOAuth) == 0 || oauth.IsWiped() {
		return store.AccountRecord{}, errors.New("claude auth login produced empty or invalid claudeAiOauth")
	}

	var acct OAuthAccount
	var rawAcct json.RawMessage
	if cfgBytes, cfgExisted, cfgErr := readFileIfPresent(scratchPaths.GlobalConfig); cfgErr == nil && cfgExisted {
		acct, rawAcct, _ = extractOAuthAccount(cfgBytes)
	}

	email := strings.TrimSpace(acct.EmailAddress)
	if email == "" {
		email = strings.TrimSpace(oauth.EmailAddress)
	}
	subject := strings.TrimSpace(oauth.AccountUUID)
	if subject == "" {
		subject = strings.TrimSpace(acct.AccountUUID)
	}
	orgID := strings.TrimSpace(oauth.OrganizationUUID)
	if orgID == "" {
		orgID = strings.TrimSpace(acct.OrganizationUUID)
	}
	orgName := strings.TrimSpace(acct.OrganizationName)

	// Best-effort /api/oauth/profile enrichment if identity metadata is absent (outside locks).
	if (email == "" || subject == "") && oauth.AccessToken != "" {
		if proof, profErr := p.FetchProfile(ctx, oauth.AccessToken, store.SHA256Hex(credBytes)); profErr == nil && proof != nil {
			if subject == "" {
				subject = proof.AccountUUID
			}
			if orgID == "" {
				orgID = proof.OrganizationUUID
			}
			if email == "" {
				email = proof.Email
			}
		}
	}

	rec, err := p.saveCapturedAccount(ctx, captureInput{
		Alias:    opts.Alias,
		Email:    email,
		Subject:  subject,
		OrgID:    orgID,
		OrgName:  orgName,
		OAuth:    oauth,
		RawOAuth: rawOAuth,
		Account:  acct,
		RawAcct:  rawAcct,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, collectOAuthSecrets(oauth)...)
	}

	if opts.Activate {
		if _, err := p.Switch(ctx, rec.ID, provider.SwitchOptions{}); err != nil {
			return rec, fmt.Errorf("imported account %s but activation failed: %w", rec.ID, err)
		}
	}
	return rec, nil
}

// RunIsolated launches `claude` in an isolated CLAUDE_CONFIG_DIR profile directory
// under <DataDir>/sessions/claude/<id>/, seeding credentials and mirroring shared
// configuration while syncing rotated tokens back to the vault on exit.
//
// If acct is already the active default account, runs plain `claude` directly to
// avoid duplicate refresh-token drift between live and session directories.
func (p *Provider) RunIsolated(ctx context.Context, acct store.AccountRecord, args []string, shareHistory bool) (int, error) {
	if err := p.vault.ValidateID(acct.ID); err != nil {
		return 1, err
	}
	if p.claudeBin == "" {
		return 1, errors.New("claude binary not configured")
	}
	bin, err := exec.LookPath(p.claudeBin)
	if err != nil {
		return 1, fmt.Errorf("claude binary not found in PATH: %w", err)
	}

	// If target is already the active default account, run plain claude directly.
	reg, _ := p.vault.LoadRegistry()
	var known []store.AccountRecord
	if reg != nil {
		known = reg.AccountsForProvider(ProviderName)
	}
	if liveID, inspectErr := p.InspectLive(ctx, known); inspectErr == nil && liveID.Found && !liveID.Wiped && !liveID.KeyringFileDrift && liveID.MatchedID == acct.ID {
		env := stripEnvVar(p.baseEnv(), "ANTHROPIC_API_KEY")
		if strings.EqualFold(acct.AuthMethod, AuthMethodAPIKey) {
			if snap, sErr := p.readSnapshot(acct.ID); sErr == nil && snap != nil && strings.TrimSpace(snap.PrimaryAPIKey) != "" {
				env = append(env, "ANTHROPIC_API_KEY="+strings.TrimSpace(snap.PrimaryAPIKey))
			}
		}
		return p.execClaude(ctx, bin, args, env)
	}

	sessionDir := p.sessionDirFor(acct.ID)
	if err := config.EnsurePrivateDir(sessionDir); err != nil {
		return 1, fmt.Errorf("ensure session dir: %w", err)
	}

	// Hold a per-session lock so background refreshes will not consume this slot's refresh token.
	sessLock, err := lock.AcquireFile(ctx, p.sessionLockPath(acct.ID), p.lockTimeout)
	if err != nil {
		return 1, fmt.Errorf("acquire session lock for %s: %w", acct.ID, err)
	}
	defer func() { _ = sessLock.Unlock() }()

	snap, err := p.readSnapshot(acct.ID)
	if err != nil {
		return 1, fmt.Errorf("read snapshot for %s: %w", acct.ID, err)
	}
	beforeFP := snap.Fingerprint()

	cp := p.claudePaths()

	// Seed session .credentials.json preserving any session-local mcpOAuth (or mirroring live mcpOAuth).
	sessCredPath := filepath.Join(sessionDir, ".credentials.json")
	existingSessCred, sessCredExisted, err := readFileIfPresent(sessCredPath)
	if err != nil {
		return 1, fmt.Errorf("read session credentials: %w", err)
	}
	baseCredDoc := existingSessCred
	if !sessCredExisted {
		if liveCredBytes, ok, _ := readFileIfPresent(cp.CredentialsFile); ok {
			baseCredDoc = extractNonAuthCredentials(liveCredBytes)
		}
	}
	var desiredOAuth json.RawMessage
	if !snap.IsAPIKeyMode() {
		desiredOAuth = snap.ClaudeAiOAuth
	}
	mergedCred, err := mergeCredentialsPayload(baseCredDoc, desiredOAuth)
	if err != nil {
		return 1, fmt.Errorf("prepare session credentials: %w", err)
	}
	if err := p.writeFileAtomic(sessCredPath, mergedCred, 0o600); err != nil {
		return 1, fmt.Errorf("write session credentials: %w", err)
	}

	// On macOS, Claude Code keys Keychain storage by CLAUDE_CONFIG_DIR hash.
	// Seed the session-scoped Keychain item when available so isolated `claude`
	// picks up the session credentials immediately, and read it back on exit.
	sessPaths := ResolveClaudePaths(p.paths.Home, func(k string) (string, bool) {
		switch k {
		case "CLAUDE_CONFIG_DIR":
			return sessionDir, true
		case "CLAUDE_SECURESTORAGE_CONFIG_DIR":
			return "", false
		default:
			return p.envLookup(k)
		}
	})
	if p.keychain != nil && p.keychain.Available() {
		if snap.IsAPIKeyMode() {
			if isEmptyJSONObject(mergedCred) {
				_ = p.keychain.Delete(ctx, sessPaths.KeychainService, sessPaths.KeychainAccount)
			} else {
				_ = p.keychain.Write(ctx, sessPaths.KeychainService, sessPaths.KeychainAccount, mergedCred)
			}
		} else {
			_ = p.keychain.Write(ctx, sessPaths.KeychainService, sessPaths.KeychainAccount, mergedCred)
		}
	}

	// Seed session .claude.json with oauthAccount (or primaryApiKey for API-key accounts),
	// mirrored mcpServers, and optional approvedAccountMoves.
	sessCfgPath := filepath.Join(sessionDir, ".claude.json")
	existingSessCfg, _, err := readFileIfPresent(sessCfgPath)
	if err != nil {
		return 1, fmt.Errorf("read session config: %w", err)
	}
	var moveIdentities []accountMoveIdentity
	approveMoves := p.autoApproveMovesEnabled()
	if approveMoves {
		moveIdentities = p.collectAccountMoveIdentities(known, nil, snap)
	}
	var desiredAcct json.RawMessage
	primaryAPIKey := ""
	if snap.IsAPIKeyMode() {
		primaryAPIKey = strings.TrimSpace(snap.PrimaryAPIKey)
	} else {
		desiredAcct = snap.OAuthAccount
	}
	mergedCfg, err := buildSessionGlobalConfig(existingSessCfg, cp.GlobalConfig, desiredAcct, primaryAPIKey, moveIdentities, approveMoves)
	if err != nil {
		return 1, fmt.Errorf("prepare session config: %w", err)
	}
	if err := p.writeFileAtomic(sessCfgPath, mergedCfg, 0o600); err != nil {
		return 1, fmt.Errorf("write session config: %w", err)
	}

	// Sync symlinks for shared config entries (and history when shareHistory is true),
	// and write a session-local settings.json copy with any subhop-managed apiKeyHelper
	// stripped so isolated OAuth or API-key runs can never inherit or bill the host key.
	if err := syncSharedSessionLinks(cp.ConfigHome, sessionDir, shareHistory); err != nil {
		return 1, fmt.Errorf("sync shared session links: %w", err)
	}
	if err := syncSessionSettings(cp.SettingsFile, cp.APIKeyHelperScript, filepath.Join(sessionDir, "settings.json"), approveMoves); err != nil {
		return 1, fmt.Errorf("sync session settings: %w", err)
	}

	runEnv := buildIsolatedClaudeEnv(p.baseEnv(), sessionDir)
	if snap.IsAPIKeyMode() && primaryAPIKey != "" {
		runEnv = append(runEnv, "ANTHROPIC_API_KEY="+primaryAPIKey)
	}
	exitCode, runErr := p.execClaude(ctx, bin, args, runEnv)

	// On exit, safely capture rotated OAuth tokens back into the vault if owned and non-wiped.
	if !snap.IsAPIKeyMode() {
		_ = p.syncBackSessionCredentials(ctx, acct.ID, sessPaths, sessCredPath, sessCfgPath, beforeFP)
	}

	return exitCode, runErr
}

func (p *Provider) execClaude(ctx context.Context, bin string, args, env []string) (int, error) {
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

func (p *Provider) syncBackSessionCredentials(ctx context.Context, acctID string, sessPaths ClaudePaths, sessCredPath, sessCfgPath, beforeFP string) error {
	var credBytes []byte
	var existed bool
	var err error
	if p.keychain != nil && p.keychain.Available() {
		if kcBytes, kcFound, kcErr := p.keychain.Read(ctx, sessPaths.KeychainService, sessPaths.KeychainAccount); kcErr == nil && kcFound && len(bytes.TrimSpace(kcBytes)) > 0 {
			credBytes = kcBytes
			existed = true
		}
	}
	if !existed {
		credBytes, existed, err = readFileIfPresent(sessCredPath)
		if err != nil || !existed {
			return err
		}
	}
	oauth, rawOAuth, err := extractClaudeAiOAuth(credBytes)
	if err != nil || len(rawOAuth) == 0 || oauth.IsWiped() {
		return nil
	}
	newFP := CredentialFingerprint(oauth, rawOAuth)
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
	// Guard against foreign account login inside the session directory.
	if embSub := strings.TrimSpace(oauth.AccountUUID); embSub != "" && snap.Subject != "" && embSub != snap.Subject {
		_, _ = p.vault.SaveBackup("foreign", ProviderName, credBytes)
		return nil
	}

	snap.ClaudeAiOAuth = rawOAuth
	if cfgBytes, cfgExisted, cfgErr := readFileIfPresent(sessCfgPath); cfgErr == nil && cfgExisted {
		if _, rawAcct, acctErr := extractOAuthAccount(cfgBytes); acctErr == nil && len(rawAcct) > 0 {
			snap.OAuthAccount = rawAcct
		}
	}
	snap.Generation++
	snap.RecordSpentAncestor(beforeFP)
	snap.UpdatedAt = p.clock()

	if err := p.writeSnapshot(snap); err != nil {
		return err
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return err
	}
	if rec, ok := reg.FindAccount(ProviderName, acctID); ok {
		rec.Fingerprint = newFP
		rec.Generation = snap.Generation
		rec.LastUsedAt = p.clock()
		reg.UpsertAccount(rec)
		return p.vault.SaveRegistry(reg)
	}
	return nil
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

func stripEnvVar(base []string, key string) []string {
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if k == key {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func buildIsolatedClaudeEnv(base []string, configDir string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR", "ANTHROPIC_API_KEY":
			continue
		default:
			out = append(out, kv)
		}
	}
	out = append(out, "CLAUDE_CONFIG_DIR="+configDir)
	return out
}

func extractNonAuthCredentials(docBytes []byte) []byte {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(docBytes, &top); err != nil {
		return nil
	}
	delete(top, "claudeAiOauth")
	if len(top) == 0 {
		return nil
	}
	encoded, err := json.Marshal(top)
	if err != nil {
		return nil
	}
	return encoded
}

func buildSessionGlobalConfig(
	existingSessCfg []byte,
	liveGlobalCfgPath string,
	oauthAccount json.RawMessage,
	primaryAPIKey string,
	extraIdentities []accountMoveIdentity,
	approveMoves bool,
) ([]byte, error) {
	top := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(existingSessCfg)) > 0 {
		_ = json.Unmarshal(existingSessCfg, &top)
	}
	var identities []accountMoveIdentity
	if approveMoves {
		identities = append([]accountMoveIdentity(nil), extraIdentities...)
	}
	// Mirror mcpServers and (when enabled) collect account identities from live global config.
	if liveBytes, ok, err := readFileIfPresent(liveGlobalCfgPath); err == nil && ok {
		var liveTop map[string]json.RawMessage
		if json.Unmarshal(liveBytes, &liveTop) == nil {
			if mcp, hasMCP := liveTop["mcpServers"]; hasMCP && len(bytes.TrimSpace(mcp)) > 0 {
				top["mcpServers"] = mcp
			}
			if approveMoves {
				identities = append(identities, extractIdentitiesFromGlobalConfigMap(liveTop)...)
			}
		}
	}
	base, err := json.Marshal(top)
	if err != nil {
		return nil, err
	}
	if !approveMoves {
		return mergeGlobalConfigAuthPayload(base, oauthAccount, primaryAPIKey)
	}
	return mergeGlobalConfigAuthPayloadWithApprovedMoves(base, oauthAccount, primaryAPIKey, identities)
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

	// Remove previously managed symlinks that are no longer desired (e.g. shareHistory turned off).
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
				// Respect existing non-symlink file/dir created inside the session.
				continue
			}
		}
		if err := os.Symlink(src, dst); err != nil {
			// On Windows without symlink privileges, degrade gracefully rather than aborting.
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

// syncSessionSettings mirrors host settings.json into sessionDir as an isolated
// regular file with any subhop-managed apiKeyHelper stripped. When approveMoves
// is true, it also ensures Claude switch-dialog suppression env vars are set
// in the session-local settings.json (preserving explicit user overrides from
// host settings.json). This guarantees an isolated OAuth (or alternate API-key)
// session never inherits a host apiKeyHelper and never stalls on interactive
// switch/cost/feedback dialogs.
func syncSessionSettings(hostSettingsPath, hostHelperScriptPath, sessSettingsPath string, approveMoves bool) error {
	// Migrate any legacy symlink to host settings.json left by earlier versions.
	if info, err := os.Lstat(sessSettingsPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(sessSettingsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	raw, err := readSettingsFileFollowReadOnly(hostSettingsPath)
	hostMissing := false
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		hostMissing = true
	}

	if hostMissing {
		if !approveMoves {
			return nil
		}
		merged, changed, mergeErr := mergeSettingsSwitchDialogEnvPayload(nil)
		if mergeErr != nil || !changed {
			return mergeErr
		}
		return store.WriteFileAtomic(sessSettingsPath, merged, 0o600)
	}

	out := raw
	if cmd, hasKey, parseErr := extractSettingsAPIKeyHelper(raw); parseErr == nil && hasKey && isSubhopAPIKeyHelper(cmd, hostHelperScriptPath) {
		sanitized, _, mergeErr := mergeSettingsAPIKeyHelper(raw, "")
		if mergeErr != nil {
			return mergeErr
		}
		out = sanitized
	}
	if approveMoves {
		if merged, changed, mergeErr := mergeSettingsSwitchDialogEnvPayload(out); mergeErr == nil && changed {
			out = merged
		}
	}
	return store.WriteFileAtomic(sessSettingsPath, out, 0o600)
}
