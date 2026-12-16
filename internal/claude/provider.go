package claude

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	surfaceCreds              = "claude_creds"
	surfaceKeychain           = "claude_keychain"
	surfaceAPIKeyKeychain     = "claude_apikey_keychain"
	surfaceConfig             = "claude_config"
	surfaceSettings           = "claude_settings"
	surfaceAPIKeyHelperScript = "claude_apikey_helper_script"
	surfaceAPIKeyHelperKey    = "claude_apikey_helper_key"
)

// Provider implements provider.Provider for Claude Code.
type Provider struct {
	paths              config.Paths
	vault              *store.Vault
	settings           config.Settings
	usageCache         *provider.UsageCache
	keychain           Keychain
	httpClient         *http.Client
	claudeBin          string
	tokenURL           string
	usageURL           string
	profileURL         string
	messagesURL        string
	oauthClientID      string
	userAgent          string
	enableHeaderProbe  bool
	envLookup          func(string) (string, bool)
	envList            func() []string
	now                func() time.Time
	stdin              io.Reader
	stdout             io.Writer
	stderr             io.Writer
	lockTimeout        time.Duration
	apiKeyHelperSettle time.Duration
	writeFileAtomic    func(string, []byte, os.FileMode) error
	afterRefreshPOST   func() error
}

var (
	_ provider.Provider            = (*Provider)(nil)
	_ provider.AccountSyncProvider = (*Provider)(nil)
	_ provider.APIKeyAdder         = (*Provider)(nil)
)

// New creates a Claude Code Provider wired to paths, vault, and settings.
func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider {
	settings = settings.Normalize()
	return &Provider{
		paths:              paths,
		vault:              vault,
		settings:           settings,
		usageCache:         provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		keychain:           newPlatformKeychain(),
		httpClient:         &http.Client{Timeout: RefreshHTTPTimeout},
		claudeBin:          "claude",
		tokenURL:           DefaultTokenURL,
		usageURL:           DefaultUsageURL,
		profileURL:         DefaultProfileURL,
		messagesURL:        DefaultMessagesURL,
		oauthClientID:      DefaultOAuthClientID,
		userAgent:          DefaultClaudeUserAgent,
		envLookup:          os.LookupEnv,
		envList:            os.Environ,
		now:                time.Now,
		stdin:              os.Stdin,
		stdout:             os.Stdout,
		stderr:             os.Stderr,
		lockTimeout:        lock.DefaultLockTimeout,
		apiKeyHelperSettle: defaultAPIKeyHelperSettle,
		writeFileAtomic:    store.WriteFileAtomic,
	}
}

// Name returns the canonical provider name ("claude").
func (p *Provider) Name() string { return ProviderName }

// SetVersion configures an honest User-Agent header ("subhop/<version>") for
// all Claude OAuth and quota HTTP requests.
func (p *Provider) SetVersion(ver string) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ver), "v"))
	if v == "" {
		v = "dev"
	}
	p.userAgent = "subhop/" + v
}

// SetHTTPClient overrides the HTTP client used for Claude OAuth and usage APIs.
func (p *Provider) SetHTTPClient(client *http.Client) {
	if client != nil {
		p.httpClient = client
	}
}

// SetEndpoints overrides non-empty OAuth/usage/profile/messages endpoint URLs.
func (p *Provider) SetEndpoints(tokenURL, usageURL, profileURL, messagesURL string) {
	if tokenURL != "" {
		p.tokenURL = tokenURL
	}
	if usageURL != "" {
		p.usageURL = usageURL
	}
	if profileURL != "" {
		p.profileURL = profileURL
	}
	if messagesURL != "" {
		p.messagesURL = messagesURL
	}
}

// SetClock overrides the clock used by Provider and its UsageCache.
func (p *Provider) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	p.now = now
	if p.usageCache != nil {
		p.usageCache.SetClock(now)
	}
}

// SetKeychain overrides the platform keychain implementation.
func (p *Provider) SetKeychain(kc Keychain) { p.keychain = kc }

// SetWriteFileAtomic overrides atomic file writes for fault-injection testing.
func (p *Provider) SetWriteFileAtomic(fn func(string, []byte, os.FileMode) error) {
	if fn == nil {
		p.writeFileAtomic = store.WriteFileAtomic
		return
	}
	p.writeFileAtomic = fn
}

// SetAfterRefreshPOST installs an optional hook invoked immediately after a
// token refresh POST succeeds and before the rotated token is persisted.
func (p *Provider) SetAfterRefreshPOST(fn func() error) { p.afterRefreshPOST = fn }

// SetClaudeBin overrides the claude CLI binary path.
func (p *Provider) SetClaudeBin(bin string) { p.claudeBin = bin }

// SetAPIKeyHelperSettle overrides the settle duration waited after installing
// or updating settings.json's apiKeyHelper and before stripping live OAuth
// credentials (default 3s; pass 0 in tests).
func (p *Provider) SetAPIKeyHelperSettle(d time.Duration) {
	if d < 0 {
		d = 0
	}
	p.apiKeyHelperSettle = d
}

func (p *Provider) supportsAPIKeyHelper() bool {
	return runtime.GOOS != "windows"
}

// UsageCache returns the provider's UsageCache handle.
func (p *Provider) UsageCache() *provider.UsageCache { return p.usageCache }

func (p *Provider) userAgentHeader() string {
	if p != nil && strings.TrimSpace(p.userAgent) != "" {
		return p.userAgent
	}
	return DefaultClaudeUserAgent
}

// SupportsRun reports that Claude Code supports isolated parallel `subhop run` sessions.
func (p *Provider) SupportsRun() bool { return true }

func (p *Provider) clock() time.Time {
	if p != nil && p.now != nil {
		return p.now().UTC()
	}
	return time.Now().UTC()
}

func (p *Provider) baseEnv() []string {
	if p != nil && p.envList != nil {
		return p.envList()
	}
	return os.Environ()
}

func (p *Provider) claudePaths() ClaudePaths {
	return ResolveClaudePaths(p.paths.Home, p.envLookup)
}

func (p *Provider) useAPIKeyKeychain(cp ClaudePaths) bool {
	return p.keychain != nil && p.keychain.Available() && !cp.CustomConfigDir
}

// InspectLive reads the current live Claude Code credentials and matches them
// against known accounts. Returns strictly non-secret metadata.
func (p *Provider) InspectLive(ctx context.Context, accounts []store.AccountRecord) (provider.LiveIdentity, error) {
	cp := p.claudePaths()
	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return provider.LiveIdentity{}, err
	}
	if !live.Found {
		return provider.LiveIdentity{Found: false, Source: live.Source}, nil
	}

	authMethod := detectAuthMethod(live.OAuth)
	email := live.EffectiveEmail()
	subject := live.EffectiveSubject()
	orgID := live.EffectiveOrgID()
	if live.IsAPIKeyMode() {
		authMethod = AuthMethodAPIKey
		subject = ""
		orgID = ""
		email = DefaultAPIKeyEmail(live.Fingerprint)
	}

	id := provider.LiveIdentity{
		Found:            true,
		Source:           live.Source,
		Email:            email,
		Subject:          subject,
		OrgID:            orgID,
		AuthMethod:       authMethod,
		Fingerprint:      live.Fingerprint,
		Wiped:            live.IsWiped(),
		KeyringFileDrift: live.KeyringFileDrift || live.HelperDrift,
	}
	// If live OAuth coexists with a subhop-owned apiKeyHelper, Claude Code gives
	// the helper precedence over OAuth, so do not claim a clean OAuth match.
	oauthShadowedByHelper := !live.IsAPIKeyMode() && live.HelperState.OwnedBySubhop
	if !live.Corrupt && !live.IsWiped() && !oauthShadowedByHelper {
		id.MatchedID = matchAccountID(live, accounts)
	}
	return id, nil
}

// CaptureLive adopts the currently active Claude Code session into the vault.
func (p *Provider) CaptureLive(ctx context.Context, alias string) (store.AccountRecord, error) {
	cp := p.claudePaths()

	// Pre-lock best-effort profile lookup if identity metadata is absent (never hold locks across HTTP).
	var preProof *ProfileProof
	if preLive, err := p.readLiveCredentials(ctx, cp); err == nil && preLive.Found && !preLive.Corrupt && !preLive.IsWiped() && !preLive.IsAPIKeyMode() {
		if (preLive.EffectiveEmail() == "" || preLive.EffectiveSubject() == "") && preLive.OAuth.AccessToken != "" {
			if proof, profErr := p.FetchProfile(ctx, preLive.OAuth.AccessToken, preLive.RawCredHash); profErr == nil {
				preProof = proof
			}
		}
	}

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	triad, err := lock.AcquireClaudeTriad(ctx, cp.ConfigHome, cp.GlobalConfig, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire claude locks: %w", err)
	}
	defer func() { _ = triad.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if !live.Found {
		return store.AccountRecord{}, errors.New("no live Claude Code credentials found")
	}
	if live.Corrupt {
		return store.AccountRecord{}, errors.New("live Claude Code credentials file is corrupt")
	}
	if live.IsWiped() {
		return store.AccountRecord{}, errors.New("live Claude Code credentials are wiped (empty tokens); log in first")
	}

	if live.IsAPIKeyMode() {
		rec, reg, err := p.saveAPIKeyAccountLocked(live.APIKey, alias, true)
		if err != nil {
			return store.AccountRecord{}, redactSecrets(err, collectLiveSecrets(live)...)
		}
		if !isLockLost(triad) {
			_ = p.syncApprovedAccountMovesLocked(cp, reg.AccountsForProvider(ProviderName), live, func() bool { return isLockLost(triad) })
		}
		return rec, nil
	}

	email := live.EffectiveEmail()
	subject := live.EffectiveSubject()
	orgID := live.EffectiveOrgID()
	orgName := strings.TrimSpace(live.Account.OrganizationName)

	// Only accept pre-lock profile proof if live bytes did not change before lock acquisition.
	if preProof != nil && preProof.RawCredHash == live.RawCredHash {
		if subject == "" {
			subject = preProof.AccountUUID
		}
		if orgID == "" {
			orgID = preProof.OrganizationUUID
		}
		if email == "" {
			email = preProof.Email
		}
	}

	rec, reg, err := p.saveCapturedAccountLocked(captureInput{
		Alias:     alias,
		Email:     email,
		Subject:   subject,
		OrgID:     orgID,
		OrgName:   orgName,
		OAuth:     live.OAuth,
		RawOAuth:  live.RawOAuth,
		Account:   live.Account,
		RawAcct:   live.RawAccount,
		SetActive: true,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, collectOAuthSecrets(live.OAuth)...)
	}
	if !isLockLost(triad) {
		_ = p.syncApprovedAccountMovesLocked(cp, reg.AccountsForProvider(ProviderName), live, func() bool { return isLockLost(triad) })
	}
	return rec, nil
}

// AddAPIKey validates and stores a managed Anthropic API key in the encrypted vault
// without activating it or mutating live Claude Code credentials.
func (p *Provider) AddAPIKey(ctx context.Context, apiKey, alias string) (store.AccountRecord, error) {
	key, err := ValidateAPIKey(apiKey)
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, apiKey)
	}
	alias = strings.TrimSpace(alias)
	if alias == "-" {
		return store.AccountRecord{}, errors.New("alias '-' is reserved for switching to previous account")
	}
	if alias != "" {
		if err := p.vault.ValidateID(alias); err != nil {
			return store.AccountRecord{}, fmt.Errorf("invalid alias %q (use letters, digits, '-' or '_')", alias)
		}
	}

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	rec, reg, err := p.saveAPIKeyAccountLocked(key, alias, false)
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, key)
	}
	_ = p.syncApprovedAccountMovesWithToolLock(ctx, reg.AccountsForProvider(ProviderName))
	return rec, nil
}

func (p *Provider) saveAPIKeyAccountLocked(apiKey, alias string, setActive bool) (store.AccountRecord, *store.Registry, error) {
	key, err := ValidateAPIKey(apiKey)
	if err != nil {
		return store.AccountRecord{}, nil, err
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, nil, err
	}
	now := p.clock()
	fp := APIKeyFingerprint(key)
	acctID := DeriveAPIKeyAccountID(fp)
	email := DefaultAPIKeyEmail(fp)

	alias = strings.TrimSpace(alias)
	if alias == "-" {
		return store.AccountRecord{}, nil, errors.New("alias '-' is reserved for switching to previous account")
	}
	if alias != "" {
		if err := p.vault.ValidateID(alias); err != nil {
			return store.AccountRecord{}, nil, fmt.Errorf("invalid alias %q (use letters, digits, '-' or '_')", alias)
		}
	}

	var existing store.AccountRecord
	found := false
	for _, a := range reg.AccountsForProvider(ProviderName) {
		if a.Fingerprint == fp {
			existing = a
			acctID = a.ID
			found = true
			break
		}
	}
	// Guard against 32-bit ID prefix collisions with a distinct API key.
	if !found {
		for _, prefixLen := range []int{8, 12, 16, 24, 32, len(fp)} {
			if prefixLen > len(fp) {
				prefixLen = len(fp)
			}
			candidateID := "claude-apikey-" + fp[:prefixLen]
			other, taken := reg.FindAccount(ProviderName, candidateID)
			if !taken || other.Fingerprint == fp {
				acctID = candidateID
				break
			}
		}
	}

	if alias != "" {
		for _, other := range reg.AccountsForProvider(ProviderName) {
			if other.ID != acctID && strings.EqualFold(other.Alias, alias) {
				return store.AccountRecord{}, nil, fmt.Errorf("alias %q is already assigned to %s/%s", alias, other.Provider, other.ID)
			}
		}
	}

	var prevSnap *Snapshot
	if found {
		if s, readErr := p.readSnapshot(acctID); readErr == nil {
			prevSnap = s
		}
	}

	snap := &Snapshot{
		SchemaVersion: currentSnapshotSchema,
		AccountID:     acctID,
		Email:         email,
		Plan:          PlanAPIKey,
		AuthMethod:    AuthMethodAPIKey,
		Generation:    1,
		PrimaryAPIKey: key,
		CapturedAt:    now,
		UpdatedAt:     now,
	}
	if prevSnap != nil {
		if !prevSnap.CapturedAt.IsZero() {
			snap.CapturedAt = prevSnap.CapturedAt
		}
		if prevSnap.Generation > 0 {
			snap.Generation = prevSnap.Generation
		}
	}

	if err := p.writeSnapshot(snap); err != nil {
		return store.AccountRecord{}, nil, err
	}

	rec := store.AccountRecord{
		ID:          acctID,
		Provider:    ProviderName,
		Email:       snap.Email,
		Alias:       alias,
		AuthMethod:  AuthMethodAPIKey,
		Plan:        PlanAPIKey,
		Fingerprint: fp,
		Generation:  snap.Generation,
		AddedAt:     now,
		LastUsedAt:  now,
	}
	if found {
		if rec.Alias == "" {
			rec.Alias = existing.Alias
		}
		rec.Priority = existing.Priority
		rec.Disabled = existing.Disabled
		if !existing.AddedAt.IsZero() {
			rec.AddedAt = existing.AddedAt
		}
	}
	reg.UpsertAccount(rec)
	if setActive {
		reg.SetActive(ProviderName, rec.ID)
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		return store.AccountRecord{}, nil, err
	}
	return rec, reg, nil
}

type captureInput struct {
	Alias     string
	Email     string
	Subject   string
	OrgID     string
	OrgName   string
	OAuth     OAuthCredential
	RawOAuth  json.RawMessage
	Account   OAuthAccount
	RawAcct   json.RawMessage
	SetActive bool
}

func (p *Provider) saveCapturedAccount(ctx context.Context, in captureInput) (store.AccountRecord, error) {
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()
	rec, reg, err := p.saveCapturedAccountLocked(in)
	if err != nil {
		return store.AccountRecord{}, err
	}
	_ = p.syncApprovedAccountMovesWithToolLock(ctx, reg.AccountsForProvider(ProviderName))
	return rec, nil
}

func (p *Provider) saveCapturedAccountLocked(in captureInput) (store.AccountRecord, *store.Registry, error) {
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, nil, err
	}
	now := p.clock()
	fp := CredentialFingerprint(in.OAuth, in.RawOAuth)

	// Reuse existing account ID when matching Subject+OrgID, Email, or Fingerprint.
	existing, found := findExistingAccount(reg.AccountsForProvider(ProviderName), in.Subject, in.OrgID, in.Email, fp)
	acctID := DeriveAccountID(in.Subject, in.OrgID, in.Email)
	var prevSnap *Snapshot
	if found {
		acctID = existing.ID
		if s, readErr := p.readSnapshot(acctID); readErr == nil {
			prevSnap = s
		}
	}

	snap := &Snapshot{
		SchemaVersion: currentSnapshotSchema,
		AccountID:     acctID,
		Email:         in.Email,
		Subject:       in.Subject,
		OrgID:         in.OrgID,
		OrgName:       in.OrgName,
		Plan:          EffectivePlan(in.OAuth, in.Account),
		AuthMethod:    detectAuthMethod(in.OAuth),
		Generation:    1,
		ClaudeAiOAuth: in.RawOAuth,
		OAuthAccount:  in.RawAcct,
		CapturedAt:    now,
		UpdatedAt:     now,
	}
	if prevSnap != nil {
		snap.CapturedAt = prevSnap.CapturedAt
		snap.LineageHashes = append([]string(nil), prevSnap.LineageHashes...)
		snap.SpentAncestorHashes = append([]string(nil), prevSnap.SpentAncestorHashes...)
		prevFP := prevSnap.Fingerprint()
		if prevFP != "" && prevFP != fp {
			snap.RecordSpentAncestor(prevFP)
			snap.Generation = prevSnap.Generation + 1
		} else if prevSnap.Generation > 0 {
			snap.Generation = prevSnap.Generation
		}
		if len(bytes.TrimSpace(snap.OAuthAccount)) == 0 && len(bytes.TrimSpace(prevSnap.OAuthAccount)) > 0 {
			snap.OAuthAccount = prevSnap.OAuthAccount
		}
		if snap.Email == "" {
			snap.Email = prevSnap.Email
		}
		if snap.Subject == "" {
			snap.Subject = prevSnap.Subject
		}
		if snap.OrgID == "" {
			snap.OrgID = prevSnap.OrgID
		}
		if snap.OrgName == "" {
			snap.OrgName = prevSnap.OrgName
		}
	}

	if err := p.writeSnapshot(snap); err != nil {
		return store.AccountRecord{}, nil, err
	}

	rec := store.AccountRecord{
		ID:          acctID,
		Provider:    ProviderName,
		Email:       snap.Email,
		Alias:       strings.TrimSpace(in.Alias),
		Subject:     snap.Subject,
		OrgID:       snap.OrgID,
		OrgName:     snap.OrgName,
		AuthMethod:  snap.AuthMethod,
		Plan:        snap.Plan,
		Fingerprint: fp,
		Generation:  snap.Generation,
		AddedAt:     now,
		LastUsedAt:  now,
	}
	if found {
		if rec.Alias == "" {
			rec.Alias = existing.Alias
		}
		rec.Priority = existing.Priority
		rec.Disabled = existing.Disabled
		if !existing.AddedAt.IsZero() {
			rec.AddedAt = existing.AddedAt
		}
	}
	reg.UpsertAccount(rec)
	if in.SetActive {
		reg.SetActive(ProviderName, rec.ID)
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		return store.AccountRecord{}, nil, err
	}
	return rec, reg, nil
}

// Switch atomically switches Claude Code's active credentials and oauthAccount
// metadata to targetID, cooperating with Claude's native proper-lockfile triad,
// protecting outgoing slots from wiped/foreign tokens, preserving mcpOAuth and
// all non-oauthAccount global config keys, and rolling back on partial failure.
func (p *Provider) Switch(ctx context.Context, targetID string, opts provider.SwitchOptions) (provider.SwitchResult, error) {
	if err := p.vault.ValidateID(targetID); err != nil {
		return provider.SwitchResult{}, err
	}
	cp := p.claudePaths()

	// Pre-lock best-effort /api/oauth/profile proof bound to exact live credential bytes.
	// Never called while holding any lock.
	var preLockProof *ProfileProof
	if !opts.DryRun {
		if preLive, err := p.readLiveCredentials(ctx, cp); err == nil && preLive.Found && !preLive.Corrupt && !preLive.IsWiped() && !preLive.IsAPIKeyMode() {
			if preLive.OAuth.AccountUUID == "" && preLive.OAuth.AccessToken != "" {
				if proof, profErr := p.FetchProfile(ctx, preLive.OAuth.AccessToken, preLive.RawCredHash); profErr == nil {
					preLockProof = proof
				}
			}
		}
	}

	// Strict lock order: ToolLock -> Claude proper-lockfile triad.
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	// Recover any pending journal for Claude from a prior crashed switch before mutating.
	pending, otherPending, jErr := p.pendingClaudeJournal()
	if jErr != nil {
		return provider.SwitchResult{}, fmt.Errorf("read pending journal before switch: %w", jErr)
	}
	if otherPending != nil {
		return provider.SwitchResult{}, fmt.Errorf("cannot switch claude while %q has an unrecovered switch journal; run `subhop rebuild --recover-journal` first", otherPending.Provider)
	}
	if pending != nil {
		if recErr := p.recoverJournalWithToolLock(ctx, *pending); recErr != nil {
			return provider.SwitchResult{}, fmt.Errorf("recover pending journal before switch: %w", recErr)
		}
	}

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return provider.SwitchResult{}, err
	}
	targetRec, ok := reg.FindAccount(ProviderName, targetID)
	if !ok {
		return provider.SwitchResult{}, fmt.Errorf("claude account %q not found", targetID)
	}
	if opts.ExpectVaultActiveID != "" && strings.TrimSpace(reg.Providers[ProviderName].ActiveID) != opts.ExpectVaultActiveID {
		return provider.SwitchResult{
			Provider: ProviderName,
			Switched: false,
			ToID:     targetRec.ID,
			ToDesc:   accountDesc(targetRec),
		}, nil
	}
	if targetRec.Quarantined && !opts.Force {
		// Self-heal false quarantine if live credentials currently hold a newer
		// verified non-spent token belonging to targetID.
		if p.reconcileLiveForAccountWithToolLock(ctx, cp, reg, &targetRec, preLockProof) {
			_ = p.vault.SaveRegistry(reg)
		}
	}
	if targetRec.Quarantined && !opts.Force {
		return provider.SwitchResult{}, fmt.Errorf("claude account %q is quarantined (%s); re-login or pass --force", targetID, targetRec.QuarantineMsg)
	}

	// Block activating a slot while a refresh intent is pending so we never
	// install an in-flight or uncertainly spent single-use refresh token.
	intent, intentErr := p.vault.ReadRefreshIntent(ProviderName, targetID)
	if intentErr != nil {
		return provider.SwitchResult{}, fmt.Errorf("read refresh intent for %s: %w", targetID, intentErr)
	}
	if intent != nil {
		return provider.SwitchResult{}, fmt.Errorf("cannot activate claude account %q while a refresh intent is pending (started %s); wait for refresh completion or re-login", targetID, intent.StartedAt.Format(time.RFC3339))
	}

	targetSnap, err := p.readSnapshot(targetID)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("read target snapshot %s: %w", targetID, err)
	}
	var targetFP string
	var secrets []string
	if targetSnap.IsAPIKeyMode() {
		if _, kerr := ValidateAPIKey(targetSnap.PrimaryAPIKey); kerr != nil {
			return provider.SwitchResult{}, fmt.Errorf("invalid target API-key snapshot %s: %w", targetID, kerr)
		}
		targetFP = targetSnap.Fingerprint()
		secrets = collectSnapshotSecrets(targetSnap)
	} else {
		targetOAuth, err := targetSnap.ParseOAuth()
		if err != nil {
			return provider.SwitchResult{}, fmt.Errorf("invalid target snapshot %s: %w", targetID, err)
		}
		targetFP = CredentialFingerprint(targetOAuth, targetSnap.ClaudeAiOAuth)
		secrets = collectOAuthSecrets(targetOAuth)
	}

	// Acquire Claude native lock triad inside ToolLock.
	triad, err := lock.AcquireClaudeTriad(ctx, cp.ConfigHome, cp.GlobalConfig, p.lockTimeout)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire claude lock triad: %w", err)
	}
	defer func() { _ = triad.Unlock() }()

	if isLockLost(triad) {
		return provider.SwitchResult{}, lock.ErrLockLost
	}

	// Re-read authoritative live credentials inside the lock triad.
	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return provider.SwitchResult{}, redactSecrets(err, secrets...)
	}
	secrets = append(secrets, collectLiveSecrets(live)...)

	allClaude := reg.AccountsForProvider(ProviderName)

	// Identify current active / outgoing account.
	var outgoingRec *store.AccountRecord
	var outgoingSnap *Snapshot
	matchedLiveID := ""
	if live.Found && !live.Corrupt && !live.IsWiped() {
		matchedLiveID = matchAccountID(live, allClaude)
	}
	if opts.ExpectLiveID != "" {
		if !live.Found || live.Corrupt || live.IsWiped() || matchedLiveID != opts.ExpectLiveID {
			return provider.SwitchResult{
				Provider: ProviderName,
				Switched: false,
				FromID:   matchedLiveID,
				ToID:     targetRec.ID,
				ToDesc:   accountDesc(targetRec),
			}, nil
		}
	}
	hintActiveID := reg.Providers[ProviderName].ActiveID
	switch {
	case matchedLiveID != "":
		if rec, found := reg.FindAccount(ProviderName, matchedLiveID); found {
			r := rec
			outgoingRec = &r
		}
	case hintActiveID != "":
		if rec, found := reg.FindAccount(ProviderName, hintActiveID); found {
			r := rec
			outgoingRec = &r
		}
	}
	if outgoingRec != nil {
		if s, sErr := p.readSnapshot(outgoingRec.ID); sErr == nil {
			outgoingSnap = s
		}
	}

	res := provider.SwitchResult{
		Provider: ProviderName,
		ToID:     targetRec.ID,
		ToDesc:   accountDesc(targetRec),
	}
	if targetRec.Disabled && opts.SkipDisabled {
		return provider.SwitchResult{}, fmt.Errorf("claude account %q is disabled", targetID)
	}
	if targetRec.Disabled {
		res.Warnings = append(res.Warnings, fmt.Sprintf("claude account %q is disabled (skipped by best/rotate; run 'subhop enable claude %s' to re-enable)", targetID, targetID))
	}
	if outgoingRec != nil {
		res.FromID = outgoingRec.ID
		res.FromDesc = accountDesc(*outgoingRec)
	}

	// Inspect settings.json apiKeyHelper state (used to hot-swap running Claude Code
	// sessions onto and off managed API keys without a restart).
	helperState := live.HelperState
	if p.supportsAPIKeyHelper() && !helperState.Existed && !helperState.Symlink && !helperState.Corrupt {
		helperState = readAPIKeyHelperState(cp.SettingsFile, cp.APIKeyHelperScript)
	}
	var scriptBytes, keyFileBytes []byte
	var scriptExisted, keyFileExisted bool
	if p.supportsAPIKeyHelper() {
		if err := store.CheckRegularOrAbsent(cp.APIKeyHelperScript); err != nil {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("unsafe apiKeyHelper script path: %w", err), secrets...)
		}
		if err := store.CheckRegularOrAbsent(cp.APIKeyHelperKeyFile); err != nil {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("unsafe apiKeyHelper key path: %w", err), secrets...)
		}
		var rErr error
		scriptBytes, scriptExisted, rErr = readFileIfPresent(cp.APIKeyHelperScript)
		if rErr != nil {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("read apiKeyHelper script: %w", rErr), secrets...)
		}
		keyFileBytes, keyFileExisted, rErr = readFileIfPresent(cp.APIKeyHelperKeyFile)
		if rErr != nil {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("read apiKeyHelper key file: %w", rErr), secrets...)
		}
	}

	// Benign idempotent no-op when target is already live, clean, without drift,
	// and both credentials and global config metadata match (unless --force).
	writeAPIKeyKeychain := p.useAPIKeyKeychain(cp)
	desiredHelperCmd := ""
	if targetSnap.IsAPIKeyMode() && p.supportsAPIKeyHelper() {
		desiredHelperCmd = apiKeyHelperCommand(cp.APIKeyHelperScript, targetFP)
	}
	settingsSafeToEdit := !helperState.Corrupt && !helperState.Symlink
	canManageHelper := p.supportsAPIKeyHelper() && settingsSafeToEdit && !helperState.Foreign
	installHelper := targetSnap.IsAPIKeyMode() && canManageHelper
	removeHelper := !targetSnap.IsAPIKeyMode() && p.supportsAPIKeyHelper() && settingsSafeToEdit && helperState.OwnedBySubhop
	// Never delete helper files when settings.json is corrupt or symlinked and
	// might still reference subhop's script (Claude Code follows symlinks).
	cleanHelperFiles := !targetSnap.IsAPIKeyMode() && p.supportsAPIKeyHelper() && settingsSafeToEdit &&
		(removeHelper || (!helperState.OwnedBySubhop && (scriptExisted || keyFileExisted)))

	if !opts.Force && live.Found && !live.Corrupt && !live.IsWiped() && !live.KeyringFileDrift && !live.HelperDrift {
		if targetSnap.IsAPIKeyMode() {
			apiKeySurfaceClean := (writeAPIKeyKeychain && live.APIKeyKeychainFound && !live.APIKeyConfigExisted) ||
				(!writeAPIKeyKeychain && live.APIKeyConfigExisted)
			helperArtifactsOK := true
			if installHelper {
				helperArtifactsOK, _ = helperArtifactsMatch(cp, writeAPIKeyKeychain, strings.TrimSpace(targetSnap.PrimaryAPIKey))
			}
			helperMatches := !installHelper || (helperState.OwnedBySubhop &&
				helperState.CurrentCmd == desiredHelperCmd &&
				helperArtifactsOK)
			if live.IsAPIKeyMode() && live.Fingerprint == targetFP &&
				len(bytes.TrimSpace(live.RawOAuth)) == 0 && len(bytes.TrimSpace(live.RawAccount)) == 0 &&
				apiKeySurfaceClean && helperMatches {
				if !opts.DryRun {
					if reg.Providers[ProviderName].ActiveID != targetID {
						reg.SetActive(ProviderName, targetID)
						_ = p.vault.SaveRegistry(reg)
					}
					if !isLockLost(triad) {
						if serr := p.syncApprovedAccountMovesLocked(cp, allClaude, live, func() bool { return isLockLost(triad) }, targetSnap); serr != nil {
							res.Warnings = append(res.Warnings, fmt.Sprintf("sync claude account-move settings: %v", redactSecrets(serr, secrets...)))
						}
					}
				}
				res.Switched = false
				return res, nil
			}
		} else {
			metadataMatches := oauthAccountsMatch(live.Account, live.RawAccount, targetSnap)
			noStaleAPIKey := !live.IsAPIKeyMode() && !live.APIKeyConfigExisted && !live.APIKeyKeychainFound && !helperState.OwnedBySubhop && !cleanHelperFiles
			if noStaleAPIKey && live.Fingerprint == targetFP && metadataMatches {
				if !opts.DryRun {
					if reg.Providers[ProviderName].ActiveID != targetID {
						reg.SetActive(ProviderName, targetID)
						_ = p.vault.SaveRegistry(reg)
					}
					if !isLockLost(triad) {
						if serr := p.syncApprovedAccountMovesLocked(cp, allClaude, live, func() bool { return isLockLost(triad) }, targetSnap); serr != nil {
							res.Warnings = append(res.Warnings, fmt.Sprintf("sync claude approvedAccountMoves: %v", redactSecrets(serr, secrets...)))
						}
					}
				}
				res.Switched = false
				return res, nil
			}
			// If live holds a proven rotated OAuth token for the target itself, capture it
			// rather than overwriting live with an older vault token.
			if !live.IsAPIKeyMode() {
				targetClass := ClassifyOutgoing(live, &targetRec, targetSnap, allClaude, preLockProof)
				if targetClass.SafeToCapture() {
					if !opts.DryRun {
						oldFP := targetSnap.Fingerprint()
						targetSnap.ClaudeAiOAuth = live.RawOAuth
						if len(bytes.TrimSpace(live.RawAccount)) > 0 && metadataMatches {
							targetSnap.OAuthAccount = live.RawAccount
						}
						targetSnap.Generation++
						targetSnap.RecordSpentAncestor(oldFP)
						targetSnap.UpdatedAt = p.clock()
						if err := p.writeSnapshot(targetSnap); err != nil {
							return provider.SwitchResult{}, redactSecrets(fmt.Errorf("capture rotated target credentials: %w", err), secrets...)
						}
						targetRec.Fingerprint = live.Fingerprint
						targetRec.Generation = targetSnap.Generation
						reg.UpsertAccount(targetRec)
						if metadataMatches && noStaleAPIKey {
							reg.SetActive(ProviderName, targetID)
							_ = p.vault.SaveRegistry(reg)
							if !isLockLost(triad) {
								if serr := p.syncApprovedAccountMovesLocked(cp, reg.AccountsForProvider(ProviderName), live, func() bool { return isLockLost(triad) }, targetSnap); serr != nil {
									res.Warnings = append(res.Warnings, fmt.Sprintf("sync claude approvedAccountMoves: %v", redactSecrets(serr, secrets...)))
								}
							}
						}
					}
					if metadataMatches && noStaleAPIKey {
						res.Switched = false
						return res, nil
					}
				}
			}
		}
	}

	if targetSnap.IsAPIKeyMode() && p.supportsAPIKeyHelper() {
		if helperState.Foreign {
			res.Warnings = append(res.Warnings, "claude settings.json already defines a custom apiKeyHelper; preserved it; running Claude Code sessions may require a restart to pick up the switched API key")
		} else if helperState.Symlink {
			res.Warnings = append(res.Warnings, "claude settings.json is a symlink; preserved it untouched; running Claude Code sessions may require a restart to pick up the switched API key")
		} else if helperState.Corrupt {
			res.Warnings = append(res.Warnings, "claude settings.json could not be parsed; preserved it untouched; running Claude Code sessions may require a restart to pick up the switched API key")
		}
	} else if !targetSnap.IsAPIKeyMode() && p.supportsAPIKeyHelper() && !settingsSafeToEdit && (scriptExisted || keyFileExisted) {
		if helperState.Symlink {
			res.Warnings = append(res.Warnings, "claude settings.json is a symlink; preserved apiKeyHelper files untouched to avoid breaking references in settings.json")
		} else if helperState.Corrupt {
			res.Warnings = append(res.Warnings, "claude settings.json could not be parsed; preserved apiKeyHelper files untouched to avoid breaking references in settings.json")
		}
	}

	if opts.DryRun {
		res.Switched = true
		return res, nil
	}

	// Classify outgoing live credentials to decide whether to capture rotated tokens
	// or protect the outgoing slot against wiped / foreign credentials.
	classification := ClassifyOutgoing(live, outgoingRec, outgoingSnap, allClaude, preLockProof)
	var outgoingGen int64
	if outgoingSnap != nil {
		outgoingGen = outgoingSnap.Generation
	} else if outgoingRec != nil {
		outgoingGen = outgoingRec.Generation
	}

	switch classification.Class {
	case ClassOwnBytes, ClassOwnFamily, ClassOwnRotated:
		if !live.IsAPIKeyMode() && outgoingRec != nil && outgoingSnap != nil && !outgoingSnap.IsAPIKeyMode() && live.Fingerprint != "" && live.Fingerprint != outgoingSnap.Fingerprint() {
			oldFP := outgoingSnap.Fingerprint()
			outgoingSnap.ClaudeAiOAuth = live.RawOAuth
			if len(bytes.TrimSpace(live.RawAccount)) > 0 {
				outgoingSnap.OAuthAccount = live.RawAccount
			}
			outgoingSnap.Generation++
			outgoingSnap.RecordSpentAncestor(oldFP)
			outgoingSnap.UpdatedAt = p.clock()
			if err := p.writeSnapshot(outgoingSnap); err != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("capture rotated outgoing credentials: %w", err), secrets...)
			}
			outgoingRec.Fingerprint = live.Fingerprint
			outgoingRec.Generation = outgoingSnap.Generation
			reg.UpsertAccount(*outgoingRec)
			outgoingGen = outgoingSnap.Generation
		}
	case ClassWiped:
		res.Warnings = append(res.Warnings, "live credentials appear wiped (empty tokens); preserved outgoing vault snapshot")
	case ClassCorrupt:
		if len(live.RawCredBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawCredBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("corrupt live credentials quarantined to %s", bakPath))
			}
		}
		if !opts.Force {
			return provider.SwitchResult{}, errors.New("live credentials file is corrupt; quarantined backup saved, re-run with --force to overwrite")
		}
	case ClassStaleAncestor:
		if len(live.RawCredBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawCredBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("live credentials match a known spent ancestor token; quarantined to %s and preserved newer vault successor", bakPath))
			}
		} else {
			res.Warnings = append(res.Warnings, "live credentials match a known spent ancestor token; preserved newer vault successor")
		}
	case ClassForeign, ClassUnverified:
		foreignBytes := live.RawCredBytes
		if len(foreignBytes) == 0 && live.IsAPIKeyMode() {
			foreignBytes = []byte(live.APIKey)
		}
		if len(foreignBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, foreignBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("unowned/foreign live credentials quarantined to %s; outgoing vault snapshot preserved", bakPath))
			}
		}
	}

	// Prepare pre-write backups and durable rollback journal BEFORE first live write.
	entry := store.JournalEntry{
		Provider:   ProviderName,
		StartedAt:  p.clock(),
		TargetID:   targetRec.ID,
		BackupGen:  outgoingGen,
		JournalGen: outgoingGen,
		Phase:      "prepared",
	}
	if outgoingRec != nil {
		entry.OutgoingID = outgoingRec.ID
	}

	writeKeychain := p.keychain != nil && p.keychain.Available()
	// Always write .credentials.json on non-Keychain platforms, or on macOS if it
	// already exists so a stale fallback file can never shadow Keychain.
	// When switching to an API-key target, only touch .credentials.json if it exists.
	writeCredFile := (!writeKeychain && !targetSnap.IsAPIKeyMode()) || live.FileExisted
	touchOAuthKeychain := writeKeychain && (!targetSnap.IsAPIKeyMode() || live.KeychainExisted)
	touchAPIKeyKeychain := writeAPIKeyKeychain && (targetSnap.IsAPIKeyMode() || live.APIKeyKeychainFound)

	if writeCredFile {
		expectedCredFP := targetFP
		if targetSnap.IsAPIKeyMode() {
			expectedCredFP = ""
		}
		sj := store.SurfaceJournal{
			Surface:                  surfaceCreds,
			Path:                     cp.CredentialsFile,
			Existed:                  live.FileExisted,
			BeforeFingerprint:        live.Fingerprint,
			ExpectedAfterFingerprint: expectedCredFP,
		}
		if live.FileExisted {
			bak, bErr := p.vault.SaveBackup("journal", ProviderName, live.RawFileBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live credentials file: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}

	if touchOAuthKeychain {
		expectedKCFP := targetFP
		if targetSnap.IsAPIKeyMode() {
			expectedKCFP = ""
		}
		sj := store.SurfaceJournal{
			Surface:                  surfaceKeychain,
			Path:                     cp.KeychainService,
			Existed:                  live.KeychainExisted,
			BeforeFingerprint:        live.Fingerprint,
			ExpectedAfterFingerprint: expectedKCFP,
		}
		if live.KeychainExisted {
			bak, bErr := p.vault.SaveBackup("journal", ProviderName, live.RawKeychainBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live keychain credentials: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}

	if touchAPIKeyKeychain {
		expectedAPIKCFP := ""
		if targetSnap.IsAPIKeyMode() {
			expectedAPIKCFP = targetFP
		}
		sj := store.SurfaceJournal{
			Surface:                  surfaceAPIKeyKeychain,
			Path:                     cp.APIKeyKeychainService,
			Existed:                  live.APIKeyKeychainFound,
			BeforeFingerprint:        live.Fingerprint,
			ExpectedAfterFingerprint: expectedAPIKCFP,
		}
		if live.APIKeyKeychainFound {
			bak, bErr := p.vault.SaveBackup("journal", ProviderName, live.RawAPIKeyKeychain)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live API-key keychain item: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}

	cfgSurface := store.SurfaceJournal{
		Surface: surfaceConfig,
		Path:    cp.GlobalConfig,
		Existed: live.ConfigExisted,
	}
	if targetSnap.IsAPIKeyMode() && !writeAPIKeyKeychain {
		cfgSurface.ExpectedAfterFingerprint = targetFP
	}
	if live.ConfigExisted {
		bak, bErr := p.vault.SaveBackup("journal", ProviderName, live.RawConfigBytes)
		if bErr != nil {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live global config: %w", bErr), secrets...)
		}
		cfgSurface.BackupPath = bak
	}
	entry.Surfaces = append(entry.Surfaces, cfgSurface)

	if installHelper || removeHelper {
		sj := store.SurfaceJournal{
			Surface: surfaceSettings,
			Path:    cp.SettingsFile,
			Existed: helperState.Existed,
		}
		if helperState.Existed {
			bak, bErr := p.vault.SaveBackup("journal", ProviderName, helperState.RawBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live claude settings: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}
	if installHelper || cleanHelperFiles {
		scriptSJ := store.SurfaceJournal{
			Surface: surfaceAPIKeyHelperScript,
			Path:    cp.APIKeyHelperScript,
			Existed: scriptExisted,
		}
		if scriptExisted {
			bak, bErr := p.vault.SaveBackup("journal", ProviderName, scriptBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live apiKeyHelper script: %w", bErr), secrets...)
			}
			scriptSJ.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, scriptSJ)

		if (installHelper && !writeAPIKeyKeychain) || keyFileExisted {
			keySJ := store.SurfaceJournal{
				Surface: surfaceAPIKeyHelperKey,
				Path:    cp.APIKeyHelperKeyFile,
				Existed: keyFileExisted,
			}
			if keyFileExisted {
				bak, bErr := p.vault.SaveBackup("journal", ProviderName, keyFileBytes)
				if bErr != nil {
					return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live apiKeyHelper key file: %w", bErr), secrets...)
				}
				keySJ.BackupPath = bak
			}
			entry.Surfaces = append(entry.Surfaces, keySJ)
		}
	}

	if err := p.vault.BeginJournal(entry); err != nil {
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("begin switch journal: %w", err), secrets...)
	}

	// Collect account-move identities BEFORE checking lock health so snapshot
	// reads cannot push live surface writes past lock loss.
	approveMoves := p.autoApproveMovesEnabled()
	var moveIdentities []accountMoveIdentity
	if approveMoves && !targetSnap.IsAPIKeyMode() {
		moveIdentities = p.collectAccountMoveIdentities(allClaude, live, targetSnap)
	}

	// Verify lock heartbeat is still healthy before starting mutations.
	if isLockLost(triad) {
		_ = p.commitClaudeJournal()
		return provider.SwitchResult{}, lock.ErrLockLost
	}

	entry.Phase = "mutating"
	if err := p.vault.UpdateJournal(entry); err != nil {
		_ = p.commitClaudeJournal()
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("advance switch journal: %w", err), secrets...)
	}

	// Perform live surface writes preserving mcpOAuth and non-auth keys,
	// and populating approvedAccountMoves when claude_auto_approve_moves is enabled.
	writeErr := p.applyLiveWrites(ctx, liveWritePlan{
		cp:                  cp,
		live:                live,
		targetSnap:          targetSnap,
		moveIdentities:      moveIdentities,
		approveMoves:        approveMoves,
		writeCredFile:       writeCredFile,
		touchOAuthKeychain:  touchOAuthKeychain,
		touchAPIKeyKeychain: touchAPIKeyKeychain,
		helperState:         helperState,
		installHelper:       installHelper,
		removeHelper:        removeHelper,
		cleanHelperFiles:    cleanHelperFiles,
		desiredHelperCmd:    desiredHelperCmd,
		lockLostCh:          triad.Lost(),
	})
	if writeErr != nil {
		// Never mutate live surfaces while lock ownership is lost; leave the
		// journal pending so the next locked call recovers safely.
		if isLockLost(triad) || errors.Is(writeErr, lock.ErrLockLost) {
			return provider.SwitchResult{}, redactSecrets(writeErr, secrets...)
		}
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		rbErr := p.rollbackSurfacesLocked(rbCtx, entry)
		rbCancel()
		if rbErr == nil {
			_ = p.commitClaudeJournal()
		}
		combined := writeErr
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", writeErr, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}

	if isLockLost(triad) {
		return provider.SwitchResult{}, lock.ErrLockLost
	}

	// Update registry active/previous pointers, ActivationGen, and LastUsedAt, then commit journal.
	targetRec.LastUsedAt = p.clock()
	reg.UpsertAccount(targetRec)
	reg.Activate(ProviderName, targetRec.ID)
	if err := p.vault.SaveRegistry(reg); err != nil {
		if isLockLost(triad) {
			return provider.SwitchResult{}, redactSecrets(fmt.Errorf("save registry after switch (lock lost; journal retained): %w", err), secrets...)
		}
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		rbErr := p.rollbackSurfacesLocked(rbCtx, entry)
		rbCancel()
		if rbErr == nil {
			_ = p.commitClaudeJournal()
		}
		combined := fmt.Errorf("save registry after switch: %w", err)
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", combined, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}
	if err := p.commitClaudeJournal(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("switch succeeded but clearing journal failed: %v", err))
	}
	if approveMoves && !isLockLost(triad) {
		if serr := p.syncSwitchDialogEnvLocked(cp, func() bool { return isLockLost(triad) }); serr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("sync claude settings.json switch-dialog env: %v", redactSecrets(serr, secrets...)))
		}
	}

	res.Switched = true
	return res, nil
}

func (p *Provider) writeFileAtomicAdvance(path string, data []byte, perm os.FileMode, prevMtimeMs int64) error {
	if p.writeFileAtomic != nil && reflect.ValueOf(p.writeFileAtomic).Pointer() != reflect.ValueOf(store.WriteFileAtomic).Pointer() {
		return p.writeFileAtomic(path, data, perm)
	}
	_, err := store.WriteFileAtomicAdvanceMtime(path, data, perm, prevMtimeMs)
	return err
}

type liveWritePlan struct {
	cp                  ClaudePaths
	live                *LiveCredentials
	targetSnap          *Snapshot
	moveIdentities      []accountMoveIdentity
	approveMoves        bool
	writeCredFile       bool
	touchOAuthKeychain  bool
	touchAPIKeyKeychain bool
	helperState         apiKeyHelperState
	installHelper       bool
	removeHelper        bool
	cleanHelperFiles    bool
	desiredHelperCmd    string
	lockLostCh          <-chan struct{}
}

func isLockLostCh(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitAPIKeyHelperSettle(ctx context.Context, d time.Duration, lockLostCh <-chan struct{}) error {
	if isLockLostCh(lockLostCh) {
		return lock.ErrLockLost
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		if isLockLostCh(lockLostCh) {
			return lock.ErrLockLost
		}
		return nil
	case <-ctx.Done():
		if isLockLostCh(lockLostCh) {
			return lock.ErrLockLost
		}
		return ctx.Err()
	case <-lockLostCh:
		return lock.ErrLockLost
	}
}

func (p *Provider) applyLiveWrites(ctx context.Context, plan liveWritePlan) error {
	if plan.targetSnap.IsAPIKeyMode() {
		return p.applyAPIKeyLiveWrites(ctx, plan)
	}
	return p.applyOAuthLiveWrites(ctx, plan)
}

func (p *Provider) applyAPIKeyLiveWrites(ctx context.Context, plan liveWritePlan) error {
	cp := plan.cp
	live := plan.live
	apiKey := strings.TrimSpace(plan.targetSnap.PrimaryAPIKey)

	// Hot-swap write order for OAuth -> API key (and API key -> API key):
	// 1. Write the API key backing store (macOS Keychain "Claude Code" or 0600 key file).
	// 2. Write subhop's apiKeyHelper script (0700) and register it in settings.json so
	//    running Claude Code sessions hot-reload it before OAuth is stripped.
	// 3. Wait briefly for running sessions to reload settings.json when transitioning
	//    from live OAuth credentials (prevents a transient "Not logged in" gap).
	// 4. Strip claudeAiOauth from .credentials.json / OAuth Keychain.
	// 5. Update ~/.claude.json (clear oauthAccount, write primaryApiKey on Linux/custom
	//    profiles, and record key[-20:] in customApiKeyResponses.approved).
	if plan.touchAPIKeyKeychain {
		if err := p.keychain.Write(ctx, cp.APIKeyKeychainService, cp.KeychainAccount, []byte(apiKey)); err != nil {
			return fmt.Errorf("write API-key keychain item: %w", err)
		}
		if err := os.Remove(cp.APIKeyHelperKeyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale apiKeyHelper key file: %w", err)
		}
	} else if plan.installHelper {
		if err := p.writeFileAtomic(cp.APIKeyHelperKeyFile, []byte(apiKey+"\n"), 0o600); err != nil {
			return fmt.Errorf("write apiKeyHelper key file: %w", err)
		}
	}

	if plan.installHelper {
		scriptBytes := buildAPIKeyHelperScript(plan.touchAPIKeyKeychain, cp)
		if err := p.writeFileAtomic(cp.APIKeyHelperScript, scriptBytes, 0o700); err != nil {
			return fmt.Errorf("write apiKeyHelper script: %w", err)
		}
		freshSettings := readAPIKeyHelperState(cp.SettingsFile, cp.APIKeyHelperScript)
		if freshSettings.Corrupt || freshSettings.Symlink || freshSettings.Foreign {
			return errors.New("claude settings.json changed to unsafe or foreign state during switch")
		}
		prevSettingsMtimeMs := store.FileMtimeMilli(cp.SettingsFile)
		mergedSettings, _, err := mergeSettingsAPIKeyHelper(freshSettings.RawBytes, plan.desiredHelperCmd)
		if err != nil {
			return fmt.Errorf("merge claude settings.json: %w", err)
		}
		if plan.approveMoves {
			if withEnv, changed, envErr := mergeSettingsSwitchDialogEnvPayload(mergedSettings); envErr == nil && changed {
				mergedSettings = withEnv
			}
		}
		perm := freshSettings.Perm
		if perm == 0 {
			perm = 0o600
		}
		if err := p.writeFileAtomicAdvance(cp.SettingsFile, mergedSettings, perm, prevSettingsMtimeMs); err != nil {
			return fmt.Errorf("write claude settings.json: %w", err)
		}

		// Wait only when settings.json's apiKeyHelper changed and we are about to
		// strip live OAuth credentials that running sessions are currently using.
		helperChanged := plan.helperState.CurrentCmd != plan.desiredHelperCmd
		leavingLiveOAuth := live != nil && live.Found && !live.Corrupt && !live.IsWiped() && !live.IsAPIKeyMode()
		if helperChanged && leavingLiveOAuth && p.apiKeyHelperSettle > 0 {
			if err := waitAPIKeyHelperSettle(ctx, p.apiKeyHelperSettle, plan.lockLostCh); err != nil {
				return fmt.Errorf("wait for claude settings.json reload: %w", err)
			}
		}
	}

	if isLockLostCh(plan.lockLostCh) {
		return lock.ErrLockLost
	}

	if plan.writeCredFile {
		prevCredMtimeMs := store.FileMtimeMilli(cp.CredentialsFile)
		baseDoc := live.RawFileBytes
		if freshCred, ok, rErr := readFileIfPresent(cp.CredentialsFile); rErr == nil && ok {
			baseDoc = freshCred
		}
		if live.Corrupt {
			baseDoc = nil
		}
		mergedCred, err := mergeCredentialsPayload(baseDoc, nil)
		if err != nil {
			return fmt.Errorf("merge credentials file: %w", err)
		}
		if err := p.writeFileAtomicAdvance(cp.CredentialsFile, mergedCred, 0o600, prevCredMtimeMs); err != nil {
			return fmt.Errorf("write credentials file: %w", err)
		}
	}

	if plan.touchOAuthKeychain {
		baseKC := live.RawKeychainBytes
		if freshKC, ok, rErr := p.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount); rErr == nil && ok {
			baseKC = freshKC
		}
		if live.Corrupt {
			baseKC = nil
		}
		mergedKC, err := mergeCredentialsPayload(baseKC, nil)
		if err != nil {
			return fmt.Errorf("merge keychain credentials: %w", err)
		}
		if isEmptyJSONObject(mergedKC) {
			if err := p.keychain.Delete(ctx, cp.KeychainService, cp.KeychainAccount); err != nil {
				return fmt.Errorf("delete oauth keychain credentials: %w", err)
			}
		} else {
			if err := p.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, mergedKC); err != nil {
				return fmt.Errorf("write keychain credentials: %w", err)
			}
		}
	}

	if isLockLostCh(plan.lockLostCh) {
		return lock.ErrLockLost
	}

	prevCfgMtimeMs := store.FileMtimeMilli(cp.GlobalConfig)
	// On macOS default profile the API key lives in Keychain ("Claude Code"),
	// so primaryApiKey is cleared from ~/.claude.json; on Linux and custom
	// CLAUDE_CONFIG_DIR profiles it lives in ~/.claude.json primaryApiKey.
	// In both cases record key[-20:] in customApiKeyResponses.approved so fresh
	// Claude Code sessions do not prompt to approve the key.
	primaryKeyForConfig := ""
	if !plan.touchAPIKeyKeychain {
		primaryKeyForConfig = apiKey
	}
	baseCfg := live.RawConfigBytes
	if freshCfg, ok, rErr := readFileIfPresent(cp.GlobalConfig); rErr == nil && ok {
		baseCfg = freshCfg
	}
	mergedCfg, err := mergeGlobalConfigAuthPayloadWithApprovedAPIKey(baseCfg, nil, primaryKeyForConfig, apiKey)
	if err != nil {
		return fmt.Errorf("merge global config: %w", err)
	}
	if err := p.writeFileAtomicAdvance(cp.GlobalConfig, mergedCfg, 0o600, prevCfgMtimeMs); err != nil {
		return fmt.Errorf("write global config: %w", err)
	}
	return nil
}

func (p *Provider) applyOAuthLiveWrites(ctx context.Context, plan liveWritePlan) error {
	cp := plan.cp
	live := plan.live
	targetSnap := plan.targetSnap

	// Commit-barrier write order for Claude Code native hot-swap:
	// 1. Write OAuth credentials (.credentials.json and/or Keychain) FIRST with strictly advancing mtime.
	// 2. Write ~/.claude.json with bumped oauthAccount.profileFetchedAt (clearing primaryApiKey) and strictly advancing mtime.
	// 3. Remove any subhop-owned apiKeyHelper from settings.json, wait settle when removed so
	//    running sessions stop invoking the helper before its backing store disappears.
	// 4. Delete any active API-key Keychain item and helper artifacts (.subhop-api-key, script).
	if plan.writeCredFile {
		prevCredMtimeMs := store.FileMtimeMilli(cp.CredentialsFile)
		baseDoc := live.RawFileBytes
		if live.Corrupt {
			baseDoc = nil
		}
		mergedCred, err := mergeCredentialsPayload(baseDoc, targetSnap.ClaudeAiOAuth)
		if err != nil {
			return fmt.Errorf("merge credentials file: %w", err)
		}
		if err := p.writeFileAtomicAdvance(cp.CredentialsFile, mergedCred, 0o600, prevCredMtimeMs); err != nil {
			return fmt.Errorf("write credentials file: %w", err)
		}
	}

	if plan.touchOAuthKeychain {
		baseKC := live.RawKeychainBytes
		if live.Corrupt {
			baseKC = nil
		}
		mergedKC, err := mergeCredentialsPayload(baseKC, targetSnap.ClaudeAiOAuth)
		if err != nil {
			return fmt.Errorf("merge keychain credentials: %w", err)
		}
		if err := p.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, mergedKC); err != nil {
			return fmt.Errorf("write keychain credentials: %w", err)
		}
	}

	prevCfgMtimeMs := store.FileMtimeMilli(cp.GlobalConfig)
	prevLiveFetchedAt := extractProfileFetchedAt(live.RawAccount)
	bumpedAccount, bumpErr := bumpOAuthAccountProfileFetchedAt(
		targetSnap.OAuthAccount,
		targetSnap,
		p.clock().UnixMilli(),
		prevLiveFetchedAt,
	)
	if bumpErr != nil {
		return fmt.Errorf("bump oauthAccount profileFetchedAt: %w", bumpErr)
	}
	baseCfg := live.RawConfigBytes
	if freshCfg, ok, rErr := readFileIfPresent(cp.GlobalConfig); rErr == nil && ok {
		baseCfg = freshCfg
	}
	var mergedCfg []byte
	var err error
	if plan.approveMoves {
		mergedCfg, err = mergeGlobalConfigAuthPayloadWithApprovedMoves(baseCfg, bumpedAccount, "", plan.moveIdentities)
	} else {
		mergedCfg, err = mergeGlobalConfigAuthPayload(baseCfg, bumpedAccount, "")
	}
	if err != nil {
		return fmt.Errorf("merge global config: %w", err)
	}
	if err := p.writeFileAtomicAdvance(cp.GlobalConfig, mergedCfg, 0o600, prevCfgMtimeMs); err != nil {
		return fmt.Errorf("write global config: %w", err)
	}

	if plan.removeHelper {
		freshSettings := readAPIKeyHelperState(cp.SettingsFile, cp.APIKeyHelperScript)
		if freshSettings.Corrupt || freshSettings.Symlink || freshSettings.Foreign {
			return errors.New("claude settings.json changed to unsafe or foreign state during switch")
		}
		if freshSettings.OwnedBySubhop {
			prevSettingsMtimeMs := store.FileMtimeMilli(cp.SettingsFile)
			mergedSettings, _, err := mergeSettingsAPIKeyHelper(freshSettings.RawBytes, "")
			if err != nil {
				return fmt.Errorf("remove apiKeyHelper from claude settings.json: %w", err)
			}
			if plan.approveMoves {
				if withEnv, changed, envErr := mergeSettingsSwitchDialogEnvPayload(mergedSettings); envErr == nil && changed {
					mergedSettings = withEnv
				}
			}
			perm := freshSettings.Perm
			if perm == 0 {
				perm = 0o600
			}
			if err := p.writeFileAtomicAdvance(cp.SettingsFile, mergedSettings, perm, prevSettingsMtimeMs); err != nil {
				return fmt.Errorf("write claude settings.json: %w", err)
			}
			if p.apiKeyHelperSettle > 0 {
				if err := waitAPIKeyHelperSettle(ctx, p.apiKeyHelperSettle, plan.lockLostCh); err != nil {
					return fmt.Errorf("wait for claude settings.json reload: %w", err)
				}
			}
		}
	}

	if isLockLostCh(plan.lockLostCh) {
		return lock.ErrLockLost
	}

	if plan.touchAPIKeyKeychain {
		if err := p.keychain.Delete(ctx, cp.APIKeyKeychainService, cp.KeychainAccount); err != nil {
			return fmt.Errorf("delete API-key keychain item: %w", err)
		}
	}

	if plan.cleanHelperFiles {
		if err := os.Remove(cp.APIKeyHelperScript); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove apiKeyHelper script: %w", err)
		}
		if err := os.Remove(cp.APIKeyHelperKeyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove apiKeyHelper key file: %w", err)
		}
	}
	return nil
}

// RecoverJournal recovers an interrupted Claude switch journal under ToolLock
// and the Claude proper-lockfile triad, re-reading the pending journal AFTER
// acquiring ToolLock to prevent TOCTOU races and committing only after restore
// succeeds. Reconciles against the vault's latest generation so spent refresh
// tokens are never reinstalled.
func (p *Provider) RecoverJournal(ctx context.Context, entry store.JournalEntry) error {
	if entry.Provider != "" && entry.Provider != ProviderName {
		return fmt.Errorf("journal provider %q does not match %q", entry.Provider, ProviderName)
	}
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire tool lock for journal recovery: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	// Re-read authoritative pending journal inside ToolLock (prevents TOCTOU).
	pending, _, err := p.pendingClaudeJournal()
	if err != nil {
		return fmt.Errorf("re-read pending journal under lock: %w", err)
	}
	if pending == nil {
		// Already recovered and committed by another process.
		return nil
	}
	return p.recoverJournalWithToolLock(ctx, *pending)
}

func (p *Provider) recoverJournalWithToolLock(ctx context.Context, entry store.JournalEntry) error {
	if entry.Phase == "prepared" || entry.Phase == "committed" {
		return p.commitClaudeJournal()
	}

	cp := p.claudePaths()
	triad, err := lock.AcquireClaudeTriad(ctx, cp.ConfigHome, cp.GlobalConfig, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire claude lock triad for journal recovery: %w", err)
	}
	defer func() { _ = triad.Unlock() }()

	// If SaveRegistry already committed TargetID and live credentials match the
	// expected post-switch fingerprint, the switch succeeded and only journal
	// cleanup was interrupted: roll forward instead of reverting live to OutgoingID.
	reg, regErr := p.vault.LoadRegistry()
	if regErr == nil && reg != nil && entry.TargetID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		if p.liveMatchesJournalTarget(ctx, cp, entry) {
			return p.commitClaudeJournal()
		}
	}

	if err := p.rollbackSurfacesLocked(ctx, entry); err != nil {
		return err
	}
	// Keep registry active pointer consistent if it had advanced to TargetID before rollback.
	if regErr == nil && reg != nil && entry.OutgoingID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		reg.SetActive(ProviderName, entry.OutgoingID)
		_ = p.vault.SaveRegistry(reg)
	}
	return p.commitClaudeJournal()
}

func (p *Provider) liveMatchesJournalTarget(ctx context.Context, cp ClaudePaths, entry store.JournalEntry) bool {
	expectedFP := ""
	hasSettingsSurface := false
	hasHelperScriptSurface := false
	hasHelperKeySurface := false
	for _, s := range entry.Surfaces {
		switch s.Surface {
		case surfaceSettings:
			hasSettingsSurface = true
		case surfaceAPIKeyHelperScript:
			hasHelperScriptSurface = true
		case surfaceAPIKeyHelperKey:
			hasHelperKeySurface = true
		}
		if (s.Surface == surfaceCreds || s.Surface == surfaceKeychain || s.Surface == surfaceAPIKeyKeychain || s.Surface == surfaceConfig) && s.ExpectedAfterFingerprint != "" && expectedFP == "" {
			expectedFP = s.ExpectedAfterFingerprint
		}
	}
	if expectedFP == "" {
		return false
	}
	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() || live.KeyringFileDrift || live.HelperDrift {
		return false
	}
	if live.Fingerprint != expectedFP {
		return false
	}
	if p.supportsAPIKeyHelper() {
		if live.IsAPIKeyMode() {
			if hasSettingsSurface {
				wantCmd := apiKeyHelperCommand(cp.APIKeyHelperScript, expectedFP)
				if !live.HelperState.OwnedBySubhop || live.HelperState.CurrentCmd != wantCmd {
					return false
				}
				if ok, _ := helperArtifactsMatch(cp, p.useAPIKeyKeychain(cp), live.APIKey); !ok {
					return false
				}
			}
		} else {
			if live.HelperState.OwnedBySubhop {
				return false
			}
			if hasHelperScriptSurface {
				if _, err := os.Lstat(cp.APIKeyHelperScript); !errors.Is(err, os.ErrNotExist) {
					return false
				}
			}
			if hasHelperKeySurface {
				if _, err := os.Lstat(cp.APIKeyHelperKeyFile); !errors.Is(err, os.ErrNotExist) {
					return false
				}
			}
		}
	}
	return true
}

// reconcileLiveForAccount checks whether live Claude credentials hold a verified
// newer (non-spent) token for acctID (e.g. after native Claude Code rotated its
// single-use refresh token). When verified, it persists the newer token to the
// vault snapshot, bumps generation, records the prior fingerprint as a spent
// ancestor, clears any false quarantine/refresh intent, and returns the updated snapshot.
func (p *Provider) reconcileLiveForAccount(ctx context.Context, acctID string) (*Snapshot, bool) {
	cp := p.claudePaths()
	preLive, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !preLive.Found || preLive.Corrupt || preLive.IsWiped() || preLive.IsAPIKeyMode() || preLive.Fingerprint == "" {
		return nil, false
	}
	snapCheck, err := p.readSnapshot(acctID)
	if err != nil || snapCheck == nil || snapCheck.IsAPIKeyMode() {
		return nil, false
	}
	if preLive.Fingerprint == snapCheck.Fingerprint() || snapCheck.IsSpentAncestor(preLive.Fingerprint) {
		return nil, false
	}

	var preProof *ProfileProof
	if preLive.OAuth.AccountUUID == "" && strings.TrimSpace(preLive.OAuth.AccessToken) != "" {
		exp := preLive.OAuth.AccessExpiresAtTime()
		if exp == nil || exp.After(p.clock()) {
			if proof, profErr := p.FetchProfile(ctx, preLive.OAuth.AccessToken, preLive.RawCredHash); profErr == nil {
				preProof = proof
			}
		}
	}

	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return nil, false
	}
	defer func() { _ = tl.Unlock() }()

	reg, err := p.vault.LoadRegistry()
	if err != nil || reg == nil {
		return nil, false
	}
	rec, ok := reg.FindAccount(ProviderName, acctID)
	if !ok {
		return nil, false
	}
	if !p.reconcileLiveForAccountWithToolLock(ctx, cp, reg, &rec, preProof) {
		return nil, false
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		return nil, false
	}
	updated, err := p.readSnapshot(acctID)
	if err != nil {
		return nil, false
	}
	return updated, true
}

func (p *Provider) reconcileLiveForAccountWithToolLock(
	ctx context.Context,
	cp ClaudePaths,
	reg *store.Registry,
	rec *store.AccountRecord,
	preProof *ProfileProof,
) bool {
	if rec == nil || reg == nil {
		return false
	}
	triad, err := lock.AcquireClaudeTriad(ctx, cp.ConfigHome, cp.GlobalConfig, p.lockTimeout)
	if err != nil {
		return false
	}
	defer func() { _ = triad.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() || live.IsAPIKeyMode() || live.Fingerprint == "" {
		return false
	}
	snap, err := p.readSnapshot(rec.ID)
	if err != nil || snap == nil || snap.IsAPIKeyMode() {
		return false
	}
	oldFP := snap.Fingerprint()
	if live.Fingerprint == oldFP || snap.IsSpentAncestor(live.Fingerprint) {
		return false
	}

	allClaude := reg.AccountsForProvider(ProviderName)
	class := ClassifyOutgoing(live, rec, snap, allClaude, preProof)
	owned := class.SafeToCapture()
	if !owned && class.Class == ClassUnverified {
		// Native Claude Code frequently omits accountUuid inside claudeAiOauth
		// while keeping oauthAccount intact in ~/.claude.json. When offline or
		// /api/oauth/profile is unavailable, accept reconciliation only if
		// oauthAccount proves ownership, this slot is the active registry slot,
		// and live carries a non-empty refresh token distinct from all other slots.
		if reg.Providers[ProviderName].ActiveID == rec.ID &&
			strings.TrimSpace(live.OAuth.RefreshToken) != "" &&
			oauthAccountsMatch(live.Account, live.RawAccount, snap) &&
			(live.Account.AccountUUID != "" || live.Account.EmailAddress != "") {
			owned = true
		}
	}
	if !owned {
		return false
	}

	snap.ClaudeAiOAuth = live.RawOAuth
	if len(bytes.TrimSpace(live.RawAccount)) > 0 && oauthAccountsMatch(live.Account, live.RawAccount, snap) {
		snap.OAuthAccount = live.RawAccount
	}
	snap.Generation++
	snap.RecordSpentAncestor(oldFP)
	snap.UpdatedAt = p.clock()
	if err := p.writeSnapshot(snap); err != nil {
		return false
	}
	_ = p.vault.ClearRefreshIntent(ProviderName, rec.ID)

	rec.Fingerprint = live.Fingerprint
	rec.Generation = snap.Generation
	rec.Quarantined = false
	rec.QuarantineMsg = ""
	rec.QuarantineAt = nil
	reg.UpsertAccount(*rec)
	return true
}

func (p *Provider) pendingClaudeJournal() (*store.JournalEntry, *store.JournalEntry, error) {
	type perProviderPending interface {
		PendingJournalFor(provider string) (*store.JournalEntry, error)
	}
	if jp, ok := any(p.vault).(perProviderPending); ok {
		entry, err := jp.PendingJournalFor(ProviderName)
		return entry, nil, err
	}
	pending, err := p.vault.PendingJournal()
	if err != nil || pending == nil {
		return nil, nil, err
	}
	if pending.Provider != ProviderName {
		return nil, pending, nil
	}
	return pending, nil, nil
}

func (p *Provider) commitClaudeJournal() error {
	type perProviderCommit interface {
		CommitJournalFor(provider string) error
	}
	if jc, ok := any(p.vault).(perProviderCommit); ok {
		return jc.CommitJournalFor(ProviderName)
	}
	return p.vault.CommitJournal()
}

// rollbackSurfacesLocked restores pre-switch surfaces while reconciling
// max(vaultGen, journalGen) so a newer refresh generation in the vault is NEVER
// regressed by an older pre-switch backup.
func (p *Provider) rollbackSurfacesLocked(ctx context.Context, entry store.JournalEntry) error {
	cp := p.claudePaths()

	// Check if outgoing account's vault generation advanced past entry.BackupGen.
	var newerSnap *Snapshot
	if entry.OutgoingID != "" {
		if snap, err := p.readSnapshot(entry.OutgoingID); err == nil && snap != nil {
			reconciledGen := store.ReconcileGeneration(snap.Generation, entry.JournalGen)
			if snap.Generation > entry.BackupGen && reconciledGen == snap.Generation {
				newerSnap = snap
			}
		}
	}

	// Restore credentials FIRST, then global config, then settings.json, and defer
	// deleting newly created API-key Keychain items / helper files until settings.json
	// rollback succeeds so running sessions never execute a broken apiKeyHelper.
	var firstErr error
	var cfgSurfaces []store.SurfaceJournal
	var settingsSurfaces []store.SurfaceJournal
	var removeHelperSurfaces []store.SurfaceJournal
	var removeAPIKeyKCSurfaces []store.SurfaceJournal
	for _, s := range entry.Surfaces {
		var err error
		switch s.Surface {
		case surfaceAPIKeyHelperKey:
			if s.Existed {
				err = p.rollbackHelperFileSurface(s, 0o600)
			} else {
				removeHelperSurfaces = append(removeHelperSurfaces, s)
			}
		case surfaceAPIKeyHelperScript:
			if s.Existed {
				err = p.rollbackHelperFileSurface(s, 0o700)
			} else {
				removeHelperSurfaces = append(removeHelperSurfaces, s)
			}
		case surfaceCreds:
			err = p.rollbackCredFileSurface(s, newerSnap)
		case surfaceKeychain:
			err = p.rollbackKeychainSurface(ctx, cp, s, newerSnap)
		case surfaceAPIKeyKeychain:
			if s.Existed {
				err = p.rollbackAPIKeyKeychainSurface(ctx, cp, s, newerSnap)
			} else {
				removeAPIKeyKCSurfaces = append(removeAPIKeyKCSurfaces, s)
			}
		case surfaceConfig:
			cfgSurfaces = append(cfgSurfaces, s)
		case surfaceSettings:
			settingsSurfaces = append(settingsSurfaces, s)
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, s := range cfgSurfaces {
		if err := p.rollbackConfigSurface(cp, s, newerSnap); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	settingsRollbackOK := true
	for _, s := range settingsSurfaces {
		if err := p.rollbackSettingsSurface(cp, s); err != nil {
			settingsRollbackOK = false
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if settingsRollbackOK {
		for _, s := range removeAPIKeyKCSurfaces {
			if err := p.rollbackAPIKeyKeychainSurface(ctx, cp, s, newerSnap); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		for _, s := range removeHelperSurfaces {
			perm := os.FileMode(0o600)
			if s.Surface == surfaceAPIKeyHelperScript {
				perm = 0o700
			}
			if err := p.rollbackHelperFileSurface(s, perm); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (p *Provider) rollbackHelperFileSurface(s store.SurfaceJournal, perm os.FileMode) error {
	if !s.Existed {
		if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if s.BackupPath == "" {
		// Pre-existing empty file (0 bytes) with no backup file recorded: restore empty bytes
		// rather than leaving newly written secret material on disk.
		return store.WriteFileAtomic(s.Path, nil, perm)
	}
	bakBytes, err := p.vault.ReadBackup(s.BackupPath)
	if err != nil {
		return fmt.Errorf("read helper backup %s: %w", s.BackupPath, err)
	}
	return store.WriteFileAtomic(s.Path, bakBytes, perm)
}

func (p *Provider) rollbackSettingsSurface(cp ClaudePaths, s store.SurfaceJournal) error {
	var desiredCmd string
	if s.Existed && s.BackupPath != "" {
		bakBytes, err := p.vault.ReadBackup(s.BackupPath)
		if err != nil {
			return fmt.Errorf("read settings backup %s: %w", s.BackupPath, err)
		}
		if cmd, hasKey, parseErr := extractSettingsAPIKeyHelper(bakBytes); parseErr == nil && hasKey {
			desiredCmd = cmd
		}
	}

	curState := readAPIKeyHelperState(s.Path, cp.APIKeyHelperScript)
	if curState.Symlink {
		return fmt.Errorf("cannot rollback claude settings.json: %s is a symlink", s.Path)
	}
	if curState.Corrupt {
		return fmt.Errorf("cannot rollback claude settings.json: %s is corrupt or unreadable", s.Path)
	}
	// Never clobber a foreign apiKeyHelper that appeared after the switch started.
	if curState.Foreign {
		return nil
	}
	if !s.Existed {
		if !curState.Existed {
			return nil
		}
		merged, isEmpty, err := mergeSettingsAPIKeyHelper(curState.RawBytes, "")
		if err != nil {
			return err
		}
		if isEmpty {
			if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		prevMtimeMs := store.FileMtimeMilli(s.Path)
		_, err = store.WriteFileAtomicAdvanceMtime(s.Path, merged, curState.Perm, prevMtimeMs)
		return err
	}

	merged, _, err := mergeSettingsAPIKeyHelper(curState.RawBytes, desiredCmd)
	if err != nil {
		return err
	}
	prevMtimeMs := store.FileMtimeMilli(s.Path)
	_, err = store.WriteFileAtomicAdvanceMtime(s.Path, merged, curState.Perm, prevMtimeMs)
	return err
}

func (p *Provider) rollbackCredFileSurface(s store.SurfaceJournal, newerSnap *Snapshot) error {
	if !s.Existed {
		// Only remove if current live file matches the target we tried to write.
		curBytes, ok, err := readFileIfPresent(s.Path)
		if err != nil || !ok {
			return err
		}
		oauth, rawOAuth, parseErr := extractClaudeAiOAuth(curBytes)
		if parseErr == nil && CredentialFingerprint(oauth, rawOAuth) == s.ExpectedAfterFingerprint {
			if rmErr := os.Remove(s.Path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
		}
		return nil
	}

	var desiredOAuth json.RawMessage
	if newerSnap != nil {
		desiredOAuth = newerSnap.ClaudeAiOAuth
	} else if s.BackupPath != "" {
		bakBytes, err := p.vault.ReadBackup(s.BackupPath)
		if err != nil {
			return fmt.Errorf("read creds backup %s: %w", s.BackupPath, err)
		}
		_, rawOAuth, parseErr := extractClaudeAiOAuth(bakBytes)
		if parseErr != nil {
			// Backup was raw/corrupt; restore verbatim.
			return store.WriteFileAtomic(s.Path, bakBytes, 0o600)
		}
		desiredOAuth = rawOAuth
	}

	// Field-level merge into live file to preserve any mcpOAuth modified since backup.
	prevMtimeMs := store.FileMtimeMilli(s.Path)
	liveBytes, _, _ := readFileIfPresent(s.Path)
	merged, err := mergeCredentialsPayload(liveBytes, desiredOAuth)
	if err != nil {
		return err
	}
	_, err = store.WriteFileAtomicAdvanceMtime(s.Path, merged, 0o600, prevMtimeMs)
	return err
}

func (p *Provider) rollbackKeychainSurface(ctx context.Context, cp ClaudePaths, s store.SurfaceJournal, newerSnap *Snapshot) error {
	if p.keychain == nil || !p.keychain.Available() {
		return nil
	}
	service := s.Path
	if service == "" {
		service = cp.KeychainService
	}
	if !s.Existed {
		if err := p.keychain.Delete(ctx, service, cp.KeychainAccount); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
			return err
		}
		return nil
	}

	var desiredOAuth json.RawMessage
	if newerSnap != nil {
		desiredOAuth = newerSnap.ClaudeAiOAuth
	} else if s.BackupPath != "" {
		bakBytes, err := p.vault.ReadBackup(s.BackupPath)
		if err != nil {
			return fmt.Errorf("read keychain backup %s: %w", s.BackupPath, err)
		}
		_, rawOAuth, parseErr := extractClaudeAiOAuth(bakBytes)
		if parseErr != nil {
			if err := p.keychain.Write(ctx, service, cp.KeychainAccount, bakBytes); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
				return err
			}
			return nil
		}
		desiredOAuth = rawOAuth
	}

	curKC, _, _ := p.keychain.Read(ctx, service, cp.KeychainAccount)
	merged, err := mergeCredentialsPayload(curKC, desiredOAuth)
	if err != nil {
		return err
	}
	if err := p.keychain.Write(ctx, service, cp.KeychainAccount, merged); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
		return err
	}
	return nil
}

func (p *Provider) rollbackAPIKeyKeychainSurface(ctx context.Context, cp ClaudePaths, s store.SurfaceJournal, newerSnap *Snapshot) error {
	if p.keychain == nil || !p.keychain.Available() {
		return nil
	}
	service := s.Path
	if service == "" {
		service = cp.APIKeyKeychainService
	}
	if !s.Existed {
		if err := p.keychain.Delete(ctx, service, cp.KeychainAccount); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
			return err
		}
		return nil
	}

	var desired []byte
	if newerSnap != nil && newerSnap.IsAPIKeyMode() {
		desired = []byte(strings.TrimSpace(newerSnap.PrimaryAPIKey))
	} else if s.BackupPath != "" {
		bakBytes, err := p.vault.ReadBackup(s.BackupPath)
		if err != nil {
			return fmt.Errorf("read API-key keychain backup %s: %w", s.BackupPath, err)
		}
		desired = bytes.TrimSpace(bakBytes)
	}
	if len(desired) == 0 {
		if err := p.keychain.Delete(ctx, service, cp.KeychainAccount); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
			return err
		}
		return nil
	}
	if err := p.keychain.Write(ctx, service, cp.KeychainAccount, desired); err != nil && !errors.Is(err, ErrKeychainUnavailable) {
		return err
	}
	return nil
}

func (p *Provider) rollbackConfigSurface(cp ClaudePaths, s store.SurfaceJournal, newerSnap *Snapshot) error {
	if !s.Existed {
		if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}

	var desiredAcct json.RawMessage
	var desiredPrimaryAPIKey string
	if newerSnap != nil && newerSnap.IsAPIKeyMode() {
		if !p.useAPIKeyKeychain(cp) {
			desiredPrimaryAPIKey = strings.TrimSpace(newerSnap.PrimaryAPIKey)
		}
	} else if newerSnap != nil && len(bytes.TrimSpace(newerSnap.OAuthAccount)) > 0 {
		desiredAcct = newerSnap.OAuthAccount
	} else if s.BackupPath != "" {
		bakBytes, err := p.vault.ReadBackup(s.BackupPath)
		if err != nil {
			return fmt.Errorf("read config backup %s: %w", s.BackupPath, err)
		}
		_, rawAcct, parseErr := extractOAuthAccount(bakBytes)
		if parseErr != nil {
			return store.WriteFileAtomic(s.Path, bakBytes, 0o600)
		}
		desiredAcct = rawAcct
		if key, hasKey, kerr := extractPrimaryAPIKey(bakBytes); kerr == nil && hasKey {
			desiredPrimaryAPIKey = key
		}
	}

	// Field-level merge into live global config to preserve unrelated keys,
	// bumping profileFetchedAt and advancing mtime so live Claude sessions re-adopt.
	prevMtimeMs := store.FileMtimeMilli(s.Path)
	liveBytes, _, _ := readFileIfPresent(s.Path)
	var prevLiveFetchedAt int64
	if _, liveRawAcct, parseErr := extractOAuthAccount(liveBytes); parseErr == nil {
		prevLiveFetchedAt = extractProfileFetchedAt(liveRawAcct)
	}
	if len(bytes.TrimSpace(desiredAcct)) > 0 {
		if bumped, bErr := bumpOAuthAccountProfileFetchedAt(desiredAcct, newerSnap, p.clock().UnixMilli(), prevLiveFetchedAt); bErr == nil {
			desiredAcct = bumped
		}
	}
	merged, err := mergeGlobalConfigAuthPayload(liveBytes, desiredAcct, desiredPrimaryAPIKey)
	if err != nil {
		return err
	}
	_, err = store.WriteFileAtomicAdvanceMtime(s.Path, merged, 0o600, prevMtimeMs)
	return err
}

// RebuildAccountFromSnapshot reconstructs an AccountRecord from a decrypted
// vault snapshot payload.
func (p *Provider) RebuildAccountFromSnapshot(id string, plaintext []byte) (store.AccountRecord, error) {
	var snap Snapshot
	if err := json.Unmarshal(plaintext, &snap); err != nil {
		return store.AccountRecord{}, fmt.Errorf("parse claude snapshot: %w", err)
	}
	if snap.AccountID == "" {
		snap.AccountID = id
	}
	if err := p.vault.ValidateID(snap.AccountID); err != nil {
		return store.AccountRecord{}, err
	}
	addedAt := snap.CapturedAt
	if addedAt.IsZero() {
		addedAt = p.clock()
	}
	lastUsed := snap.UpdatedAt
	if lastUsed.IsZero() {
		lastUsed = addedAt
	}
	if snap.IsAPIKeyMode() {
		if _, err := ValidateAPIKey(snap.PrimaryAPIKey); err != nil {
			return store.AccountRecord{}, fmt.Errorf("invalid claude API-key snapshot: %w", err)
		}
		fp := snap.Fingerprint()
		email := strings.TrimSpace(snap.Email)
		if email == "" {
			email = DefaultAPIKeyEmail(fp)
		}
		return store.AccountRecord{
			ID:          snap.AccountID,
			Provider:    ProviderName,
			Email:       email,
			AuthMethod:  AuthMethodAPIKey,
			Plan:        PlanAPIKey,
			Fingerprint: fp,
			Generation:  snap.Generation,
			AddedAt:     addedAt,
			LastUsedAt:  lastUsed,
		}, nil
	}
	oauth, err := snap.ParseOAuth()
	if err != nil {
		return store.AccountRecord{}, err
	}
	acct := snap.ParseAccount()
	email := snap.Email
	if email == "" {
		email = acct.EmailAddress
	}
	if email == "" {
		email = oauth.EmailAddress
	}
	subject := snap.Subject
	if subject == "" {
		subject = oauth.AccountUUID
	}
	if subject == "" {
		subject = acct.AccountUUID
	}
	orgID := snap.OrgID
	if orgID == "" {
		orgID = oauth.OrganizationUUID
	}
	if orgID == "" {
		orgID = acct.OrganizationUUID
	}
	orgName := snap.OrgName
	if orgName == "" {
		orgName = acct.OrganizationName
	}
	plan := snap.Plan
	if plan == "" {
		plan = EffectivePlan(oauth, acct)
	}
	authMethod := snap.AuthMethod
	if authMethod == "" {
		authMethod = detectAuthMethod(oauth)
	}
	return store.AccountRecord{
		ID:          snap.AccountID,
		Provider:    ProviderName,
		Email:       email,
		Subject:     subject,
		OrgID:       orgID,
		OrgName:     orgName,
		AuthMethod:  authMethod,
		Plan:        plan,
		Fingerprint: CredentialFingerprint(oauth, snap.ClaudeAiOAuth),
		Generation:  snap.Generation,
		AddedAt:     addedAt,
		LastUsedAt:  lastUsed,
	}, nil
}

// Doctor runs diagnostics for Claude Code state, permissions, symlinks, locks,
// pending journals/refresh intents, keychain drift, and token/refresh-token expiry.
// Never leaks secret material.
func (p *Provider) Doctor(ctx context.Context, reg *store.Registry) []provider.DoctorCheck {
	return p.doctor(ctx, reg, true)
}

// DoctorReadOnly runs the same diagnostics as Doctor without mutating vault state.
func (p *Provider) DoctorReadOnly(ctx context.Context, reg *store.Registry) []provider.DoctorCheck {
	return p.doctor(ctx, reg, false)
}

// DoctorPermissionTargets exposes Claude local credential/config files for `doctor --fix`.
func (p *Provider) DoctorPermissionTargets() []provider.DoctorPermissionTarget {
	cp := p.claudePaths()
	targets := []provider.DoctorPermissionTarget{
		{Path: cp.CredentialsFile, Mode: 0o600},
		{Path: cp.GlobalConfig, Mode: 0o600},
	}
	if p.supportsAPIKeyHelper() {
		targets = append(targets,
			provider.DoctorPermissionTarget{Path: cp.APIKeyHelperKeyFile, Mode: 0o600},
			provider.DoctorPermissionTarget{Path: cp.APIKeyHelperScript, Mode: 0o700},
		)
	}
	return targets
}

// DoctorLockTargets exposes Claude proper-lockfile dirs for `doctor --fix`.
func (p *Provider) DoctorLockTargets() []provider.DoctorLockTarget {
	cp := p.claudePaths()
	oauthLock := lock.ClaudeOAuthRefreshLockDir(cp.ConfigHome)
	legacyLock := lock.ClaudeLegacyCredLockDir(cp.ConfigHome)
	cfgLock := lock.ClaudeGlobalConfigLockDir(cp.GlobalConfig)
	return []provider.DoctorLockTarget{
		{Path: oauthLock, StaleAfter: lock.ClaudeCredentialsStaleness, IsDir: true},
		{Path: legacyLock, StaleAfter: lock.ClaudeCredentialsStaleness, IsDir: true},
		{Path: cfgLock, StaleAfter: lock.ClaudeConfigStaleness, IsDir: true},
	}
}

// ReconcileQuarantinedLive reconciles a healthy live credential for a falsely quarantined account.
func (p *Provider) ReconcileQuarantinedLive(ctx context.Context, accountID string) (bool, error) {
	_, healed := p.reconcileLiveForAccount(ctx, accountID)
	return healed, nil
}

func (p *Provider) doctor(ctx context.Context, reg *store.Registry, autoHeal bool) []provider.DoctorCheck {
	cp := p.claudePaths()
	checks := make([]provider.DoctorCheck, 0, 8)

	// 1. Claude binary availability.
	if _, err := exec.LookPath(p.claudeBin); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.binary",
			Status:      "warn",
			Detail:      fmt.Sprintf("%q not found in PATH", p.claudeBin),
			Remediation: "Install Claude Code CLI and ensure `claude` is on PATH",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "claude.binary",
			Status: "ok",
			Detail: "claude CLI found in PATH",
		})
	}

	// 2. Symlink and regular-file safety on live credential, config, and managed helper paths.
	var symFails []string
	symTargets := []string{cp.CredentialsFile, cp.GlobalConfig}
	if p.supportsAPIKeyHelper() {
		symTargets = append(symTargets, cp.APIKeyHelperScript, cp.APIKeyHelperKeyFile)
	}
	for _, target := range symTargets {
		if err := store.CheckRegularOrAbsent(target); err != nil {
			symFails = append(symFails, err.Error())
		}
	}
	if len(symFails) > 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.symlinks",
			Status:      "fail",
			Detail:      strings.Join(symFails, "; "),
			Remediation: "Replace symlinked or non-regular Claude credential/config paths with regular 0600 files",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "claude.symlinks",
			Status: "ok",
			Detail: "live credential and config paths are regular files or absent",
		})
	}

	// 3. File permissions check (0600 on Unix).
	checks = append(checks, checkClaudePermissions(cp))

	// 4. Native lock directory health.
	checks = append(checks, checkClaudeLocks(cp))

	// 5. Pending switch journal recovery state.
	if pending, _, err := p.pendingClaudeJournal(); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.journal",
			Status:      "fail",
			Detail:      fmt.Sprintf("unable to read switch journal: %v", err),
			Remediation: "Inspect pending switch journal and run `subhop rebuild --recover-journal`",
		})
	} else if pending != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.journal",
			Status:      "warn",
			Detail:      fmt.Sprintf("pending switch journal (phase=%s target=%s started=%s)", pending.Phase, pending.TargetID, pending.StartedAt.Format(time.RFC3339)),
			Remediation: "Run `subhop use <account>` to automatically recover the interrupted switch journal",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "claude.journal",
			Status: "ok",
			Detail: "no pending switch journal",
		})
	}

	// 6. Keychain vs file drift check.
	live, liveErr := p.readLiveCredentials(ctx, cp)
	if liveErr != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.live_store",
			Status:      "fail",
			Detail:      fmt.Sprintf("cannot inspect live Claude credentials: %v", redactSecrets(liveErr)),
			Remediation: "Verify permissions and JSON validity of Claude credential files",
		})
	} else if live.KeyringFileDrift {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.keychain_drift",
			Status:      "warn",
			Detail:      "macOS Keychain and .credentials.json contain different OAuth credentials",
			Remediation: "Run `subhop use <account>` to resynchronize Keychain and .credentials.json",
		})
	} else if live.IsWiped() {
		checks = append(checks, provider.DoctorCheck{
			Name:        "claude.live_store",
			Status:      "warn",
			Detail:      "live Claude credentials are wiped (empty accessToken and refreshToken)",
			Remediation: "Switch to a healthy account with `subhop use <account>` or re-login with `subhop login --provider claude`",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "claude.keychain_drift",
			Status: "ok",
			Detail: fmt.Sprintf("live credential store consistent (source=%s)", live.Source),
		})
	}

	// 7. Invoking-shell env var conflicts that block Claude native live hot-swap.
	checks = append(checks, p.checkHotSwapEnv())

	// 8. Managed apiKeyHelper hook & artifact consistency.
	if liveErr == nil && p.supportsAPIKeyHelper() {
		if helperChk, ok := p.checkClaudeAPIKeyHelper(cp, live, reg); ok {
			checks = append(checks, helperChk)
		}
	}

	// 9. settings.json CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG check for multi-account / API-key switching.
	if liveErr == nil {
		if dialogChk, ok := p.checkClaudeAccountDialog(cp, live, reg); ok {
			checks = append(checks, dialogChk)
		}
	}

	// 10. Credential vs global-config oauthAccount parity (OAuth mode only).
	if liveErr == nil && live.Found && !live.Corrupt && !live.IsWiped() && !live.IsAPIKeyMode() {
		checks = append(checks, checkClaudeMetadataParity(live))
	}

	// 9. Refresh intents & quarantine status across registered accounts.
	// Auto-heal false quarantine on the live-matching account if live holds a
	// verified newer non-spent token rotated by native Claude Code.
	var accounts []store.AccountRecord
	if reg != nil {
		accounts = reg.AccountsForProvider(ProviderName)
		if autoHeal && liveErr == nil && live.Found && !live.Corrupt && !live.IsWiped() {
			matchedID := matchAccountID(live, accounts)
			if matchedID != "" {
				if rec, ok := reg.FindAccount(ProviderName, matchedID); ok && rec.Quarantined {
					if _, healed := p.reconcileLiveForAccount(ctx, matchedID); healed {
						if freshReg, rerr := p.vault.LoadRegistry(); rerr == nil && freshReg != nil {
							accounts = freshReg.AccountsForProvider(ProviderName)
						}
					}
				}
			}
		}
	}
	checks = append(checks, p.checkRefreshIntentsAndExpiry(accounts)...)
	checks = append(checks, p.checkDuplicateLineage(accounts))

	return checks
}

func (p *Provider) checkDuplicateLineage(accounts []store.AccountRecord) provider.DoctorCheck {
	byRT := make(map[string][]string)
	for _, acct := range accounts {
		snap, err := p.readSnapshot(acct.ID)
		if err != nil || snap.IsAPIKeyMode() {
			continue
		}
		oauth, err := snap.ParseOAuth()
		if err != nil {
			continue
		}
		rt := strings.TrimSpace(oauth.RefreshToken)
		if rt == "" {
			continue
		}
		sum := sha256.Sum256([]byte(rt))
		fp := hex.EncodeToString(sum[:8])
		byRT[fp] = append(byRT[fp], accountDesc(acct))
	}

	var issues []string
	for _, labels := range byRT {
		if len(labels) > 1 {
			issues = append(issues, fmt.Sprintf("saved slots share the same single-use refresh token: %s", strings.Join(labels, ", ")))
		}
	}
	lookup := p.envLookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup("CLAUDE_CODE_OAUTH_TOKEN"); ok && strings.TrimSpace(v) != "" {
		issues = append(issues, "CLAUDE_CODE_OAUTH_TOKEN is set in env (avoid automated/cross-machine OAuth token sharing)")
	}
	if len(issues) > 0 {
		return provider.DoctorCheck{
			Name:        "claude.duplicate_lineage",
			Status:      "warn",
			Detail:      strings.Join(issues, "; "),
			Remediation: "Remove duplicate Claude slots (`subhop remove --provider claude <id>`), re-authenticate each account independently (`subhop login --provider claude`), unset CLAUDE_CODE_OAUTH_TOKEN, and use `subhop export --provider agy` for cross-machine sync",
		}
	}
	return provider.DoctorCheck{
		Name:   "claude.duplicate_lineage",
		Status: "ok",
		Detail: "all saved Claude accounts have distinct refresh token lineage and no CLAUDE_CODE_OAUTH_TOKEN override",
	}
}

func (p *Provider) checkHotSwapEnv() provider.DoctorCheck {
	lookup := p.envLookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	var conflicts []string
	for _, name := range []string{
		"CLAUDE_CODE_OAUTH_TOKEN",
		"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
		"ANTHROPIC_API_KEY",
	} {
		if v, ok := lookup(name); ok && strings.TrimSpace(v) != "" {
			conflicts = append(conflicts, name)
		}
	}
	if baseURL, ok := lookup("ANTHROPIC_BASE_URL"); ok && strings.TrimSpace(baseURL) != "" {
		if !isFirstPartyAnthropicBaseURL(baseURL) {
			conflicts = append(conflicts, "ANTHROPIC_BASE_URL")
		}
	}
	if len(conflicts) > 0 {
		return provider.DoctorCheck{
			Name:        "claude.hotswap_env",
			Status:      "warn",
			Detail:      fmt.Sprintf("invoking shell sets env var(s) that block or degrade native Claude live hot-swap: %s", strings.Join(conflicts, ", ")),
			Remediation: "Unset those variables in your shell/profile so running Claude sessions adopt disk/Keychain switches automatically",
		}
	}
	return provider.DoctorCheck{
		Name:   "claude.hotswap_env",
		Status: "ok",
		Detail: "no invoking-shell env vars blocking native Claude live hot-swap",
	}
}

func isFirstPartyAnthropicBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Host), ".")
	return strings.EqualFold(u.Scheme, "https") && host == "api.anthropic.com"
}

func checkClaudeMetadataParity(live *LiveCredentials) provider.DoctorCheck {
	oauthSub := strings.TrimSpace(live.OAuth.AccountUUID)
	acctSub := strings.TrimSpace(live.Account.AccountUUID)
	oauthOrg := strings.TrimSpace(live.OAuth.OrganizationUUID)
	acctOrg := strings.TrimSpace(live.Account.OrganizationUUID)
	if oauthSub != "" && acctSub != "" && oauthSub != acctSub {
		return provider.DoctorCheck{
			Name:        "claude.metadata_parity",
			Status:      "warn",
			Detail:      "claudeAiOauth accountUuid disagrees with ~/.claude.json oauthAccount.accountUuid",
			Remediation: "Run `subhop use --provider claude <account> --force` to resynchronize credentials and global config",
		}
	}
	if oauthOrg != "" && acctOrg != "" && oauthOrg != acctOrg {
		return provider.DoctorCheck{
			Name:        "claude.metadata_parity",
			Status:      "warn",
			Detail:      "claudeAiOauth organizationUuid disagrees with ~/.claude.json oauthAccount.organizationUuid",
			Remediation: "Run `subhop use --provider claude <account> --force` to resynchronize credentials and global config",
		}
	}
	return provider.DoctorCheck{
		Name:   "claude.metadata_parity",
		Status: "ok",
		Detail: "live claudeAiOauth and ~/.claude.json oauthAccount metadata agree",
	}
}

func (p *Provider) checkClaudeAPIKeyHelper(cp ClaudePaths, live *LiveCredentials, reg *store.Registry) (provider.DoctorCheck, bool) {
	hasAPIKeyAccounts := false
	if reg != nil {
		for _, a := range reg.AccountsForProvider(ProviderName) {
			if strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
				hasAPIKeyAccounts = true
				break
			}
		}
	}
	hs := live.HelperState
	_, scriptErr := os.Lstat(cp.APIKeyHelperScript)
	_, keyErr := os.Lstat(cp.APIKeyHelperKeyFile)
	hasHelperFiles := scriptErr == nil || keyErr == nil

	if !hasAPIKeyAccounts && !hs.OwnedBySubhop && !hasHelperFiles && !live.IsAPIKeyMode() {
		return provider.DoctorCheck{}, false
	}

	if live.Found && !live.Corrupt && !live.IsWiped() && !live.IsAPIKeyMode() && hs.OwnedBySubhop {
		return provider.DoctorCheck{
			Name:        "claude.apikey_helper",
			Status:      "warn",
			Detail:      "settings.json still points apiKeyHelper to subhop while live OAuth credentials exist (Claude Code gives apiKeyHelper precedence over OAuth)",
			Remediation: "Run `subhop use --provider claude <oauth-account>` to remove the stale apiKeyHelper hook",
		}, true
	}
	if live.IsAPIKeyMode() && hs.OwnedBySubhop {
		wantCmd := apiKeyHelperCommand(cp.APIKeyHelperScript, live.Fingerprint)
		if hs.CurrentCmd != wantCmd {
			return provider.DoctorCheck{
				Name:        "claude.apikey_helper",
				Status:      "warn",
				Detail:      "settings.json apiKeyHelper fingerprint does not match the active API key",
				Remediation: "Run `subhop use --provider claude <api-key-account>` to resynchronize the apiKeyHelper hook",
			}, true
		}
		if ok, reason := helperArtifactsMatch(cp, p.useAPIKeyKeychain(cp), live.APIKey); !ok {
			return provider.DoctorCheck{
				Name:        "claude.apikey_helper",
				Status:      "warn",
				Detail:      reason,
				Remediation: "Run `subhop use --provider claude <api-key-account>` to repair apiKeyHelper artifacts",
			}, true
		}
	}
	if hs.Symlink && (hasAPIKeyAccounts || live.IsAPIKeyMode()) {
		return provider.DoctorCheck{
			Name:        "claude.apikey_helper",
			Status:      "warn",
			Detail:      "settings.json is a symlink; subhop cannot manage apiKeyHelper for API-key hot-swap",
			Remediation: "Use a regular file for ~/.claude/settings.json if you want automatic API-key hot-swap",
		}, true
	}
	if hs.Corrupt && (hasAPIKeyAccounts || live.IsAPIKeyMode()) {
		return provider.DoctorCheck{
			Name:        "claude.apikey_helper",
			Status:      "warn",
			Detail:      "settings.json is corrupt or unreadable; subhop cannot manage apiKeyHelper",
			Remediation: "Fix JSON syntax in ~/.claude/settings.json",
		}, true
	}
	if !live.IsAPIKeyMode() && !hs.OwnedBySubhop && hasHelperFiles {
		return provider.DoctorCheck{
			Name:        "claude.apikey_helper",
			Status:      "warn",
			Detail:      "orphaned subhop apiKeyHelper files found on disk while in OAuth mode",
			Remediation: "Run `subhop use --provider claude <oauth-account>` to clean up orphaned helper files",
		}, true
	}
	return provider.DoctorCheck{
		Name:   "claude.apikey_helper",
		Status: "ok",
		Detail: "managed apiKeyHelper hook and artifacts are consistent",
	}, true
}

func (p *Provider) checkClaudeAccountDialog(cp ClaudePaths, live *LiveCredentials, reg *store.Registry) (provider.DoctorCheck, bool) {
	if !p.autoApproveMovesEnabled() {
		return provider.DoctorCheck{}, false
	}
	var claudeAccts []store.AccountRecord
	hasAPIKeyAccounts := false
	if reg != nil {
		claudeAccts = reg.AccountsForProvider(ProviderName)
		for _, a := range claudeAccts {
			if strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
				hasAPIKeyAccounts = true
				break
			}
		}
	}
	liveAPIKey := live != nil && live.IsAPIKeyMode()
	if !hasAPIKeyAccounts && !liveAPIKey && len(claudeAccts) < 2 {
		return provider.DoctorCheck{}, false
	}

	if info, err := os.Lstat(cp.SettingsFile); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			var missing []string
			if raw, rerr := readSettingsFileFollowReadOnly(cp.SettingsFile); rerr == nil {
				if m, derr := settingsMissingSwitchDialogEnvVars(raw); derr == nil {
					if len(m) == 0 {
						return provider.DoctorCheck{
							Name:   "claude.account_dialog",
							Status: "ok",
							Detail: fmt.Sprintf("settings.json (symlink) sets %s to prevent switch-blocking prompts", strings.Join(claudeSwitchDialogEnvVars, ", ")),
						}, true
					}
					missing = m
				}
			}
			missingDesc := strings.Join(claudeSwitchDialogEnvVars, ", ")
			if len(missing) > 0 {
				missingDesc = strings.Join(missing, ", ")
			}
			return provider.DoctorCheck{
				Name:        "claude.account_dialog",
				Status:      "warn",
				Detail:      fmt.Sprintf("settings.json is a symlink without switch-dialog env var(s) enabled (%s); subhop refuses to write through symlinks", missingDesc),
				Remediation: fmt.Sprintf("Use a regular file for ~/.claude/settings.json, or set %s to \"1\" under \"env\" in the symlink target", missingDesc),
			}, true
		}
		if !info.Mode().IsRegular() {
			return provider.DoctorCheck{
				Name:        "claude.account_dialog",
				Status:      "warn",
				Detail:      "settings.json is not a regular file; subhop cannot set Claude switch-dialog env vars",
				Remediation: "Replace ~/.claude/settings.json with a regular JSON file, run `subhop config set claude_auto_approve_moves true`, and restart running Claude Code sessions",
			}, true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return provider.DoctorCheck{
			Name:        "claude.account_dialog",
			Status:      "warn",
			Detail:      fmt.Sprintf("cannot inspect settings.json for Claude switch-dialog env vars: %v", redactSecrets(err)),
			Remediation: "Verify permissions on ~/.claude/settings.json, run `subhop config set claude_auto_approve_moves true`, and restart running Claude Code sessions",
		}, true
	}

	raw, _, err := readFileIfPresent(cp.SettingsFile)
	if err != nil {
		return provider.DoctorCheck{
			Name:        "claude.account_dialog",
			Status:      "warn",
			Detail:      fmt.Sprintf("settings.json is unreadable; cannot verify Claude switch-dialog env vars: %v", redactSecrets(err)),
			Remediation: "Verify readability and size of ~/.claude/settings.json, run `subhop config set claude_auto_approve_moves true`, and restart running Claude Code sessions",
		}, true
	}
	missing, err := settingsMissingSwitchDialogEnvVars(raw)
	if err != nil {
		return provider.DoctorCheck{
			Name:        "claude.account_dialog",
			Status:      "warn",
			Detail:      "settings.json is corrupt or has non-object env; cannot set Claude switch-dialog env vars",
			Remediation: "Fix JSON syntax in ~/.claude/settings.json, run `subhop config set claude_auto_approve_moves true`, and restart running Claude Code sessions",
		}, true
	}
	if len(missing) > 0 {
		return provider.DoctorCheck{
			Name:        "claude.account_dialog",
			Status:      "warn",
			Detail:      fmt.Sprintf("settings.json does not enable switch-dialog suppression env var(s): %s; live switches or API-key failover can block Claude Code sessions with interactive prompts", strings.Join(missing, ", ")),
			Remediation: "Run `subhop config set claude_auto_approve_moves true` (or `subhop use`) to sync unset vars in settings.json, or set explicitly disabled vars to \"1\" under \"env\"",
		}, true
	}
	return provider.DoctorCheck{
		Name:   "claude.account_dialog",
		Status: "ok",
		Detail: fmt.Sprintf("settings.json sets %s to prevent switch-blocking prompts", strings.Join(claudeSwitchDialogEnvVars, ", ")),
	}, true
}

func checkClaudePermissions(cp ClaudePaths) provider.DoctorCheck {
	if runtime.GOOS == "windows" {
		return provider.DoctorCheck{
			Name:   "claude.permissions",
			Status: "ok",
			Detail: "POSIX mode bits skipped on Windows",
		}
	}
	var bad []string
	for _, target := range []string{cp.CredentialsFile, cp.GlobalConfig, cp.APIKeyHelperKeyFile} {
		info, err := os.Lstat(target)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		mode := info.Mode().Perm()
		if mode&0o077 != 0 {
			bad = append(bad, fmt.Sprintf("%s has mode %04o (want 0600)", filepath.Base(target), mode))
		}
	}
	if info, err := os.Lstat(cp.APIKeyHelperScript); err == nil && info.Mode().IsRegular() {
		mode := info.Mode().Perm()
		if mode&0o077 != 0 || mode&0o100 == 0 {
			bad = append(bad, fmt.Sprintf("%s has mode %04o (want 0700)", filepath.Base(cp.APIKeyHelperScript), mode))
		}
	}
	if len(bad) > 0 {
		return provider.DoctorCheck{
			Name:        "claude.permissions",
			Status:      "warn",
			Detail:      strings.Join(bad, "; "),
			Remediation: "Run `subhop doctor --fix` to tighten Claude credential and helper permissions",
		}
	}
	return provider.DoctorCheck{
		Name:   "claude.permissions",
		Status: "ok",
		Detail: "Claude credential and config files have strict 0600 permissions",
	}
}

func checkClaudeLocks(cp ClaudePaths) provider.DoctorCheck {
	type lockSpec struct {
		path       string
		staleAfter time.Duration
	}
	specs := []lockSpec{
		{path: lock.ClaudeOAuthRefreshLockDir(cp.ConfigHome), staleAfter: lock.ClaudeCredentialsStaleness},
		{path: lock.ClaudeLegacyCredLockDir(cp.ConfigHome), staleAfter: lock.ClaudeCredentialsStaleness},
		{path: lock.ClaudeGlobalConfigLockDir(cp.GlobalConfig), staleAfter: lock.ClaudeConfigStaleness},
	}
	var stale []string
	var active []string
	for _, sp := range specs {
		info, err := os.Lstat(sp.path)
		if err != nil {
			continue
		}
		age := time.Since(info.ModTime()).Round(time.Second)
		if age > sp.staleAfter {
			stale = append(stale, fmt.Sprintf("%s (stale %s)", filepath.Base(sp.path), age))
		} else {
			active = append(active, fmt.Sprintf("%s (held %s)", filepath.Base(sp.path), age))
		}
	}
	if len(stale) > 0 {
		return provider.DoctorCheck{
			Name:        "claude.locks",
			Status:      "warn",
			Detail:      "stale Claude lock directories detected: " + strings.Join(stale, ", "),
			Remediation: "Wait or run `subhop use` (stale proper-lockfile dirs are reclaimed safely via .takeover)",
		}
	}
	if len(active) > 0 {
		return provider.DoctorCheck{
			Name:   "claude.locks",
			Status: "ok",
			Detail: "active Claude locks: " + strings.Join(active, ", "),
		}
	}
	return provider.DoctorCheck{
		Name:   "claude.locks",
		Status: "ok",
		Detail: "no stale Claude lock directories",
	}
}

func (p *Provider) checkRefreshIntentsAndExpiry(accounts []store.AccountRecord) []provider.DoctorCheck {
	var intentWarns []string
	var expiryWarns []string
	now := p.clock()

	for _, acct := range accounts {
		label := accountDesc(acct)
		if intent, err := p.vault.ReadRefreshIntent(ProviderName, acct.ID); err == nil && intent != nil {
			intentWarns = append(intentWarns, fmt.Sprintf("%s has unresolved refresh intent from %s", label, intent.StartedAt.Format(time.RFC3339)))
		}
		if acct.Quarantined {
			intentWarns = append(intentWarns, fmt.Sprintf("%s is quarantined (%s)", label, acct.QuarantineMsg))
		}
		snap, err := p.readSnapshot(acct.ID)
		if err != nil {
			expiryWarns = append(expiryWarns, fmt.Sprintf("%s snapshot unreadable", label))
			continue
		}
		if snap.IsAPIKeyMode() {
			if _, kerr := ValidateAPIKey(snap.PrimaryAPIKey); kerr != nil {
				expiryWarns = append(expiryWarns, fmt.Sprintf("%s API-key snapshot invalid", label))
			}
			continue
		}
		oauth, err := snap.ParseOAuth()
		if err != nil {
			expiryWarns = append(expiryWarns, fmt.Sprintf("%s snapshot invalid", label))
			continue
		}
		if rExp := oauth.RefreshExpiresAtTime(); rExp != nil {
			rem := rExp.Sub(now)
			switch {
			case rem <= 0:
				expiryWarns = append(expiryWarns, fmt.Sprintf("%s refresh token expired on %s", label, rExp.Format("2006-01-02")))
			case rem < RefreshExpiryWarnWindow:
				days := int(rem.Hours() / 24)
				expiryWarns = append(expiryWarns, fmt.Sprintf("%s refresh token expires in %dd (%s)", label, days, rExp.Format("2006-01-02")))
			}
		}
		if aExp := oauth.AccessExpiresAtTime(); aExp != nil && !aExp.After(now) && strings.TrimSpace(oauth.RefreshToken) == "" {
			expiryWarns = append(expiryWarns, fmt.Sprintf("%s access token expired and has no refresh token", label))
		}
	}

	out := make([]provider.DoctorCheck, 0, 2)
	if len(intentWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "claude.refresh_intents",
			Status:      "warn",
			Detail:      strings.Join(intentWarns, "; "),
			Remediation: "Re-authenticate quarantined accounts via `subhop login --provider claude`",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "claude.refresh_intents",
			Status: "ok",
			Detail: fmt.Sprintf("all %d claude accounts have clean refresh state", len(accounts)),
		})
	}

	if len(expiryWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "claude.token_expiry",
			Status:      "warn",
			Detail:      strings.Join(expiryWarns, "; "),
			Remediation: "Re-login expiring accounts with `subhop login --provider claude` before refresh tokens lapse",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "claude.token_expiry",
			Status: "ok",
			Detail: fmt.Sprintf("all %d claude accounts have healthy token lifetimes", len(accounts)),
		})
	}
	return out
}

// readLiveCredentials reads Claude Code credentials from Keychain (when available),
// .credentials.json, and ~/.claude.json (both oauthAccount and managed primaryApiKey).
func (p *Provider) readLiveCredentials(ctx context.Context, cp ClaudePaths) (*LiveCredentials, error) {
	live := &LiveCredentials{Source: "file"}

	fileBytes, fileExisted, err := readFileIfPresent(cp.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("read live credentials file: %w", err)
	}
	live.FileExisted = fileExisted
	live.RawFileBytes = fileBytes

	var kcBytes []byte
	var kcExisted bool
	if p.keychain != nil && p.keychain.Available() {
		kcBytes, kcExisted, err = p.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
		if err != nil {
			if errors.Is(err, ErrKeychainUnavailable) && fileExisted {
				// Locked macOS keychain over SSH: fall back to readable .credentials.json.
				kcBytes = nil
				kcExisted = false
			} else {
				return nil, fmt.Errorf("read live keychain credentials: %w", err)
			}
		}
		live.KeychainExisted = kcExisted
		live.RawKeychainBytes = kcBytes
	}

	switch {
	case kcExisted && fileExisted:
		live.Source = "both"
		live.Found = true
		live.RawCredBytes = kcBytes
	case kcExisted:
		live.Source = "keychain"
		live.Found = true
		live.RawCredBytes = kcBytes
	case fileExisted:
		live.Source = "file"
		live.Found = true
		live.RawCredBytes = fileBytes
	default:
		if p.keychain != nil && p.keychain.Available() {
			live.Source = "keychain"
		}
	}

	hasValidOAuth := false
	if live.Found {
		live.RawCredHash = store.SHA256Hex(live.RawCredBytes)
		oauth, rawOAuth, parseErr := extractClaudeAiOAuth(live.RawCredBytes)
		if parseErr != nil {
			live.Corrupt = true
		} else {
			live.OAuth = oauth
			live.RawOAuth = rawOAuth
			live.Fingerprint = CredentialFingerprint(oauth, rawOAuth)
			if len(bytes.TrimSpace(rawOAuth)) > 0 && !oauth.IsWiped() {
				hasValidOAuth = true
				live.AuthMethod = detectAuthMethod(oauth)
			}
		}

		// Detect drift when both Keychain and .credentials.json exist.
		if kcExisted && fileExisted {
			fOAuth, fRaw, fErr := extractClaudeAiOAuth(fileBytes)
			if fErr != nil || CredentialFingerprint(fOAuth, fRaw) != live.Fingerprint {
				live.KeyringFileDrift = true
			}
		}
	}

	// Read global config for oauthAccount metadata and managed primaryApiKey (preserving all other keys).
	cfgBytes, cfgExisted, cfgErr := readFileIfPresent(cp.GlobalConfig)
	if cfgErr != nil {
		return nil, fmt.Errorf("read live global config: %w", cfgErr)
	}
	live.ConfigExisted = cfgExisted
	live.RawConfigBytes = cfgBytes
	var cfgAPIKey string
	if cfgExisted && len(bytes.TrimSpace(cfgBytes)) > 0 {
		if acct, rawAcct, parseErr := extractOAuthAccount(cfgBytes); parseErr == nil {
			live.Account = acct
			live.RawAccount = rawAcct
		}
		if rawKey, hasKey, kerr := extractPrimaryAPIKey(cfgBytes); kerr == nil && hasKey {
			live.APIKeyConfigExisted = true
			live.RawAPIKeyConfig = rawKey
			if validKey, verr := ValidateAPIKey(rawKey); verr == nil {
				cfgAPIKey = validKey
			}
		}
	}

	// On macOS default profile, check the "Claude Code" Keychain service for a managed API key.
	var kcAPIKey string
	if p.useAPIKeyKeychain(cp) {
		rawAPIKC, apiKCFound, apiKCErr := p.keychain.Read(ctx, cp.APIKeyKeychainService, cp.KeychainAccount)
		if apiKCErr != nil {
			if !errors.Is(apiKCErr, ErrKeychainUnavailable) {
				return nil, fmt.Errorf("read live API-key keychain item: %w", apiKCErr)
			}
		} else if apiKCFound {
			live.APIKeyKeychainFound = true
			live.RawAPIKeyKeychain = rawAPIKC
			if validKey, verr := ValidateAPIKey(string(rawAPIKC)); verr == nil {
				kcAPIKey = validKey
			}
		}
	}

	activeAPIKey := ""
	switch {
	case kcAPIKey != "" && cfgAPIKey != "":
		activeAPIKey = kcAPIKey
		live.APIKeySource = "both"
		if kcAPIKey != cfgAPIKey {
			live.KeyringFileDrift = true
		}
	case kcAPIKey != "":
		activeAPIKey = kcAPIKey
		live.APIKeySource = "keychain"
	case cfgAPIKey != "":
		activeAPIKey = cfgAPIKey
		live.APIKeySource = "config"
	}

	// If no valid OAuth tokens are present and a managed Anthropic API key is active
	// (either via macOS Keychain "Claude Code" or ~/.claude.json primaryApiKey),
	// classify the live session as API-key mode.
	if !hasValidOAuth && !live.Corrupt && activeAPIKey != "" {
		live.Found = true
		live.AuthMethod = AuthMethodAPIKey
		live.APIKey = activeAPIKey
		live.Fingerprint = APIKeyFingerprint(activeAPIKey)
		live.RawCredHash = store.SHA256Hex([]byte("claude-apikey:" + activeAPIKey))
		live.Source = live.APIKeySource
	}

	// Inspect subhop-managed apiKeyHelper state to surface live OAuth shadowing
	// or broken/drifted helper artifacts.
	if p.supportsAPIKeyHelper() {
		live.HelperState = readAPIKeyHelperState(cp.SettingsFile, cp.APIKeyHelperScript)
		if hasValidOAuth && live.HelperState.OwnedBySubhop {
			live.HelperDrift = true
		} else if live.IsAPIKeyMode() && live.HelperState.OwnedBySubhop {
			wantCmd := apiKeyHelperCommand(cp.APIKeyHelperScript, live.Fingerprint)
			artifactsOK, _ := helperArtifactsMatch(cp, p.useAPIKeyKeychain(cp), activeAPIKey)
			if live.HelperState.CurrentCmd != wantCmd || !artifactsOK {
				live.HelperDrift = true
			}
		}
	}

	return live, nil
}

func (p *Provider) writeLiveCredentials(ctx context.Context, cp ClaudePaths, live *LiveCredentials, newOAuth json.RawMessage) error {
	writeKC := p.keychain != nil && p.keychain.Available()
	writeFile := !writeKC || live.FileExisted
	if writeFile {
		merged, err := mergeCredentialsPayload(live.RawFileBytes, newOAuth)
		if err != nil {
			return err
		}
		if err := p.writeFileAtomic(cp.CredentialsFile, merged, 0o600); err != nil {
			return err
		}
	}
	if writeKC {
		merged, err := mergeCredentialsPayload(live.RawKeychainBytes, newOAuth)
		if err != nil {
			return err
		}
		if err := p.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, merged); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) readSnapshot(id string) (*Snapshot, error) {
	raw, err := p.vault.ReadSnapshot(ProviderName, id)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode claude snapshot %s: %w", id, err)
	}
	if snap.AccountID == "" {
		snap.AccountID = id
	}
	return &snap, nil
}

func (p *Provider) writeSnapshot(snap *Snapshot) error {
	if snap == nil {
		return errors.New("nil snapshot")
	}
	if snap.SchemaVersion == 0 {
		snap.SchemaVersion = currentSnapshotSchema
	}
	encoded, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("encode claude snapshot: %w", err)
	}
	return p.vault.WriteSnapshot(ProviderName, snap.AccountID, append(encoded, '\n'))
}

func detectAuthMethod(oauth OAuthCredential) string {
	if oauth.IsSetupToken() {
		return AuthMethodSetupToken
	}
	return AuthMethodOAuth
}

func matchAccountID(live *LiveCredentials, accounts []store.AccountRecord) string {
	if live == nil || !live.Found || live.Corrupt || live.IsWiped() {
		return ""
	}
	// 1. Exact token or API-key SHA-256 fingerprint match.
	if live.Fingerprint != "" {
		for _, a := range accounts {
			if a.Fingerprint == live.Fingerprint {
				return a.ID
			}
		}
	}
	if live.IsAPIKeyMode() {
		return ""
	}
	// 2. Embedded claudeAiOauth accountUuid (+ orgId) match.
	embSub := strings.TrimSpace(live.OAuth.AccountUUID)
	embOrg := strings.TrimSpace(live.OAuth.OrganizationUUID)
	if embSub != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
				continue
			}
			if a.Subject == embSub && (a.OrgID == "" || embOrg == "" || a.OrgID == embOrg) {
				return a.ID
			}
		}
	}
	// 3. Global config oauthAccount match only when no conflicting embedded subject exists.
	if embSub == "" {
		sub := live.EffectiveSubject()
		org := live.EffectiveOrgID()
		if sub != "" {
			for _, a := range accounts {
				if strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
					continue
				}
				if a.Subject == sub && (a.OrgID == "" || org == "" || a.OrgID == org) {
					return a.ID
				}
			}
		}
		email := live.EffectiveEmail()
		if email != "" {
			for _, a := range accounts {
				if strings.EqualFold(a.AuthMethod, AuthMethodAPIKey) {
					continue
				}
				if strings.EqualFold(a.Email, email) {
					return a.ID
				}
			}
		}
	}
	return ""
}

func findExistingAccount(accounts []store.AccountRecord, subject, orgID, email, fp string) (store.AccountRecord, bool) {
	if subject != "" {
		for _, a := range accounts {
			if a.Subject == subject && (a.OrgID == orgID || a.OrgID == "" || orgID == "") {
				return a, true
			}
		}
	}
	if email != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, email) {
				return a, true
			}
		}
	}
	if fp != "" {
		for _, a := range accounts {
			if a.Fingerprint == fp {
				return a, true
			}
		}
	}
	return store.AccountRecord{}, false
}

func accountDesc(rec store.AccountRecord) string {
	if rec.Alias != "" {
		return rec.Alias
	}
	if rec.Email != "" {
		return rec.Email
	}
	return rec.ID
}

func isLockLost(h lock.Handle) bool {
	if h == nil {
		return false
	}
	ch := h.Lost()
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
