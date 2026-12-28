package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	_ provider.Provider                  = (*Provider)(nil)
	_ provider.ForceQuotaFetcher         = (*Provider)(nil)
	_ provider.ManagedRunner             = (*Provider)(nil)
	_ provider.AccountSyncProvider       = (*Provider)(nil)
	_ provider.DoctorLocalConfigProvider = (*Provider)(nil)
)

// Provider implements provider.Provider for Google Antigravity CLI & Desktop.
type Provider struct {
	paths    config.Paths
	agyPaths AgyPaths
	vault    *store.Vault
	settings config.Settings
	keyring  Keyring
	desktop  DesktopDetector
	quota    *quotaHTTPClient
	cache    *provider.UsageCache
	agyBin   string
	envList  func() []string
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	now      func() time.Time
}

func findAgyBinary(home string) string {
	for _, name := range []string{"agy", "antigravity"} {
		if bin, err := exec.LookPath(name); err == nil && bin != "" {
			return bin
		}
	}
	candidates := []string{
		filepath.Join(home, ".local", "bin", "agy"),
		"/home/linuxbrew/.linuxbrew/bin/agy",
		"/opt/homebrew/bin/agy",
		"/usr/local/bin/agy",
	}
	for _, cand := range candidates {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

// New constructs an Antigravity Provider wired to vault and settings.
func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider {
	settings = settings.Normalize()
	bin := findAgyBinary(paths.Home)
	return &Provider{
		paths:    paths,
		agyPaths: ResolveAgyPaths(paths.Home, paths.DataDir),
		vault:    vault,
		settings: settings,
		keyring:  newPlatformKeyring(),
		desktop:  osDesktopDetector{},
		quota:    newQuotaHTTPClient(),
		cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		agyBin:   bin,
		envList:  os.Environ,
		stdin:    os.Stdin,
		stdout:   os.Stdout,
		stderr:   os.Stderr,
		now:      time.Now,
	}
}

func (p *Provider) clock() time.Time {
	if p.now != nil {
		return p.now().UTC()
	}
	return time.Now().UTC()
}

// Name returns the canonical provider name "agy".
func (p *Provider) Name() string { return "agy" }

// AgyPaths returns the resolved Antigravity live file paths.
func (p *Provider) AgyPaths() AgyPaths { return p.agyPaths }

// SetKeyring overrides the platform OS keyring implementation.
func (p *Provider) SetKeyring(kr Keyring) { p.keyring = kr }

// SetDesktopDetector overrides desktop/hub process detection.
func (p *Provider) SetDesktopDetector(d DesktopDetector) { p.desktop = d }

// SetClock overrides the clock used by Provider and its UsageCache.
func (p *Provider) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	p.now = now
	if p.cache != nil {
		p.cache.SetClock(now)
	}
}

// SetAgyBin overrides the local agy CLI binary path.
func (p *Provider) SetAgyBin(bin string) { p.agyBin = bin }

// SetQuotaEndpoint overrides remote quota API base URLs and HTTP client.
func (p *Provider) SetQuotaEndpoint(baseURL string, client *http.Client) {
	if baseURL != "" {
		p.quota.dailyBase = baseURL
		p.quota.prodBase = baseURL
	}
	if client != nil {
		p.quota.baseClient = client
	}
}

// SetStorageMode overrides the configured Antigravity credential storage mode.
func (p *Provider) SetStorageMode(mode string) { p.settings.AgyStorageMode = mode }

// UsageCache returns the provider's UsageCache handle.
func (p *Provider) UsageCache() *provider.UsageCache { return p.cache }

func (p *Provider) storageMode() string {
	mode := strings.ToLower(strings.TrimSpace(p.settings.AgyStorageMode))
	if env := strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_AGY_STORAGE"))); env != "" {
		mode = env
	}
	switch mode {
	case "file", "keyring", "both":
		return mode
	default:
		return "auto"
	}
}

func (p *Provider) useKeyring() bool {
	if p.keyring == nil || !p.keyring.Available() {
		return false
	}
	mode := p.storageMode()
	if mode == "file" {
		return false
	}
	if mode == "auto" && len(p.agyPaths.ActiveBypassMarkers()) > 0 {
		return false
	}
	return true
}

func isPayGoPlan(plan string) bool {
	p := strings.ToLower(strings.TrimSpace(plan))
	return p == PlanPayGo || p == "gcp-paygo"
}

// sanitizePayGoSnapshot strips any legacy synthetic per-model quota buckets
// (e.g. written to usage-cache.json by an older subhop binary) from a GCP
// Pay-As-You-Go snapshot.
func sanitizePayGoSnapshot(snap provider.QuotaSnapshot) provider.QuotaSnapshot {
	snap.Plan = PlanPayGo
	snap.Buckets = nil
	snap.BindingRemPct = nil
	snap.LimitingGroup = ""
	if strings.TrimSpace(snap.Error) == "" {
		snap.Source = PlanPayGo
	}
	return snap
}

func pathExistsNoFollow(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Lstat(path)
	return err == nil
}

func sameTokenIdentity(a, b TokenFile) bool {
	if MatchesCompact(a, b) {
		return true
	}
	if sa, sb := a.Subject(), b.Subject(); sa != "" && sb != "" {
		return sa == sb && a.CanonicalAuthMethod() == b.CanonicalAuthMethod()
	}
	if ea, eb := a.Email(), b.Email(); ea != "" && eb != "" {
		return strings.EqualFold(ea, eb) && a.CanonicalAuthMethod() == b.CanonicalAuthMethod()
	}
	return false
}

func (p *Provider) liveSurfaceMatchesUnified(ctx context.Context, wantUnified bool) bool {
	hasLegacy := pathExistsNoFollow(p.agyPaths.CLITokenFile)
	hasUnified := pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile)
	markers := p.agyPaths.UnifiedSessionFiles()
	present := 0
	for _, m := range markers {
		if pathExistsNoFollow(m) {
			present++
		}
	}
	if wantUnified {
		if len(markers) == 0 || present != len(markers) || !hasUnified || hasLegacy {
			return false
		}
	} else {
		if present != 0 || hasUnified {
			return false
		}
	}
	if p.useKeyring() {
		if _, slotted := p.keyring.(SlottedKeyring); slotted {
			oppositeUser := keyringUserForUnified(!wantUnified)
			if _, err := keyringGetUser(ctx, p.keyring, oppositeUser); err == nil {
				return false
			}
		}
	}
	return true
}

func (p *Provider) readLiveRaw(ctx context.Context) (tf TokenFile, source string, drift bool, found bool, err error) {
	var krTF, fileTF TokenFile
	var krOK, fileOK bool

	unifiedActive, err := p.agyPaths.UnifiedSessionActive()
	if err != nil {
		return TokenFile{}, "", false, false, err
	}

	if unifiedActive {
		if raw, ferr := store.ReadFileNoFollow(p.agyPaths.UnifiedCLITokenFile, 1<<20); ferr == nil {
			if parsed, perr := ParseTokenFile(raw); perr == nil {
				parsed.Unified = true
				fileTF = parsed
				fileOK = true
			} else {
				return TokenFile{}, "", false, false, perr
			}
		} else if !errors.Is(ferr, os.ErrNotExist) {
			return TokenFile{}, "", false, false, ferr
		}
	} else {
		if raw, ferr := store.ReadFileNoFollow(p.agyPaths.CLITokenFile, 1<<20); ferr == nil {
			if parsed, perr := ParseTokenFile(raw); perr == nil {
				fileTF = parsed
				fileOK = true
			} else {
				return TokenFile{}, "", false, false, perr
			}
		} else if !errors.Is(ferr, os.ErrNotExist) {
			return TokenFile{}, "", false, false, ferr
		}
	}

	if p.useKeyring() {
		if unifiedActive {
			if raw, kerr := keyringGetUser(ctx, p.keyring, KeyringUserUnified); kerr == nil {
				if parsed, perr := ParseTokenFile(raw); perr == nil {
					krTF = parsed
					krOK = true
				}
			} else if errors.Is(kerr, ErrKeyringNotFound) {
				// Compatibility fallback for unified tokens written to the legacy
				// keyring slot by older agy or subhop releases. Only accept the
				// legacy slot when no unified file exists or it refers to the same
				// account, so a stale legacy account cannot mask an active unified file.
				if raw, lerr := keyringGetUser(ctx, p.keyring, KeyringUser); lerr == nil {
					if parsed, perr := ParseTokenFile(raw); perr == nil {
						parsed.Unified = true
						if !fileOK || sameTokenIdentity(fileTF, parsed) {
							krTF = parsed
							krOK = true
						}
					}
				}
			}
		} else {
			if raw, kerr := keyringGetUser(ctx, p.keyring, KeyringUser); kerr == nil {
				if parsed, perr := ParseTokenFile(raw); perr == nil {
					krTF = parsed
					krOK = true
				}
			}
		}
	}

	if krOK && unifiedActive {
		// Mirror the on-disk unified session marker onto the keyring copy so
		// keyring writers that omit "unified": true do not trigger false drift
		// or lose the unified flag during live capture.
		krTF.Unified = true
	}
	if fileOK {
		populateGCPFromSettings(p.agyPaths.SettingsFile, &fileTF)
	}
	if krOK {
		populateGCPFromSettings(p.agyPaths.SettingsFile, &krTF)
	}

	switch {
	case krOK && fileOK:
		// Compare compact fields so intentional WinCred id_token omission never triggers false drift.
		drift = !MatchesCompact(fileTF, krTF)
		return krTF, "both", drift, true, nil
	case krOK:
		return krTF, "keyring", false, true, nil
	case fileOK:
		return fileTF, "file", false, true, nil
	default:
		return TokenFile{}, "", false, false, nil
	}
}

// InspectLive reads the live agy credential stores and returns strictly non-secret metadata.
func (p *Provider) InspectLive(ctx context.Context, accounts []store.AccountRecord) (provider.LiveIdentity, error) {
	tf, src, drift, found, err := p.readLiveRaw(ctx)
	if err != nil {
		return provider.LiveIdentity{}, err
	}
	if !found {
		return provider.LiveIdentity{Found: false}, nil
	}
	id := provider.LiveIdentity{
		Found:            true,
		Source:           src,
		Email:            tf.Email(),
		Subject:          tf.Subject(),
		ProjectID:        strings.TrimSpace(tf.ProjectID),
		AuthMethod:       tf.CanonicalAuthMethod(),
		Fingerprint:      tf.Fingerprint(),
		Wiped:            tf.IsWiped(),
		KeyringFileDrift: drift,
	}
	id.MatchedID = matchAccountID(tf, accounts)
	return id, nil
}

func matchAccountID(tf TokenFile, accounts []store.AccountRecord) string {
	sub := tf.Subject()
	fp := tf.Fingerprint()
	em := tf.Email()
	auth := tf.CanonicalAuthMethod()
	proj := strings.TrimSpace(tf.ProjectID)

	// 1. Match by subject + authMethod + projectID (most authoritative).
	if sub != "" {
		for _, a := range accounts {
			if a.Provider == "agy" && a.Subject == sub && a.AuthMethod == auth && strings.TrimSpace(a.ProjectID) == proj {
				return a.ID
			}
		}
	}
	// 2. Match by fingerprint + authMethod + projectID.
	if fp != "" {
		for _, a := range accounts {
			if a.Provider == "agy" && a.Fingerprint == fp && a.AuthMethod == auth && strings.TrimSpace(a.ProjectID) == proj {
				return a.ID
			}
		}
	}
	// 3. Match by unique email + authMethod + projectID.
	if em != "" {
		var matches []string
		for _, a := range accounts {
			if a.Provider == "agy" && strings.EqualFold(a.Email, em) && a.AuthMethod == auth && strings.TrimSpace(a.ProjectID) == proj {
				matches = append(matches, a.ID)
			}
		}
		if len(matches) == 1 {
			return matches[0]
		}
	}
	return ""
}

func (p *Provider) acquireLocks(ctx context.Context) (lock.Handle, lock.Handle, error) {
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, lock.DefaultLockTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("acquire tool lock: %w", err)
	}
	sessLock, err := lock.AcquireFile(ctx, p.agyPaths.SessionLockFile, lock.DefaultLockTimeout)
	if err != nil {
		_ = toolLock.Unlock()
		return nil, nil, fmt.Errorf("acquire agy session lock: %w", err)
	}
	return toolLock, sessLock, nil
}

// CaptureLive adopts the currently logged-in agy account into the encrypted vault.
func (p *Provider) CaptureLive(ctx context.Context, alias string) (store.AccountRecord, error) {
	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return store.AccountRecord{}, err
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()

	tf, _, _, found, err := p.readLiveRaw(ctx)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if !found || tf.IsWiped() {
		return store.AccountRecord{}, errors.New("no active Antigravity login found to capture")
	}
	populateGCPFromSettings(p.agyPaths.SettingsFile, &tf)

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, err
	}
	rec, err := p.storeTokenLocked(reg, tf, alias, true)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		return store.AccountRecord{}, err
	}
	_ = SyncOnboardingJSON(p.agyPaths.OnboardingFile, p.onboardingAuthMethods(reg, &tf)...)
	return rec, nil
}

func (p *Provider) onboardingAuthMethods(reg *store.Registry, extra *TokenFile) []string {
	var methods []string
	if reg != nil {
		for _, a := range reg.AccountsForProvider("agy") {
			if m := strings.TrimSpace(a.AuthMethod); m != "" {
				methods = append(methods, m)
			} else {
				methods = append(methods, AuthMethodConsumer)
			}
		}
	}
	if extra != nil && !extra.IsWiped() {
		if m := strings.TrimSpace(extra.AuthMethod); m != "" {
			methods = append(methods, m)
		} else {
			methods = append(methods, extra.CanonicalAuthMethod())
		}
	}
	return methods
}

// NeedsLocalConfigSync reports whether cache/onboarding.json needs an update for
// any active or saved Antigravity auth track.
func (p *Provider) NeedsLocalConfigSync(ctx context.Context) (bool, string) {
	// Fast path: when both consumer and enterprise onboarding tracks are already
	// complete on disk, periodic callers (e.g. `subhop auto tick`) avoid reading
	// the vault registry or invoking OS keyring helpers.
	if needed, _ := NeedsOnboardingSync(p.agyPaths.OnboardingFile, AuthMethodConsumer, AuthMethodGCP); !needed {
		return false, ""
	}
	var reg *store.Registry
	if p.vault != nil {
		reg, _ = p.vault.LoadRegistry()
	}
	var livePtr *TokenFile
	if tf, _, _, found, err := p.readLiveRaw(ctx); err == nil && found && !tf.IsWiped() {
		livePtr = &tf
	}
	methods := p.onboardingAuthMethods(reg, livePtr)
	return NeedsOnboardingSync(p.agyPaths.OnboardingFile, methods...)
}

// SyncLocalConfig ensures ~/.gemini/antigravity-cli/cache/onboarding.json marks
// all saved and live Antigravity auth tracks ("consumer" and/or "gcp") complete
// so cross-track switches and automated reloads never block on Terms of Service prompts.
func (p *Provider) SyncLocalConfig(ctx context.Context) error {
	if needed, _ := p.NeedsLocalConfigSync(ctx); !needed {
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

	var reg *store.Registry
	if p.vault != nil {
		var rerr error
		reg, rerr = p.vault.LoadRegistry()
		if rerr != nil {
			return rerr
		}
	}
	var livePtr *TokenFile
	if tf, _, _, found, lerr := p.readLiveRaw(ctx); lerr == nil && found && !tf.IsWiped() {
		livePtr = &tf
	}
	methods := p.onboardingAuthMethods(reg, livePtr)
	return SyncOnboardingJSON(p.agyPaths.OnboardingFile, methods...)
}

func (p *Provider) storeTokenLocked(reg *store.Registry, tf TokenFile, alias string, markActive bool) (store.AccountRecord, error) {
	now := p.clock()
	slotID := matchAccountID(tf, reg.Accounts)
	var gen int64 = 1
	var existing store.AccountRecord
	var hadExisting bool

	if slotID != "" {
		existing, hadExisting = reg.FindAccount("agy", slotID)
		if hadExisting {
			gen = existing.Generation + 1
		}
	} else {
		slotID = DeriveSlotID(tf)
		if ex, ok := reg.FindAccount("agy", slotID); ok {
			existing = ex
			hadExisting = true
			gen = ex.Generation + 1
		}
	}

	env := SnapshotEnvelope{
		SchemaVersion: 1,
		SlotID:        slotID,
		Generation:    gen,
		CapturedAt:    now,
		Credential:    tf,
	}
	rawSnap, err := json.Marshal(env)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if err := p.vault.WriteSnapshot("agy", slotID, rawSnap); err != nil {
		return store.AccountRecord{}, err
	}

	claimed := ClaimedInstallIDs(p.vault, reg.Accounts, slotID)
	if _, err := EnsureAccountInstallID(p.vault, slotID, p.agyPaths.InstallIDFile, claimed); err != nil {
		return store.AccountRecord{}, err
	}

	plan := normalizeTier(tf.UserTier, tf.TierDisplayName)
	if plan == "" && hadExisting && existing.Plan != "" {
		plan = existing.Plan
	}

	rec := store.AccountRecord{
		ID:          slotID,
		Provider:    "agy",
		Email:       tf.Email(),
		Alias:       strings.TrimSpace(alias),
		Subject:     tf.Subject(),
		AuthMethod:  tf.CanonicalAuthMethod(),
		ProjectID:   strings.TrimSpace(tf.ProjectID),
		Region:      strings.TrimSpace(tf.Region),
		Plan:        plan,
		Fingerprint: tf.Fingerprint(),
		Generation:  gen,
		AddedAt:     now,
		LastUsedAt:  now,
	}
	if hadExisting {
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
	if markActive {
		reg.SetActive("agy", slotID)
	}
	return rec, nil
}

// Switch atomically switches the active Antigravity account with pre-switch
// journal, outgoing classification, keyring+file write+readback, installation_id
// swap, settings.json GCP sync, and automatic rollback on failure.
func (p *Provider) Switch(ctx context.Context, targetID string, opts provider.SwitchOptions) (provider.SwitchResult, error) {
	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return provider.SwitchResult{}, err
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()

	// Recover any pending crash journal for agy before mutating state.
	if pending, jerr := p.vault.PendingJournalFor("agy"); jerr != nil {
		return provider.SwitchResult{}, jerr
	} else if pending != nil {
		if rerr := p.recoverJournalLocked(ctx, *pending, true); rerr != nil {
			return provider.SwitchResult{}, fmt.Errorf("recover pending agy journal: %w", rerr)
		}
	}

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return provider.SwitchResult{}, err
	}
	targetRec, ok := reg.FindAccount("agy", targetID)
	if !ok {
		return provider.SwitchResult{}, fmt.Errorf("agy account %q not found", targetID)
	}
	if opts.ExpectVaultActiveID != "" && strings.TrimSpace(reg.Providers["agy"].ActiveID) != opts.ExpectVaultActiveID {
		return provider.SwitchResult{
			Provider: "agy",
			Switched: false,
			ToID:     targetID,
			ToDesc:   describeAccount(targetRec),
		}, nil
	}
	if targetRec.Quarantined && !opts.Force {
		return provider.SwitchResult{}, fmt.Errorf("agy account %q is quarantined (%s); re-login first", targetID, targetRec.QuarantineMsg)
	}

	if targetRec.Disabled && opts.SkipDisabled {
		return provider.SwitchResult{}, fmt.Errorf("agy account %q is disabled", targetID)
	}

	// Desktop safety guard.
	var warnings []string
	if targetRec.Disabled {
		warnings = append(warnings, fmt.Sprintf("agy account %q is disabled (skipped by best/rotate; run 'subhop enable agy %s' to re-enable)", targetID, targetID))
	}
	ds := p.desktop.Detect(ctx)
	wantsDesktop := opts.Target == "desktop" || opts.Target == "all" || p.settings.AgyDesktopSync
	if wantsDesktop && (ds.DesktopRunning || ds.HubRunning) && !opts.CloseDesktop && !opts.Relaunch {
		return provider.SwitchResult{}, errors.New("desktop/hub process is running; close it first or omit desktop sync")
	}
	if ds.DesktopRunning || ds.HubRunning {
		warnings = append(warnings, "Antigravity Desktop or agy --hub is running; restart it to pick up the new account")
	}

	// Load target snapshot under lock.
	rawTarget, err := p.vault.ReadSnapshot("agy", targetID)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("read target snapshot: %w", err)
	}
	targetEnv, err := ParseSnapshot(rawTarget)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("parse target snapshot: %w", err)
	}
	targetTF := targetEnv.Credential
	if targetTF.IsWiped() {
		return provider.SwitchResult{}, errors.New("target agy snapshot contains empty tokens")
	}
	if targetTF.IsExpired(p.clock()) && strings.TrimSpace(targetTF.Token.RefreshToken) == "" {
		return provider.SwitchResult{}, errors.New("target agy access token is expired and has no refresh_token")
	}

	// Inspect outgoing live credential.
	liveTF, _, drift, liveFound, liveErr := p.readLiveRaw(ctx)
	outgoingID := ""
	if liveErr == nil && liveFound {
		outgoingID = matchAccountID(liveTF, reg.Accounts)
	}
	if opts.ExpectLiveID != "" {
		if liveErr != nil || !liveFound || liveTF.IsWiped() || outgoingID != opts.ExpectLiveID {
			return provider.SwitchResult{
				Provider: "agy",
				Switched: false,
				FromID:   outgoingID,
				ToID:     targetID,
				ToDesc:   describeAccount(targetRec),
				Warnings: warnings,
			}, nil
		}
	}
	if outgoingID == targetID && !drift && !opts.Force && liveFound && !liveTF.IsWiped() &&
		liveTF.Unified == targetTF.Unified && p.liveSurfaceMatchesUnified(ctx, targetTF.Unified) {
		// Benign idempotent no-op.
		if !opts.DryRun {
			reg.SetActive("agy", targetID)
			_ = p.vault.SaveRegistry(reg)
			if serr := SyncOnboardingJSON(p.agyPaths.OnboardingFile, p.onboardingAuthMethods(reg, &targetTF)...); serr != nil {
				warnings = append(warnings, fmt.Sprintf("sync agy onboarding.json: %v", provider.RedactError(serr, targetTF.Secrets()...)))
			}
		}
		return provider.SwitchResult{
			Provider: "agy",
			Switched: false,
			FromID:   targetID,
			FromDesc: describeAccount(targetRec),
			ToID:     targetID,
			ToDesc:   describeAccount(targetRec),
			Warnings: warnings,
		}, nil
	}

	// Pre-flight symlink check on every live file surface before touching anything.
	preflightPaths := []string{
		p.agyPaths.CLITokenFile,
		p.agyPaths.UnifiedCLITokenFile,
		p.agyPaths.InstallIDFile,
		p.agyPaths.SettingsFile,
		p.agyPaths.OnboardingFile,
	}
	preflightPaths = append(preflightPaths, p.agyPaths.UnifiedSessionFiles()...)
	for _, path := range append(preflightPaths, p.agyPaths.ExistingMirrorFiles()...) {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := store.CheckRegularOrAbsent(path); err != nil {
			return provider.SwitchResult{}, err
		}
	}

	// Serialize live payloads and enforce WinCred 2560B cap BEFORE any mutation.
	fullBytes, err := MarshalTokenFile(targetTF)
	if err != nil {
		return provider.SwitchResult{}, err
	}
	keyringBytes := fullBytes
	writeKeyring := p.useKeyring()
	if writeKeyring && p.keyring.IsCompact() {
		compactBytes, cerr := CompactForWinCred(targetTF)
		if cerr != nil {
			return provider.SwitchResult{}, cerr
		}
		keyringBytes = compactBytes
	}

	res := provider.SwitchResult{
		Provider: "agy",
		Switched: true,
		FromID:   outgoingID,
		ToID:     targetID,
		ToDesc:   describeAccount(targetRec),
		Warnings: warnings,
	}
	if outgoingID != "" {
		if outRec, ok := reg.FindAccount("agy", outgoingID); ok {
			res.FromDesc = describeAccount(outRec)
		}
	}
	if opts.DryRun {
		return res, nil
	}

	// Outgoing credential classification: capture rotated token ONLY if non-empty & owned.
	var backupGen, journalGen int64
	if liveErr == nil && liveFound {
		switch {
		case liveTF.IsWiped():
			res.Warnings = append(res.Warnings, "outgoing live agy token was wiped; preserved existing slot backup")
		case outgoingID != "" && outgoingID != targetID:
			if outRec, ok := reg.FindAccount("agy", outgoingID); ok {
				backupGen = outRec.Generation
				journalGen = outRec.Generation
				if liveTF.Fingerprint() != outRec.Fingerprint {
					if _, serr := p.storeTokenLocked(reg, liveTF, outRec.Alias, false); serr == nil {
						if updatedOut, ok := reg.FindAccount("agy", outgoingID); ok {
							backupGen = updatedOut.Generation
							journalGen = updatedOut.Generation
						}
					}
				}
			}
		case outgoingID == targetID:
			// Same-account drift repair or legacy<->unified migration: keep the
			// authoritative vault snapshot intact instead of overwriting it with
			// the drifted live credential.
			backupGen = targetRec.Generation
			journalGen = targetRec.Generation
		default:
			if liveBytes, merr := MarshalTokenFile(liveTF); merr == nil {
				_, _ = p.vault.SaveBackup("foreign", "agy", liveBytes)
			}
			res.Warnings = append(res.Warnings, "unmanaged live agy login quarantined to backups/foreign-agy-*")
		}
	}

	// Prepare pre-switch backups and durable per-surface journal covering ALL
	// mutated surfaces: primary token file, keyring, mirrors, installation_id, settings.json.
	mirrors := p.agyPaths.ExistingMirrorFiles()
	var surfaces []store.SurfaceJournal

	activeBackupSurface := "agy_file"
	if liveErr == nil && liveFound && liveTF.Unified {
		activeBackupSurface = "agy_unified_file"
	}

	recordFileSurface := func(surfaceName, path string, hasExpected bool, expectedAfter []byte) error {
		raw, rerr := store.ReadFileNoFollow(path, 1<<20)
		if rerr == nil {
			kind := "journal"
			if surfaceName == activeBackupSurface {
				kind = "active"
			}
			bak, berr := p.vault.SaveBackup(kind, "agy", raw)
			if berr != nil {
				return fmt.Errorf("backup %s: %w", surfaceName, berr)
			}
			sj := store.SurfaceJournal{
				Surface:           surfaceName,
				Path:              path,
				Existed:           true,
				BackupPath:        bak,
				BeforeFingerprint: store.SHA256Hex(raw),
			}
			if hasExpected {
				sj.ExpectedAfterFingerprint = store.SHA256Hex(expectedAfter)
			}
			surfaces = append(surfaces, sj)
			return nil
		}
		if !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("read %s before switch: %w", surfaceName, rerr)
		}
		sj := store.SurfaceJournal{
			Surface: surfaceName,
			Path:    path,
			Existed: false,
		}
		if hasExpected {
			sj.ExpectedAfterFingerprint = store.SHA256Hex(expectedAfter)
		}
		surfaces = append(surfaces, sj)
		return nil
	}

	if targetTF.Unified {
		if err := recordFileSurface("agy_unified_file", p.agyPaths.UnifiedCLITokenFile, true, fullBytes); err != nil {
			return provider.SwitchResult{}, err
		}
		for _, marker := range p.agyPaths.UnifiedSessionFiles() {
			if err := recordFileSurface("agy_unified_session", marker, true, []byte{}); err != nil {
				return provider.SwitchResult{}, err
			}
		}
		if err := recordFileSurface("agy_file", p.agyPaths.CLITokenFile, false, nil); err != nil {
			return provider.SwitchResult{}, err
		}
	} else {
		if err := recordFileSurface("agy_file", p.agyPaths.CLITokenFile, true, fullBytes); err != nil {
			return provider.SwitchResult{}, err
		}
		if p.agyPaths.UnifiedCLITokenFile != "" {
			if err := recordFileSurface("agy_unified_file", p.agyPaths.UnifiedCLITokenFile, false, nil); err != nil {
				return provider.SwitchResult{}, err
			}
		}
		for _, marker := range p.agyPaths.UnifiedSessionFiles() {
			if err := recordFileSurface("agy_unified_session", marker, false, nil); err != nil {
				return provider.SwitchResult{}, err
			}
		}
	}
	krPreExisted := false
	oppositeKRExisted := false
	targetKRUser := keyringUserForUnified(targetTF.Unified)
	oppositeKRUser := keyringUserForUnified(!targetTF.Unified)
	targetKRSurface := "agy_keyring"
	oppositeKRSurface := "agy_unified_keyring"
	if targetTF.Unified {
		targetKRSurface = "agy_unified_keyring"
		oppositeKRSurface = "agy_keyring"
	}
	_, slottedKeyring := p.keyring.(SlottedKeyring)
	if !slottedKeyring {
		targetKRUser = KeyringUser
		targetKRSurface = "agy_keyring"
	}
	if writeKeyring {
		if kraw, kerr := keyringGetUser(ctx, p.keyring, targetKRUser); kerr == nil {
			krPreExisted = true
			bak, berr := p.vault.SaveBackup("journal", "agy", kraw)
			if berr != nil {
				return provider.SwitchResult{}, fmt.Errorf("backup %s: %w", targetKRSurface, berr)
			}
			surfaces = append(surfaces, store.SurfaceJournal{
				Surface:                  targetKRSurface,
				Existed:                  true,
				BackupPath:               bak,
				BeforeFingerprint:        store.SHA256Hex(kraw),
				ExpectedAfterFingerprint: store.SHA256Hex(keyringBytes),
			})
		} else if errors.Is(kerr, ErrKeyringUnavailable) && p.storageMode() == "auto" {
			writeKeyring = false
			res.Warnings = append(res.Warnings, "OS keyring unavailable; falling back to file-only storage")
		} else if errors.Is(kerr, ErrKeyringNotFound) {
			surfaces = append(surfaces, store.SurfaceJournal{
				Surface:                  targetKRSurface,
				Existed:                  false,
				ExpectedAfterFingerprint: store.SHA256Hex(keyringBytes),
			})
		} else if p.storageMode() == "auto" {
			writeKeyring = false
			res.Warnings = append(res.Warnings, fmt.Sprintf("OS keyring read failed (%v); falling back to file-only storage", kerr))
		} else {
			return provider.SwitchResult{}, fmt.Errorf("read %s before switch: %w", targetKRSurface, kerr)
		}
	}
	if writeKeyring && slottedKeyring {
		if kraw, kerr := keyringGetUser(ctx, p.keyring, oppositeKRUser); kerr == nil {
			krPreExisted = true
			oppositeKRExisted = true
			bak, berr := p.vault.SaveBackup("journal", "agy", kraw)
			if berr != nil {
				return provider.SwitchResult{}, fmt.Errorf("backup %s: %w", oppositeKRSurface, berr)
			}
			surfaces = append(surfaces, store.SurfaceJournal{
				Surface:           oppositeKRSurface,
				Existed:           true,
				BackupPath:        bak,
				BeforeFingerprint: store.SHA256Hex(kraw),
			})
		} else if errors.Is(kerr, ErrKeyringNotFound) {
			surfaces = append(surfaces, store.SurfaceJournal{
				Surface: oppositeKRSurface,
				Existed: false,
			})
		} else if !errors.Is(kerr, ErrKeyringUnavailable) && p.storageMode() != "auto" {
			return provider.SwitchResult{}, fmt.Errorf("read %s before switch: %w", oppositeKRSurface, kerr)
		}
	}
	for _, mirror := range mirrors {
		if err := recordFileSurface("agy_mirror", mirror, true, fullBytes); err != nil {
			return provider.SwitchResult{}, err
		}
	}
	if err := recordFileSurface("agy_install_id", p.agyPaths.InstallIDFile, false, nil); err != nil {
		return provider.SwitchResult{}, err
	}
	if err := recordFileSurface("agy_settings", p.agyPaths.SettingsFile, false, nil); err != nil {
		return provider.SwitchResult{}, err
	}
	if p.agyPaths.OnboardingFile != "" {
		if err := recordFileSurface("agy_onboarding", p.agyPaths.OnboardingFile, false, nil); err != nil {
			return provider.SwitchResult{}, err
		}
	}

	journal := store.JournalEntry{
		Provider:   "agy",
		StartedAt:  p.clock(),
		TargetID:   targetID,
		OutgoingID: outgoingID,
		BackupGen:  backupGen,
		JournalGen: journalGen,
		Phase:      "mutating",
		Surfaces:   surfaces,
	}
	if err := p.vault.BeginJournal(journal); err != nil {
		return provider.SwitchResult{}, fmt.Errorf("begin journal: %w", err)
	}

	// Unified rollback shares the exact same path as crash recovery and clears
	// the journal ONLY when every surface restores cleanly.
	rollback := func(cause error) error {
		if rerr := p.recoverJournalLocked(ctx, journal, false); rerr != nil {
			return provider.RedactError(fmt.Errorf("%w (rollback incomplete, journal retained: %w)", cause, rerr), targetTF.Secrets()...)
		}
		return provider.RedactError(cause, targetTF.Secrets()...)
	}

	// 1. Write OS keyring (when active) + readback verification + clear opposite slot.
	if writeKeyring {
		if err := keyringSetUser(ctx, p.keyring, targetKRUser, keyringBytes); err != nil {
			if errors.Is(err, ErrKeyringUnavailable) && p.storageMode() == "auto" && !krPreExisted {
				writeKeyring = false
				res.Warnings = append(res.Warnings, "OS keyring unavailable; falling back to file-only storage")
			} else {
				return provider.SwitchResult{}, rollback(fmt.Errorf("write %s: %w", targetKRSurface, err))
			}
		}
	}
	if writeKeyring {
		readback, rerr := keyringGetUser(ctx, p.keyring, targetKRUser)
		if rerr != nil {
			return provider.SwitchResult{}, rollback(fmt.Errorf("verify %s readback: %w", targetKRSurface, rerr))
		}
		rbTF, perr := ParseTokenFile(readback)
		if perr != nil || !MatchesCompact(targetTF, rbTF) {
			return provider.SwitchResult{}, rollback(fmt.Errorf("%s readback did not match target account", targetKRSurface))
		}
		if slottedKeyring && oppositeKRExisted {
			if derr := keyringDeleteUser(ctx, p.keyring, oppositeKRUser); derr != nil && !errors.Is(derr, ErrKeyringNotFound) && !errors.Is(derr, ErrKeyringUnavailable) {
				return provider.SwitchResult{}, rollback(fmt.Errorf("clear %s: %w", oppositeKRSurface, derr))
			}
		}
	}

	// 2. Atomically write primary CLI token surface + existing mirrors (never generic gemini-cli files).
	// Write target files before removing opposite surface so agy never sees a missing token mid-cutover.
	if targetTF.Unified {
		if err := store.WriteFileAtomic(p.agyPaths.UnifiedCLITokenFile, fullBytes, 0o600); err != nil {
			return provider.SwitchResult{}, rollback(fmt.Errorf("write agy unified token file: %w", err))
		}
		for _, marker := range p.agyPaths.UnifiedSessionFiles() {
			if err := store.WriteFileAtomic(marker, []byte{}, 0o600); err != nil {
				return provider.SwitchResult{}, rollback(fmt.Errorf("write agy unified session marker: %w", err))
			}
		}
		if err := os.Remove(p.agyPaths.CLITokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return provider.SwitchResult{}, rollback(fmt.Errorf("remove legacy agy token file: %w", err))
		}
	} else {
		if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, fullBytes, 0o600); err != nil {
			return provider.SwitchResult{}, rollback(fmt.Errorf("write agy token file: %w", err))
		}
		for _, marker := range p.agyPaths.UnifiedSessionFiles() {
			if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
				return provider.SwitchResult{}, rollback(fmt.Errorf("remove agy unified session marker: %w", err))
			}
		}
		if p.agyPaths.UnifiedCLITokenFile != "" {
			if err := os.Remove(p.agyPaths.UnifiedCLITokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return provider.SwitchResult{}, rollback(fmt.Errorf("remove agy unified token file: %w", err))
			}
		}
	}
	for _, mirror := range mirrors {
		if err := store.WriteFileAtomic(mirror, fullBytes, 0o600); err != nil {
			return provider.SwitchResult{}, rollback(fmt.Errorf("write agy mirror %s: %w", mirror, err))
		}
	}

	// 3. Swap per-account installation_id.
	claimed := ClaimedInstallIDs(p.vault, reg.Accounts, targetID)
	installID, err := EnsureAccountInstallID(p.vault, targetID, p.agyPaths.InstallIDFile, claimed)
	if err != nil {
		return provider.SwitchResult{}, rollback(err)
	}
	if err := WriteInstallID(p.agyPaths.InstallIDFile, installID); err != nil {
		return provider.SwitchResult{}, rollback(fmt.Errorf("write installation_id: %w", err))
	}

	// 4. Sync settings.json gcp block and cache/onboarding.json tracks (preserving unrelated keys).
	if err := SyncSettingsJSON(p.agyPaths.SettingsFile, targetTF.CanonicalAuthMethod(), targetTF.ProjectID, targetTF.Region); err != nil {
		return provider.SwitchResult{}, rollback(fmt.Errorf("sync settings.json: %w", err))
	}
	if err := SyncOnboardingJSON(p.agyPaths.OnboardingFile, p.onboardingAuthMethods(reg, &targetTF)...); err != nil {
		return provider.SwitchResult{}, rollback(fmt.Errorf("sync onboarding.json: %w", err))
	}

	// 5. Commit registry (atomically bumping ActivationGen) and clear journal.
	targetRec.LastUsedAt = p.clock()
	reg.UpsertAccount(targetRec)
	reg.Activate("agy", targetID)
	if err := p.vault.SaveRegistry(reg); err != nil {
		return provider.SwitchResult{}, rollback(fmt.Errorf("save registry: %w", err))
	}
	if err := p.vault.CommitJournalFor("agy"); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("switch succeeded but clearing journal failed: %v", err))
	}
	return res, nil
}

// RecoverJournal heals an interrupted agy switch by re-reading the pending
// agy journal under lock (preventing TOCTOU) and reconciling against the
// vault's latest durably owned generation so a spent refresh token is never restored.
func (p *Provider) RecoverJournal(ctx context.Context, entry store.JournalEntry) error {
	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()
	livePending, err := p.vault.PendingJournalFor("agy")
	if err != nil {
		return err
	}
	if livePending == nil {
		return nil
	}
	_ = entry
	return p.recoverJournalLocked(ctx, *livePending, true)
}

func (p *Provider) recoverJournalLocked(ctx context.Context, entry store.JournalEntry, allowRollForward bool) error {
	if entry.Provider != "agy" {
		return nil
	}
	reg, _ := p.vault.LoadRegistry()

	// If SaveRegistry already committed TargetID and live surfaces match the
	// expected post-switch fingerprints, the switch succeeded and only journal
	// cleanup failed: roll forward instead of reverting live back to OutgoingID.
	if allowRollForward && reg != nil && entry.TargetID != "" && reg.Providers["agy"].ActiveID == entry.TargetID {
		if p.liveMatchesJournalTarget(ctx, entry) {
			return p.vault.CommitJournalFor("agy")
		}
	}

	// Check if outgoing account's vault generation advanced past entry.JournalGen.
	var reconciledFull, reconciledKR []byte
	var reconciledUnified bool
	if entry.OutgoingID != "" && reg != nil {
		if outRec, ok := reg.FindAccount("agy", entry.OutgoingID); ok {
			bestGen := store.ReconcileGeneration(outRec.Generation, entry.JournalGen)
			if bestGen > entry.JournalGen {
				if rawSnap, err := p.vault.ReadSnapshot("agy", entry.OutgoingID); err == nil {
					if env, err := ParseSnapshot(rawSnap); err == nil {
						if mb, err := MarshalTokenFile(env.Credential); err == nil {
							reconciledFull = mb
							reconciledUnified = env.Credential.Unified
							if p.keyring != nil && p.keyring.IsCompact() {
								if cb, cerr := CompactForWinCred(env.Credential); cerr == nil {
									reconciledKR = cb
								}
							} else {
								reconciledKR = mb
							}
						}
					}
				}
			}
		}
	}

	isAllowedSurfacePath := func(surface, path string) bool {
		clean := filepath.Clean(strings.TrimSpace(path))
		if clean == "" {
			return false
		}
		switch surface {
		case "agy_file":
			return clean == filepath.Clean(p.agyPaths.CLITokenFile)
		case "agy_unified_file":
			return p.agyPaths.UnifiedCLITokenFile != "" && clean == filepath.Clean(p.agyPaths.UnifiedCLITokenFile)
		case "agy_unified_session":
			for _, marker := range p.agyPaths.UnifiedSessionFiles() {
				if clean == filepath.Clean(marker) {
					return true
				}
			}
			return false
		case "agy_mirror":
			return (p.agyPaths.IDETokenFile != "" && clean == filepath.Clean(p.agyPaths.IDETokenFile)) ||
				(p.agyPaths.JetskiTokenFile != "" && clean == filepath.Clean(p.agyPaths.JetskiTokenFile))
		case "agy_install_id":
			return clean == filepath.Clean(p.agyPaths.InstallIDFile)
		case "agy_settings":
			return clean == filepath.Clean(p.agyPaths.SettingsFile)
		case "agy_onboarding":
			return p.agyPaths.OnboardingFile != "" && clean == filepath.Clean(p.agyPaths.OnboardingFile)
		default:
			return false
		}
	}

	var restoreErrs []error
	restoreFileSurface := func(surf store.SurfaceJournal, reconciled []byte) {
		if !isAllowedSurfacePath(surf.Surface, surf.Path) {
			restoreErrs = append(restoreErrs, fmt.Errorf("refuse journal recovery for unexpected %s path %q", surf.Surface, surf.Path))
			return
		}
		if len(reconciled) > 0 && surf.Existed {
			if err := store.WriteFileAtomic(surf.Path, reconciled, 0o600); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("restore %s (%s): %w", surf.Surface, surf.Path, err))
			}
			return
		}
		if surf.Existed && surf.BackupPath != "" {
			raw, err := p.vault.ReadBackup(surf.BackupPath)
			if err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("read backup for %s: %w", surf.Surface, err))
				return
			}
			if err := store.WriteFileAtomic(surf.Path, raw, 0o600); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("restore %s (%s): %w", surf.Surface, surf.Path, err))
			}
		} else if !surf.Existed && surf.Path != "" {
			if err := os.Remove(surf.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				restoreErrs = append(restoreErrs, fmt.Errorf("remove %s (%s): %w", surf.Surface, surf.Path, err))
			}
		}
	}

	for _, surf := range entry.Surfaces {
		switch surf.Surface {
		case "agy_file":
			if !reconciledUnified {
				restoreFileSurface(surf, reconciledFull)
			} else {
				restoreFileSurface(surf, nil)
			}
		case "agy_unified_file":
			if reconciledUnified {
				restoreFileSurface(surf, reconciledFull)
			} else {
				restoreFileSurface(surf, nil)
			}
		case "agy_mirror":
			restoreFileSurface(surf, reconciledFull)
		case "agy_unified_session", "agy_install_id", "agy_settings", "agy_onboarding":
			restoreFileSurface(surf, nil)
		case "agy_keyring", "agy_unified_keyring":
			if !p.useKeyring() {
				continue
			}
			krUser := KeyringUser
			useReconciled := len(reconciledKR) > 0 && !reconciledUnified
			if surf.Surface == "agy_unified_keyring" {
				krUser = KeyringUserUnified
				useReconciled = len(reconciledKR) > 0 && reconciledUnified
			}
			// Idempotent skip if keyring slot already matches pre-switch state
			// (e.g. Set failed before mutating or opposite slot was never created).
			if !useReconciled {
				if surf.Existed && surf.BeforeFingerprint != "" {
					if curKR, gerr := keyringGetUser(ctx, p.keyring, krUser); gerr == nil && store.SHA256Hex(curKR) == surf.BeforeFingerprint {
						continue
					}
				} else if !surf.Existed {
					if _, gerr := keyringGetUser(ctx, p.keyring, krUser); errors.Is(gerr, ErrKeyringNotFound) {
						continue
					}
				}
			}
			if useReconciled {
				if err := keyringSetUser(ctx, p.keyring, krUser, reconciledKR); err != nil && !errors.Is(err, ErrKeyringUnavailable) {
					restoreErrs = append(restoreErrs, fmt.Errorf("restore %s: %w", surf.Surface, err))
				}
			} else if surf.Existed && surf.BackupPath != "" {
				raw, err := p.vault.ReadBackup(surf.BackupPath)
				if err != nil {
					restoreErrs = append(restoreErrs, fmt.Errorf("read backup for %s: %w", surf.Surface, err))
					continue
				}
				if err := keyringSetUser(ctx, p.keyring, krUser, raw); err != nil && !errors.Is(err, ErrKeyringUnavailable) {
					restoreErrs = append(restoreErrs, fmt.Errorf("restore %s: %w", surf.Surface, err))
				}
			} else if !surf.Existed {
				if err := keyringDeleteUser(ctx, p.keyring, krUser); err != nil && !errors.Is(err, ErrKeyringNotFound) && !errors.Is(err, ErrKeyringUnavailable) {
					restoreErrs = append(restoreErrs, fmt.Errorf("clear %s: %w", surf.Surface, err))
				}
			}
		}
	}
	if len(restoreErrs) > 0 {
		// Retain journal on disk so doctor/rebuild surfaces the incomplete rollback.
		return errors.Join(restoreErrs...)
	}
	if reg != nil && entry.OutgoingID != "" && reg.Providers["agy"].ActiveID == entry.TargetID {
		reg.SetActive("agy", entry.OutgoingID)
		_ = p.vault.SaveRegistry(reg)
	}
	return p.vault.CommitJournalFor("agy")
}

func (p *Provider) liveMatchesJournalTarget(ctx context.Context, entry store.JournalEntry) bool {
	matchedAny := false
	var (
		targetLoaded bool
		targetTF     TokenFile
		targetOK     bool
	)
	loadTarget := func() (TokenFile, bool) {
		if targetLoaded {
			return targetTF, targetOK
		}
		targetLoaded = true
		if entry.TargetID == "" {
			return TokenFile{}, false
		}
		rawSnap, err := p.vault.ReadSnapshot("agy", entry.TargetID)
		if err != nil {
			return TokenFile{}, false
		}
		env, err := ParseSnapshot(rawSnap)
		if err != nil {
			return TokenFile{}, false
		}
		targetTF = env.Credential
		targetOK = true
		return targetTF, true
	}

	for _, surf := range entry.Surfaces {
		switch surf.Surface {
		case "agy_file", "agy_unified_file", "agy_unified_session":
			if surf.ExpectedAfterFingerprint == "" {
				if _, err := os.Lstat(surf.Path); !errors.Is(err, os.ErrNotExist) {
					return false
				}
				continue
			}
			raw, err := store.ReadFileNoFollow(surf.Path, 1<<20)
			if err != nil || store.SHA256Hex(raw) != surf.ExpectedAfterFingerprint {
				return false
			}
			matchedAny = true
		case "agy_keyring", "agy_unified_keyring":
			if !p.useKeyring() {
				continue
			}
			krUser := KeyringUser
			if surf.Surface == "agy_unified_keyring" {
				krUser = KeyringUserUnified
			}
			if surf.ExpectedAfterFingerprint == "" {
				_, err := keyringGetUser(ctx, p.keyring, krUser)
				if err == nil {
					return false
				}
				if !errors.Is(err, ErrKeyringNotFound) && !errors.Is(err, ErrKeyringUnavailable) {
					return false
				}
				continue
			}
			raw, err := keyringGetUser(ctx, p.keyring, krUser)
			if err != nil {
				if errors.Is(err, ErrKeyringUnavailable) {
					continue
				}
				return false
			}
			if store.SHA256Hex(raw) != surf.ExpectedAfterFingerprint {
				return false
			}
			matchedAny = true
		case "agy_settings":
			if tf, ok := loadTarget(); ok {
				if consistent, _ := CheckSettingsGCPConsistency(surf.Path, tf); !consistent {
					return false
				}
			}
		case "agy_onboarding":
			if tf, ok := loadTarget(); ok {
				if consistent, _ := CheckOnboardingConsistency(surf.Path, tf.CanonicalAuthMethod()); !consistent {
					return false
				}
			}
		case "agy_install_id":
			if entry.TargetID != "" {
				if wantRaw, err := p.vault.ReadSidecar("agy", entry.TargetID, "installation_id"); err == nil {
					wantID := strings.TrimSpace(string(wantRaw))
					if wantID != "" {
						gotID, rerr := ReadInstallID(surf.Path)
						if rerr != nil || strings.TrimSpace(gotID) != wantID {
							return false
						}
					}
				}
			}
		}
	}
	return matchedAny
}

// reconcileLiveForActive persists a fresher live antigravity-oauth-token back into
// accountID's vault snapshot when native agy refreshed its access or refresh token.
func (p *Provider) reconcileLiveForActive(ctx context.Context, accountID string) {
	liveTF, _, _, found, err := p.readLiveRaw(ctx)
	if err != nil || !found || liveTF.IsWiped() {
		return
	}
	curRaw, err := p.vault.ReadSnapshot("agy", accountID)
	if err != nil {
		return
	}
	curEnv, err := ParseSnapshot(curRaw)
	if err != nil {
		return
	}
	if liveTF.Token.AccessToken == curEnv.Credential.Token.AccessToken &&
		liveTF.Token.RefreshToken == curEnv.Credential.Token.RefreshToken {
		return
	}

	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return
	}
	liveTF, _, _, found, err = p.readLiveRaw(ctx)
	if err != nil || !found || liveTF.IsWiped() {
		return
	}
	if matchAccountID(liveTF, reg.Accounts) != accountID {
		return
	}
	rec, ok := reg.FindAccount("agy", accountID)
	if !ok {
		return
	}
	if _, serr := p.storeTokenLocked(reg, liveTF, rec.Alias, false); serr != nil {
		return
	}
	if updated, ok := reg.FindAccount("agy", accountID); ok && updated.Quarantined {
		updated.Quarantined = false
		updated.QuarantineMsg = ""
		updated.QuarantineAt = nil
		reg.UpsertAccount(updated)
	}
	_ = p.vault.SaveRegistry(reg)
}

// Login runs isolated agy login in a temporary HOME and imports the captured account.
func (p *Provider) Login(ctx context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	in := p.stdin
	if in == nil {
		in = os.Stdin
	}
	out := p.stdout
	if out == nil {
		out = os.Stdout
	}
	errOut := p.stderr
	if errOut == nil {
		errOut = os.Stderr
	}
	tf, err := isolatedNativeLoginWithSeed(ctx, p.agyBin, &p.agyPaths, in, out, errOut)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if opts.GCP {
		tf.AuthMethod = AuthMethodGCP
		if strings.TrimSpace(opts.ProjectID) != "" {
			tf.ProjectID = strings.TrimSpace(opts.ProjectID)
		}
		if strings.TrimSpace(opts.Region) != "" {
			tf.Region = strings.TrimSpace(opts.Region)
		} else if tf.Region == "" {
			tf.Region = "global"
		}
	}

	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return store.AccountRecord{}, err
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
		return store.AccountRecord{}, err
	}
	rec, err := p.storeTokenLocked(reg, tf, opts.Alias, false)
	if err == nil {
		err = p.vault.SaveRegistry(reg)
	}
	if err == nil {
		_ = SyncOnboardingJSON(p.agyPaths.OnboardingFile, p.onboardingAuthMethods(reg, &tf)...)
	}
	_ = sessLock.Unlock()
	_ = toolLock.Unlock()
	if err != nil {
		return store.AccountRecord{}, err
	}
	if opts.Activate {
		if _, serr := p.Switch(ctx, rec.ID, provider.SwitchOptions{}); serr != nil {
			return rec, serr
		}
	}
	return rec, nil
}

// FetchQuota fetches normalized remaining-percentage quota for acct using the
// UsageCache lease. Active accounts prefer the zero-API-call local `agy usage --json`
// fast path; inactive accounts use isolated per-account HTTP transports.
func (p *Provider) FetchQuota(ctx context.Context, acct store.AccountRecord, isActive bool) (provider.QuotaSnapshot, error) {
	return p.FetchQuotaWithForce(ctx, acct, isActive, false)
}

func (p *Provider) freshnessFloor() time.Duration {
	floor := provider.DefaultAgyFreshness
	if p.settings.UsageFreshnessSec > 0 {
		if custom := time.Duration(p.settings.UsageFreshnessSec) * time.Second; custom > floor {
			floor = custom
		}
	}
	return floor
}

// isPoisonedConsumerSnapshot reports whether a cached consumer snapshot only
// contains synthetic untracked per-model buckets (all Window == "other", e.g.
// "All Models" from an agy v1.6.1 unified consumer token fetched before subhop
// sent X-Aicode-Account-Track: consumer).
func isPoisonedConsumerSnapshot(snap *provider.QuotaSnapshot) bool {
	if snap == nil || len(snap.Buckets) == 0 {
		return false
	}
	for _, b := range snap.Buckets {
		if b.Window != "other" {
			return false
		}
	}
	return len(snap.Buckets) > 4 || strings.EqualFold(strings.TrimSpace(snap.Buckets[0].Group), "All Models")
}

func sanitizePoisonedConsumerSnapshot(acct store.AccountRecord, snap provider.QuotaSnapshot) provider.QuotaSnapshot {
	if (strings.TrimSpace(acct.AuthMethod) == "" || acct.AuthMethod == AuthMethodConsumer) && isPoisonedConsumerSnapshot(&snap) {
		snap.Buckets = nil
		snap.BindingRemPct = nil
		snap.LimitingGroup = ""
		snap.Stale = true
		if strings.TrimSpace(snap.Error) == "" {
			snap.Error = "cached untracked model dump awaiting refresh"
		}
	}
	return snap
}

// FetchQuotaWithForce allows callers to bypass the freshness and backoff floors on explicit refresh.
func (p *Provider) FetchQuotaWithForce(ctx context.Context, acct store.AccountRecord, isActive, force bool) (provider.QuotaSnapshot, error) {
	key := provider.CacheKey("agy", acct.ID)
	floor := p.freshnessFloor()
	reserveForce := force
	if !reserveForce && acct.AuthMethod == AuthMethodGCP && strings.TrimSpace(acct.Plan) == "" {
		// Upgrade path: a legacy cache entry written before PayGo tier discovery
		// has an empty Plan and synthetic 100% per-model buckets. Force one
		// tier-classification fetch unless backoff is currently active.
		if entry, ok, peekErr := p.cache.Peek(ctx, key); peekErr == nil && ok &&
			entry.LastGood != nil && strings.TrimSpace(entry.LastGood.Plan) == "" &&
			(entry.BackoffUntil == nil || !p.clock().Before(*entry.BackoffUntil)) {
			reserveForce = true
		}
	}
	if !reserveForce && (strings.TrimSpace(acct.AuthMethod) == "" || acct.AuthMethod == AuthMethodConsumer) {
		// Upgrade path: a cache entry written before X-Aicode-Account-Track: consumer
		// support has synthetic "All Models" per-model buckets (all Window == "other").
		// Force one immediate refresh unless backoff is currently active.
		if entry, ok, peekErr := p.cache.Peek(ctx, key); peekErr == nil && ok &&
			isPoisonedConsumerSnapshot(entry.LastGood) &&
			(entry.BackoffUntil == nil || !p.clock().Before(*entry.BackoffUntil)) {
			reserveForce = true
		}
	}
	toFetch, cached, lease, err := p.cache.Reserve(ctx, []string{key}, floor, reserveForce)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	if len(toFetch) == 0 {
		if snap, ok := cached[key]; ok {
			snap.Source = "cache"
			if isPayGoPlan(acct.Plan) || isPayGoPlan(snap.Plan) {
				snap = sanitizePayGoSnapshot(snap)
			} else {
				snap = sanitizePoisonedConsumerSnapshot(acct, snap)
			}
			return snap, nil
		}
		errMsg := "quota fetch deferred by cache lease or rate-limit backoff"
		var backoff *time.Time
		if entry, ok, peekErr := p.cache.Peek(ctx, key); peekErr == nil && ok {
			if strings.TrimSpace(entry.LastError) != "" {
				errMsg = entry.LastError
			}
			if entry.BackoffUntil != nil && p.clock().Before(*entry.BackoffUntil) {
				backoff = entry.BackoffUntil
			}
		}
		return provider.QuotaSnapshot{
			Provider:     "agy",
			AccountID:    acct.ID,
			Plan:         acct.Plan,
			Source:       "cache",
			Stale:        true,
			Error:        errMsg,
			BackoffUntil: backoff,
		}, nil
	}

	now := p.clock()
	var snap provider.QuotaSnapshot
	var fetchErr error

	if isActive {
		p.reconcileLiveForActive(ctx, acct.ID)
	}

	if isPayGoPlan(acct.Plan) {
		snap, fetchErr = p.fetchPayGoHealthWithRefresh(ctx, acct.ID, now)
	} else if isActive && p.agyBin != "" && (acct.AuthMethod != AuthMethodGCP || strings.TrimSpace(acct.Plan) != "") {
		// Bound the local `agy usage --json` subprocess so a slow CLI invocation
		// leaves enough remaining context budget for the fast remote API fallback.
		tryCLI := true
		cliBudget := 5 * time.Second
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			rem := time.Until(deadline)
			if rem < 2*time.Second {
				tryCLI = false
			} else if half := rem / 2; half < cliBudget {
				cliBudget = half
			}
		}
		if tryCLI {
			cliCtx, cliCancel := context.WithTimeout(ctx, cliBudget)
			snap, fetchErr = FetchActiveUsageCLI(cliCtx, p.agyBin, acct.ID, now)
			cliCancel()
		} else {
			fetchErr = errors.New("insufficient remaining budget for CLI fast path")
		}
		if fetchErr != nil && !errors.Is(ctx.Err(), context.Canceled) {
			// Fall back to remote API with silent access_token refresh (e.g. older or slow agy CLI).
			remoteSnap, remoteErr := p.fetchRemoteQuotaWithRefresh(ctx, acct.ID, now)
			if remoteErr == nil {
				snap = remoteSnap
				fetchErr = nil
			} else {
				// Surface the remote error (e.g. HTTP 429 Retry-After or OAuth discovery failure)
				// instead of masking it behind older CLI exit status 2.
				fetchErr = remoteErr
			}
		}
	} else {
		snap, fetchErr = p.fetchRemoteQuotaWithRefresh(ctx, acct.ID, now)
	}
	if fetchErr == nil && snap.Plan == "" {
		snap.Plan = acct.Plan
	}
	if fetchErr == nil && snap.Plan != "" && !strings.EqualFold(strings.TrimSpace(acct.Plan), strings.TrimSpace(snap.Plan)) {
		p.persistAccountPlan(ctx, acct.ID, snap.Plan)
	}

	// Persist cache lease updates with a short detached timeout so an expired caller
	// context never strands a 30s lease or drops a completed snapshot.
	cacheCtx, cacheCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cacheCancel()

	if fetchErr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			_ = p.cache.ReleaseLease(cacheCtx, key, lease)
			if prev, ok := cached[key]; ok {
				prev.Stale = true
				prev.Error = fetchErr.Error()
				if isPayGoPlan(acct.Plan) || isPayGoPlan(prev.Plan) {
					prev = sanitizePayGoSnapshot(prev)
				} else {
					prev = sanitizePoisonedConsumerSnapshot(acct, prev)
				}
				return prev, fetchErr
			}
			return provider.QuotaSnapshot{Provider: "agy", AccountID: acct.ID, Plan: acct.Plan, Error: fetchErr.Error(), FetchedAt: now}, fetchErr
		}
		var httpErr *quotaHTTPError
		is429 := false
		var retryAfter time.Duration
		if errors.As(fetchErr, &httpErr) && httpErr.Status == 429 {
			is429 = true
			retryAfter = httpErr.RetryAfter
		}
		_ = p.cache.RecordFailure(cacheCtx, key, lease, fetchErr.Error(), is429, retryAfter)
		if prev, ok := cached[key]; ok {
			prev.Stale = true
			prev.Error = fetchErr.Error()
			if isPayGoPlan(acct.Plan) || isPayGoPlan(prev.Plan) {
				prev = sanitizePayGoSnapshot(prev)
			} else {
				prev = sanitizePoisonedConsumerSnapshot(acct, prev)
			}
			return prev, fetchErr
		}
		return provider.QuotaSnapshot{Provider: "agy", AccountID: acct.ID, Plan: acct.Plan, Error: fetchErr.Error(), FetchedAt: now}, fetchErr
	}

	_ = p.cache.RecordSuccess(cacheCtx, key, lease, snap, floor)
	return snap, nil
}

func (p *Provider) refreshAndPersistToken(ctx context.Context, accountID string, env SnapshotEnvelope, cur TokenFile) (TokenFile, error) {
	if strings.TrimSpace(cur.Token.RefreshToken) == "" {
		return TokenFile{}, errors.New("missing refresh_token (re-auth needed)")
	}
	oc, derr := DiscoverOAuthClientForToken(p.agyBin, cur)
	if derr != nil {
		return TokenFile{}, derr
	}
	client, cleanup := p.quota.newIsolatedClient()
	refreshed, rfErr := RefreshAccessToken(ctx, client, p.quota.tokenURL, cur, oc)
	cleanup()
	if rfErr != nil {
		return TokenFile{}, rfErr
	}
	p.persistRefreshedSnapshot(ctx, accountID, env, refreshed)
	return refreshed, nil
}

// fetchPayGoHealthWithRefresh validates (and proactively refreshes if expired) a GCP
// Pay-As-You-Go account without calling retrieveUserQuotaSummary, whose synthetic 100%
// buckets would otherwise misclassify paid PayGo capacity as free subscription quota.
func (p *Provider) fetchPayGoHealthWithRefresh(ctx context.Context, accountID string, now time.Time) (provider.QuotaSnapshot, error) {
	raw, err := p.vault.ReadSnapshot("agy", accountID)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	env, err := ParseSnapshot(raw)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	tf := env.Credential
	if tf.IsWiped() {
		return provider.QuotaSnapshot{}, errors.New("no access token (re-auth needed)")
	}
	if strings.TrimSpace(tf.Token.AccessToken) == "" || tf.IsExpired(now.Add(60*time.Second)) {
		if _, rerr := p.refreshAndPersistToken(ctx, accountID, env, tf); rerr != nil {
			return provider.QuotaSnapshot{}, rerr
		}
	}
	return provider.QuotaSnapshot{
		Provider:  "agy",
		AccountID: accountID,
		Plan:      PlanPayGo,
		Source:    PlanPayGo,
		FetchedAt: now.UTC(),
	}, nil
}

func (p *Provider) fetchRemoteQuotaWithRefresh(ctx context.Context, accountID string, now time.Time) (provider.QuotaSnapshot, error) {
	raw, err := p.vault.ReadSnapshot("agy", accountID)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	env, err := ParseSnapshot(raw)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	tf := env.Credential

	refreshedAlready := false
	// IsExpired already applies a 60s skew buffer; adding 60s refreshes proactively within 2m of expiry.
	if strings.TrimSpace(tf.Token.AccessToken) == "" || tf.IsExpired(now.Add(60*time.Second)) {
		refreshed, rerr := p.refreshAndPersistToken(ctx, accountID, env, tf)
		if rerr != nil {
			return provider.QuotaSnapshot{}, rerr
		}
		tf = refreshed
		refreshedAlready = true
	}

	snap, err := p.quota.FetchRemoteQuota(ctx, accountID, tf, now)
	if err != nil && !refreshedAlready {
		var httpErr *quotaHTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusUnauthorized {
			refreshed, rerr := p.refreshAndPersistToken(ctx, accountID, env, tf)
			if rerr != nil {
				return provider.QuotaSnapshot{}, rerr
			}
			return p.quota.FetchRemoteQuota(ctx, accountID, refreshed, now)
		}
	}
	return snap, err
}

// persistRefreshedSnapshot atomically stores a silently refreshed access_token
// back to the slot's encrypted snapshot without touching live credentials or
// clobbering a concurrent switch.
func (p *Provider) persistRefreshedSnapshot(ctx context.Context, slotID string, origEnv SnapshotEnvelope, refreshed TokenFile) {
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = toolLock.Unlock() }()

	curRaw, err := p.vault.ReadSnapshot("agy", slotID)
	if err != nil {
		return
	}
	curEnv, err := ParseSnapshot(curRaw)
	if err != nil || curEnv.Generation != origEnv.Generation {
		return
	}
	updated := curEnv
	updated.Credential = refreshed
	updated.CapturedAt = p.clock()
	rawSnap, err := json.Marshal(updated)
	if err != nil {
		return
	}
	_ = p.vault.WriteSnapshot("agy", slotID, rawSnap)
}

// persistAccountPlan saves an authoritatively discovered plan (e.g. "paygo" or
// "standard" from loadCodeAssist) onto the registry record without touching live
// credentials.
func (p *Provider) persistAccountPlan(ctx context.Context, slotID, plan string) {
	plan = strings.TrimSpace(plan)
	if plan == "" {
		return
	}
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = toolLock.Unlock() }()

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return
	}
	rec, ok := reg.FindAccount("agy", slotID)
	if !ok || strings.EqualFold(strings.TrimSpace(rec.Plan), plan) {
		return
	}
	rec.Plan = plan
	reg.UpsertAccount(rec)
	_ = p.vault.SaveRegistry(reg)
}

// RebuildAccountFromSnapshot reconstructs an AccountRecord from an authoritative snapshot.
func (p *Provider) RebuildAccountFromSnapshot(id string, plaintext []byte) (store.AccountRecord, error) {
	env, err := ParseSnapshot(plaintext)
	if err != nil {
		return store.AccountRecord{}, err
	}
	tf := env.Credential
	if tf.IsWiped() {
		return store.AccountRecord{}, errors.New("snapshot contains empty tokens")
	}
	slotID := id
	if slotID == "" {
		slotID = env.SlotID
	}
	if slotID == "" {
		slotID = DeriveSlotID(tf)
	}
	now := p.clock()
	ts := env.CapturedAt
	if ts.IsZero() {
		ts = now
	}
	return store.AccountRecord{
		ID:          slotID,
		Provider:    "agy",
		Email:       tf.Email(),
		Subject:     tf.Subject(),
		AuthMethod:  tf.CanonicalAuthMethod(),
		ProjectID:   strings.TrimSpace(tf.ProjectID),
		Region:      strings.TrimSpace(tf.Region),
		Plan:        normalizeTier(tf.UserTier, tf.TierDisplayName),
		Fingerprint: tf.Fingerprint(),
		Generation:  env.Generation,
		AddedAt:     ts,
		LastUsedAt:  ts,
	}, nil
}

// DoctorPermissionTargets exposes Antigravity local token files for `doctor --fix`.
func (p *Provider) DoctorPermissionTargets() []provider.DoctorPermissionTarget {
	targets := []provider.DoctorPermissionTarget{
		{Path: p.agyPaths.CLITokenFile, Mode: 0o600},
	}
	if p.agyPaths.UnifiedCLITokenFile != "" {
		targets = append(targets, provider.DoctorPermissionTarget{Path: p.agyPaths.UnifiedCLITokenFile, Mode: 0o600})
	}
	for _, marker := range p.agyPaths.UnifiedSessionFiles() {
		targets = append(targets, provider.DoctorPermissionTarget{Path: marker, Mode: 0o600})
	}
	if p.agyPaths.OnboardingFile != "" {
		targets = append(targets, provider.DoctorPermissionTarget{Path: p.agyPaths.OnboardingFile, Mode: 0o600})
	}
	return targets
}

// DoctorLockTargets exposes Antigravity local locks for `doctor --fix`.
func (p *Provider) DoctorLockTargets() []provider.DoctorLockTarget {
	return nil
}

// ReconcileQuarantinedLive reconciles healthy live agy credentials and clears false quarantine.
// It never clears quarantine when live credentials are unchanged and access token is expired.
func (p *Provider) ReconcileQuarantinedLive(ctx context.Context, accountID string) (bool, error) {
	liveTF, _, drift, found, err := p.readLiveRaw(ctx)
	if err != nil || !found || drift || liveTF.IsWiped() {
		return false, nil
	}
	if liveTF.IsExpired(p.clock()) && strings.TrimSpace(liveTF.Token.RefreshToken) == "" {
		return false, nil
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return false, err
	}
	if matchAccountID(liveTF, reg.Accounts) != accountID {
		return false, nil
	}
	rec, ok := reg.FindAccount("agy", accountID)
	if !ok || !rec.Quarantined {
		return false, nil
	}
	p.reconcileLiveForActive(ctx, accountID)
	after, err := p.vault.LoadRegistry()
	if err != nil {
		return false, err
	}
	if updated, ok := after.FindAccount("agy", accountID); ok && !updated.Quarantined {
		return true, nil
	}
	// If live token matched saved bytes unchanged, only clear quarantine when live holds
	// a provably valid, unexpired access token.
	if liveTF.IsExpired(p.clock()) || strings.TrimSpace(liveTF.Token.AccessToken) == "" {
		return false, nil
	}

	toolLock, sessLock, err := p.acquireLocks(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		_ = sessLock.Unlock()
		_ = toolLock.Unlock()
	}()
	curReg, err := p.vault.LoadRegistry()
	if err != nil {
		return false, err
	}
	curRec, ok := curReg.FindAccount("agy", accountID)
	if !ok || !curRec.Quarantined {
		return false, nil
	}
	curRec.Quarantined = false
	curRec.QuarantineMsg = ""
	curRec.QuarantineAt = nil
	curReg.UpsertAccount(curRec)
	if err := p.vault.SaveRegistry(curReg); err != nil {
		return false, err
	}
	return true, nil
}

// Doctor runs read-only health checks for Antigravity state, permissions, drift, and processes.
func (p *Provider) Doctor(ctx context.Context, reg *store.Registry) []provider.DoctorCheck {
	var checks []provider.DoctorCheck

	// 1. Token file permissions & symlink safety (handles both unified v1.5.31+ and legacy layouts).
	tokenPath := p.agyPaths.CLITokenFile
	tokenLabel := "antigravity-oauth-token"
	unifiedSessionFail := false
	for _, marker := range p.agyPaths.UnifiedSessionFiles() {
		if sinfo, serr := os.Lstat(marker); serr == nil {
			if sinfo.Mode()&os.ModeSymlink != 0 {
				checks = append(checks, provider.DoctorCheck{
					Name:        "agy.token_file",
					Status:      "fail",
					Detail:      filepath.Base(marker) + " is a symlink",
					Remediation: "replace symlink with a regular 0600 file or re-switch with `subhop use --provider agy <account>`",
				})
				unifiedSessionFail = true
			} else if !unifiedSessionFail {
				tokenPath = p.agyPaths.UnifiedCLITokenFile
				tokenLabel = "antigravity-oauth-token-unified"
			}
		}
	}
	if !unifiedSessionFail {
		if info, err := os.Lstat(tokenPath); err == nil {
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				checks = append(checks, provider.DoctorCheck{
					Name:        "agy.token_file",
					Status:      "fail",
					Detail:      tokenLabel + " is a symlink",
					Remediation: "replace symlink with a regular 0600 file",
				})
			case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
				checks = append(checks, provider.DoctorCheck{
					Name:        "agy.token_file",
					Status:      "warn",
					Detail:      fmt.Sprintf("%s permissions %04o are too permissive", tokenLabel, info.Mode().Perm()),
					Remediation: fmt.Sprintf("chmod 600 %s", tokenPath),
				})
			default:
				checks = append(checks, provider.DoctorCheck{
					Name:   "agy.token_file",
					Status: "ok",
					Detail: fmt.Sprintf("%s regular file (%04o)", tokenLabel, info.Mode().Perm()),
				})
			}
		} else if errors.Is(err, os.ErrNotExist) {
			detail := tokenLabel + " not present"
			if tokenPath == p.agyPaths.UnifiedCLITokenFile {
				detail = "orphaned unified session marker without antigravity-oauth-token-unified"
			}
			checks = append(checks, provider.DoctorCheck{
				Name:        "agy.token_file",
				Status:      "warn",
				Detail:      detail,
				Remediation: "run `agy` to login or `subhop use --provider agy <account>`",
			})
		} else {
			checks = append(checks, provider.DoctorCheck{
				Name:   "agy.token_file",
				Status: "fail",
				Detail: err.Error(),
			})
		}
		if tokenPath == p.agyPaths.UnifiedCLITokenFile && p.agyPaths.UnifiedSessionMarker != "" {
			if _, uerr := os.Lstat(tokenPath); uerr == nil {
				if _, merr := os.Lstat(p.agyPaths.UnifiedSessionMarker); errors.Is(merr, os.ErrNotExist) {
					checks = append(checks, provider.DoctorCheck{
						Name:        "agy.unified_session_markers",
						Status:      "warn",
						Detail:      "missing antigravity-unified-session marker (agy v1.5.32+ requires it to detect unified login)",
						Remediation: "re-switch with `subhop use --provider agy <account>` to write both unified session markers",
					})
				}
			}
		}
		if tokenPath == p.agyPaths.CLITokenFile && p.agyPaths.UnifiedCLITokenFile != "" {
			if uinfo, uerr := os.Lstat(p.agyPaths.UnifiedCLITokenFile); uerr == nil {
				if uinfo.Mode()&os.ModeSymlink != 0 {
					checks = append(checks, provider.DoctorCheck{
						Name:        "agy.unified_token_file",
						Status:      "fail",
						Detail:      "antigravity-oauth-token-unified is a symlink",
						Remediation: "remove symlink and re-switch with `subhop use --provider agy <account>`",
					})
				} else {
					checks = append(checks, provider.DoctorCheck{
						Name:        "agy.unified_token_file",
						Status:      "warn",
						Detail:      "orphaned antigravity-oauth-token-unified present without unified session marker",
						Remediation: "re-switch with `subhop use --provider agy <account>` to clean up stale token surfaces",
					})
				}
			}
		}
	}

	// 2. Live credential + keyring/file split-brain + expiry + settings.json GCP sync.
	var accts []store.AccountRecord
	if reg != nil {
		accts = reg.Accounts
	}
	tf, src, drift, found, lerr := p.readLiveRaw(ctx)
	switch {
	case lerr != nil:
		checks = append(checks, provider.DoctorCheck{Name: "agy.live_auth", Status: "fail", Detail: lerr.Error()})
	case !found:
		checks = append(checks, provider.DoctorCheck{Name: "agy.live_auth", Status: "warn", Detail: "no live agy credentials found"})
	default:
		if drift {
			checks = append(checks, provider.DoctorCheck{
				Name:        "agy.keyring_drift",
				Status:      "warn",
				Detail:      "OS keyring and antigravity-oauth-token file disagree",
				Remediation: "run `subhop use --provider agy <account> --force` to resync both stores",
			})
		} else {
			checks = append(checks, provider.DoctorCheck{
				Name:   "agy.keyring_drift",
				Status: "ok",
				Detail: fmt.Sprintf("live source=%s (no drift)", src),
			})
		}
		if p.useKeyring() {
			if _, slotted := p.keyring.(SlottedKeyring); slotted {
				if unifiedActive, uerr := p.agyPaths.UnifiedSessionActive(); uerr == nil {
					if unifiedActive {
						if _, kerr := keyringGetUser(ctx, p.keyring, KeyringUserUnified); errors.Is(kerr, ErrKeyringNotFound) {
							if _, lerr := keyringGetUser(ctx, p.keyring, KeyringUser); lerr == nil {
								checks = append(checks, provider.DoctorCheck{
									Name:        "agy.unified_keyring",
									Status:      "warn",
									Detail:      "unified session active with token in legacy keyring slot instead of gemini/antigravity-unified",
									Remediation: "run `subhop use --provider agy <account>` to migrate to the unified keyring slot",
								})
							}
						}
					} else if _, kerr := keyringGetUser(ctx, p.keyring, KeyringUserUnified); kerr == nil {
						checks = append(checks, provider.DoctorCheck{
							Name:        "agy.unified_keyring",
							Status:      "warn",
							Detail:      "orphaned OS keyring slot gemini/antigravity-unified present during legacy session",
							Remediation: "run `subhop use --provider agy <account>` to clean up stale keyring slots",
						})
					}
				}
			}
		}
		if tf.IsExpired(p.clock()) {
			status := "warn"
			msg := "access token expired (refresh_token present)"
			if strings.TrimSpace(tf.Token.RefreshToken) == "" {
				status = "fail"
				msg = "access token expired and refresh_token missing"
			}
			checks = append(checks, provider.DoctorCheck{Name: "agy.token_expiry", Status: status, Detail: msg})
		} else {
			checks = append(checks, provider.DoctorCheck{Name: "agy.token_expiry", Status: "ok", Detail: "access token valid"})
		}
		if ok, detail := CheckSettingsGCPConsistency(p.agyPaths.SettingsFile, tf); ok {
			checks = append(checks, provider.DoctorCheck{Name: "agy.settings_gcp", Status: "ok", Detail: detail})
		} else {
			checks = append(checks, provider.DoctorCheck{
				Name:        "agy.settings_gcp",
				Status:      "warn",
				Detail:      detail,
				Remediation: "re-run `subhop use --provider agy <account>` to sync settings.json",
			})
		}
		matchedID := matchAccountID(tf, accts)
		if reg != nil {
			if activeID := reg.Providers["agy"].ActiveID; activeID != "" {
				if matchedID != activeID {
					detail := fmt.Sprintf("native antigravity-oauth-token does not match active slot %s (possible clobber by unmanaged running agy process or external login)", activeID)
					if matchedID != "" {
						detail = fmt.Sprintf("native antigravity-oauth-token holds slot %s instead of active slot %s (possible clobber by unmanaged running agy refresh)", matchedID, activeID)
					}
					checks = append(checks, provider.DoctorCheck{
						Name:        "agy.active_drift",
						Status:      "warn",
						Detail:      detail,
						Remediation: "run `subhop use --provider agy <account> --force` to restore native token, and launch sessions with `subhop run agy` to prevent clobbering",
					})
				} else {
					checks = append(checks, provider.DoctorCheck{
						Name:   "agy.active_drift",
						Status: "ok",
						Detail: fmt.Sprintf("native antigravity-oauth-token matches active slot %s", activeID),
					})
				}
			}
		}
	}

	// 2b. Onboarding / Terms of Service track consistency across saved & live accounts.
	var liveOnboardingPtr *TokenFile
	if lerr == nil && found && !tf.IsWiped() {
		liveOnboardingPtr = &tf
	}
	onboardingMethods := p.onboardingAuthMethods(reg, liveOnboardingPtr)
	if p.agyPaths.OnboardingFile != "" {
		if err := store.CheckRegularOrAbsent(p.agyPaths.OnboardingFile); err != nil {
			checks = append(checks, provider.DoctorCheck{
				Name:        "agy.onboarding",
				Status:      "fail",
				Detail:      fmt.Sprintf("invalid onboarding.json: %v", err),
				Remediation: "replace symlinked or non-regular cache/onboarding.json and run `subhop doctor --fix`",
			})
		} else if len(onboardingMethods) > 0 {
			if ok, detail := CheckOnboardingConsistency(p.agyPaths.OnboardingFile, onboardingMethods...); ok {
				checks = append(checks, provider.DoctorCheck{Name: "agy.onboarding", Status: "ok", Detail: detail})
			} else {
				checks = append(checks, provider.DoctorCheck{
					Name:        "agy.onboarding",
					Status:      "warn",
					Detail:      detail,
					Remediation: "run `subhop doctor --fix` or `subhop use --provider agy <account>` to sync cache/onboarding.json",
				})
			}
		}
	}

	// 3. Keyring bypass markers.
	if markers := p.agyPaths.ActiveBypassMarkers(); len(markers) > 0 {
		checks = append(checks, provider.DoctorCheck{
			Name:   "agy.bypass_markers",
			Status: "warn",
			Detail: fmt.Sprintf("%d antigravity-keyring-unavailable marker(s) active (file fallback forced)", len(markers)),
		})
	} else {
		checks = append(checks, provider.DoctorCheck{Name: "agy.bypass_markers", Status: "ok", Detail: "no keyring bypass markers"})
	}

	// 4. installation_id presence.
	if iid, err := ReadInstallID(p.agyPaths.InstallIDFile); err != nil {
		checks = append(checks, provider.DoctorCheck{Name: "agy.installation_id", Status: "fail", Detail: err.Error()})
	} else if iid == "" {
		checks = append(checks, provider.DoctorCheck{Name: "agy.installation_id", Status: "warn", Detail: "installation_id absent"})
	} else {
		checks = append(checks, provider.DoctorCheck{Name: "agy.installation_id", Status: "ok", Detail: "present"})
	}

	// 5. Pending crash journal for agy.
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil {
		checks = append(checks, provider.DoctorCheck{Name: "agy.journal", Status: "fail", Detail: err.Error()})
	} else if pending != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "agy.journal",
			Status:      "warn",
			Detail:      fmt.Sprintf("pending switch journal for target %s", pending.TargetID),
			Remediation: "run `subhop use --provider agy <account>` to trigger automatic journal recovery",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{Name: "agy.journal", Status: "ok", Detail: "no pending journal"})
	}

	// 6. Desktop / Hub status.
	ds := p.desktop.Detect(ctx)
	if ds.DesktopRunning || ds.HubRunning {
		checks = append(checks, provider.DoctorCheck{
			Name:   "agy.desktop_hub",
			Status: "warn",
			Detail: fmt.Sprintf("running processes detected (desktop=%v, hub=%v)", ds.DesktopRunning, ds.HubRunning),
		})
	} else {
		checks = append(checks, provider.DoctorCheck{Name: "agy.desktop_hub", Status: "ok", Detail: "no conflicting Desktop/Hub process running"})
	}

	return checks
}

// SupportsRun reports that agy supports isolated anti-clobber `subhop run` sessions.
func (p *Provider) SupportsRun() bool { return true }

func describeAccount(rec store.AccountRecord) string {
	if rec.Alias != "" && rec.Email != "" {
		return fmt.Sprintf("%s (%s)", rec.Alias, rec.Email)
	}
	if rec.Email != "" {
		return rec.Email
	}
	return rec.ID
}
