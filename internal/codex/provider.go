package codex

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
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	surfaceAuthFile = "codex_auth_file"
	surfaceKeyring  = "codex_keyring"
)

// Provider implements provider.Provider and provider.ForceQuotaFetcher for OpenAI Codex CLI.
type Provider struct {
	paths            config.Paths
	vault            *store.Vault
	settings         config.Settings
	usageCache       *provider.UsageCache
	keyring          Keyring
	httpClient       *http.Client
	codexBin         string
	tokenURL         string
	usageURL         string
	oauthClientID    string
	userAgent        string
	envLookup        func(string) (string, bool)
	envList          func() []string
	now              func() time.Time
	stdin            io.Reader
	stdout           io.Writer
	stderr           io.Writer
	lockTimeout      time.Duration
	writeFileAtomic  func(string, []byte, os.FileMode) error
	afterRefreshPOST func() error
}

var _ provider.Provider = (*Provider)(nil)

// New creates an OpenAI Codex Provider wired to paths, vault, and settings.
func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider {
	settings = settings.Normalize()
	return &Provider{
		paths:           paths,
		vault:           vault,
		settings:        settings,
		usageCache:      provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		keyring:         newPlatformKeyring(),
		httpClient:      &http.Client{Timeout: RefreshHTTPTimeout},
		codexBin:        "codex",
		tokenURL:        DefaultTokenURL,
		usageURL:        DefaultUsageURL,
		oauthClientID:   DefaultOAuthClientID,
		userAgent:       DefaultCodexUserAgent,
		envLookup:       os.LookupEnv,
		envList:         os.Environ,
		now:             time.Now,
		stdin:           os.Stdin,
		stdout:          os.Stdout,
		stderr:          os.Stderr,
		lockTimeout:     lock.DefaultLockTimeout,
		writeFileAtomic: store.WriteFileAtomic,
	}
}

// Name returns the canonical provider name ("codex").
func (p *Provider) Name() string { return ProviderName }

// SetVersion configures an honest User-Agent header ("subhop/<version>") for
// all Codex OAuth and usage HTTP requests.
func (p *Provider) SetVersion(ver string) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ver), "v"))
	if v == "" {
		v = "dev"
	}
	p.userAgent = "subhop/" + v
}

func (p *Provider) userAgentHeader() string {
	if p != nil && strings.TrimSpace(p.userAgent) != "" {
		return p.userAgent
	}
	return DefaultCodexUserAgent
}

// SupportsRun reports that Codex supports isolated parallel `subhop run codex` sessions.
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

func (p *Provider) codexPaths() CodexPaths {
	return ResolveCodexPaths(p.paths.Home, p.envLookup)
}

func (p *Provider) acquireCodexAuthLock(ctx context.Context, cp CodexPaths) (lock.Handle, error) {
	if err := config.EnsurePrivateDir(cp.CodexHome); err != nil {
		return nil, fmt.Errorf("ensure codex home %s: %w", cp.CodexHome, err)
	}
	return lock.AcquireFile(ctx, cp.AuthLockFile, p.lockTimeout)
}

// InspectLive reads the active live Codex credentials and matches them against
// known accounts. Returns strictly non-secret metadata.
func (p *Provider) InspectLive(ctx context.Context, accounts []store.AccountRecord) (provider.LiveIdentity, error) {
	cp := p.codexPaths()
	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return provider.LiveIdentity{}, err
	}
	if !live.Found {
		return provider.LiveIdentity{Found: false, Source: live.Source}, nil
	}

	email := live.Auth.Email
	if email == "" && live.Auth.IsAPIKeyMode() && live.Fingerprint != "" {
		email = "api-key:" + live.Fingerprint[:8]
	}

	id := provider.LiveIdentity{
		Found:            true,
		Source:           live.Source,
		Email:            email,
		Subject:          live.Auth.EffectiveSubject(),
		OrgID:            live.Auth.ChatGPTAccountID,
		AuthMethod:       live.Auth.EffectiveAuthMethod(),
		Fingerprint:      live.Fingerprint,
		Wiped:            live.IsWiped(),
		KeyringFileDrift: live.KeyringFileDrift,
	}
	if !live.Corrupt && !live.IsWiped() {
		id.MatchedID = matchAccountID(live, accounts)
	}
	return id, nil
}

// CaptureLive adopts the currently active Codex login into the encrypted vault.
func (p *Provider) CaptureLive(ctx context.Context, alias string) (store.AccountRecord, error) {
	cp := p.codexPaths()

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	authLock, err := p.acquireCodexAuthLock(ctx, cp)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire codex auth lock: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if !live.Found {
		return store.AccountRecord{}, errors.New("no live Codex credentials found")
	}
	if live.Corrupt {
		return store.AccountRecord{}, errors.New("live Codex auth.json is corrupt")
	}
	if live.IsWiped() {
		return store.AccountRecord{}, errors.New("live Codex credentials are wiped (empty tokens and API key); log in first")
	}

	rec, err := p.saveCapturedAccountLocked(captureInput{
		Alias:     alias,
		Auth:      live.Auth,
		RawAuth:   live.RawAuthBytes,
		SetActive: true,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, CollectSecrets(live.Auth)...)
	}
	return rec, nil
}

type captureInput struct {
	Alias     string
	Auth      ParsedAuth
	RawAuth   []byte
	SetActive bool
}

func (p *Provider) saveCapturedAccount(ctx context.Context, in captureInput) (store.AccountRecord, error) {
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()
	return p.saveCapturedAccountLocked(in)
}

func (p *Provider) saveCapturedAccountLocked(in captureInput) (store.AccountRecord, error) {
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, err
	}
	now := p.clock()
	fp := CredentialFingerprint(in.Auth, in.RawAuth)

	email := strings.TrimSpace(in.Auth.Email)
	if email == "" && in.Auth.IsAPIKeyMode() && len(fp) >= 8 {
		email = "api-key:" + fp[:8]
	}
	subject := in.Auth.EffectiveSubject()
	acctOrgID := strings.TrimSpace(in.Auth.ChatGPTAccountID)
	orgName := strings.TrimSpace(in.Auth.OrgName)
	plan := in.Auth.EffectivePlan()
	authMethod := in.Auth.EffectiveAuthMethod()

	existing, found := findExistingAccount(reg.AccountsForProvider(ProviderName), subject, acctOrgID, email, fp)
	acctID := DeriveAccountID(subject, acctOrgID, email, fp, in.Auth.IsAPIKeyMode())
	var prevSnap *Snapshot
	if found {
		acctID = existing.ID
		if s, readErr := p.readSnapshot(acctID); readErr == nil {
			prevSnap = s
		}
	}

	snap := &Snapshot{
		SchemaVersion:    currentSnapshotSchema,
		AccountID:        acctID,
		Email:            email,
		Subject:          subject,
		ChatGPTAccountID: acctOrgID,
		OrgName:          orgName,
		Plan:             plan,
		AuthMethod:       authMethod,
		Generation:       1,
		AuthJSON:         json.RawMessage(append([]byte(nil), bytes.TrimSpace(in.RawAuth)...)),
		CapturedAt:       now,
		UpdatedAt:        now,
	}
	if prevSnap != nil {
		if prevSnap.IsSpentAncestor(fp) {
			return store.AccountRecord{}, fmt.Errorf("refusing to capture spent ancestor credential over newer vault snapshot for %s", acctID)
		}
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
		if snap.Email == "" {
			snap.Email = prevSnap.Email
		}
		if snap.Subject == "" {
			snap.Subject = prevSnap.Subject
		}
		if snap.ChatGPTAccountID == "" {
			snap.ChatGPTAccountID = prevSnap.ChatGPTAccountID
		}
		if snap.OrgName == "" {
			snap.OrgName = prevSnap.OrgName
		}
		if snap.Plan == "" {
			snap.Plan = prevSnap.Plan
		}
	}

	if err := p.writeSnapshot(snap); err != nil {
		return store.AccountRecord{}, err
	}
	if prevSnap != nil {
		prevFP := prevSnap.Fingerprint()
		if prevFP != "" && prevFP != fp {
			// Fresh re-login supersedes any prior unresolved refresh intent for this slot.
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		}
	}

	rec := store.AccountRecord{
		ID:          acctID,
		Provider:    ProviderName,
		Email:       snap.Email,
		Alias:       strings.TrimSpace(in.Alias),
		Subject:     snap.Subject,
		OrgID:       snap.ChatGPTAccountID,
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
		return store.AccountRecord{}, err
	}
	return rec, nil
}

// Switch atomically switches Codex CLI's active credentials to targetID with
// strict lock ordering (ToolLock -> auth.lock), outgoing rotation capture,
// durable .journal-codex.json rollback, and post-SaveRegistry roll-forward.
func (p *Provider) Switch(ctx context.Context, targetID string, opts provider.SwitchOptions) (provider.SwitchResult, error) {
	if err := p.vault.ValidateID(targetID); err != nil {
		return provider.SwitchResult{}, err
	}
	cp := p.codexPaths()

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	pending, otherPending, jErr := p.pendingCodexJournal()
	if jErr != nil {
		return provider.SwitchResult{}, fmt.Errorf("read pending journal before switch: %w", jErr)
	}
	if otherPending != nil {
		return provider.SwitchResult{}, fmt.Errorf("cannot switch codex while %q has an unrecovered switch journal; run `subhop rebuild --recover-journal` first", otherPending.Provider)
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
		return provider.SwitchResult{}, fmt.Errorf("codex account %q not found", targetID)
	}
	if targetRec.Quarantined && !opts.Force {
		if p.reconcileLiveForAccountWithToolLock(ctx, cp, reg, &targetRec) {
			_ = p.vault.SaveRegistry(reg)
		}
	}
	if targetRec.Quarantined && !opts.Force {
		return provider.SwitchResult{}, fmt.Errorf("codex account %q is quarantined (%s); re-login or pass --force", targetID, targetRec.QuarantineMsg)
	}

	intent, intentErr := p.vault.ReadRefreshIntent(ProviderName, targetID)
	if intentErr != nil {
		return provider.SwitchResult{}, fmt.Errorf("read refresh intent for %s: %w", targetID, intentErr)
	}

	targetSnap, err := p.readSnapshot(targetID)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("read target snapshot %s: %w", targetID, err)
	}
	targetAuth, err := targetSnap.ParseAuth()
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("invalid target snapshot %s: %w", targetID, err)
	}
	targetFP := CredentialFingerprint(targetAuth, targetSnap.AuthJSON)
	if intent != nil {
		if targetFP != "" && targetFP != intent.BeforeFingerprint && !targetSnap.IsSpentAncestor(targetFP) {
			_ = p.vault.ClearRefreshIntent(ProviderName, targetID)
		} else {
			return provider.SwitchResult{}, fmt.Errorf("cannot activate codex account %q while a refresh intent is pending (started %s); wait for refresh completion or re-login", targetID, intent.StartedAt.Format(time.RFC3339))
		}
	}
	secrets := CollectSecrets(targetAuth)

	authLock, err := p.acquireCodexAuthLock(ctx, cp)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire codex auth lock: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil {
		return provider.SwitchResult{}, redactSecrets(err, secrets...)
	}
	secrets = append(secrets, CollectSecrets(live.Auth)...)

	allCodex := reg.AccountsForProvider(ProviderName)
	var outgoingRec *store.AccountRecord
	var outgoingSnap *Snapshot
	matchedLiveID := ""
	if live.Found && !live.Corrupt && !live.IsWiped() {
		matchedLiveID = matchAccountID(live, allCodex)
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
		return provider.SwitchResult{}, fmt.Errorf("codex account %q is disabled", targetID)
	}
	if targetRec.Disabled {
		res.Warnings = append(res.Warnings, fmt.Sprintf("codex account %q is disabled (skipped by best/rotate; run 'subhop enable codex %s' to re-enable)", targetID, targetID))
	}
	if outgoingRec != nil {
		res.FromID = outgoingRec.ID
		res.FromDesc = accountDesc(*outgoingRec)
	}

	// Benign idempotent no-op when target is already live and clean without drift.
	if !opts.Force && live.Found && !live.Corrupt && !live.IsWiped() && !live.KeyringFileDrift {
		if live.Fingerprint == targetFP {
			if !opts.DryRun && reg.Providers[ProviderName].ActiveID != targetID {
				reg.SetActive(ProviderName, targetID)
				_ = p.vault.SaveRegistry(reg)
			}
			res.Switched = false
			return res, nil
		}
		targetClass := ClassifyOutgoing(live, &targetRec, targetSnap, allCodex)
		if targetClass.SafeToCapture() {
			if !opts.DryRun {
				oldFP := targetSnap.Fingerprint()
				targetSnap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(live.RawAuthBytes)...))
				if live.Auth.Email != "" {
					targetSnap.Email = live.Auth.Email
				}
				if pPlan := live.Auth.EffectivePlan(); pPlan != "" {
					targetSnap.Plan = pPlan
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
				reg.SetActive(ProviderName, targetID)
				_ = p.vault.SaveRegistry(reg)
			}
			res.Switched = false
			return res, nil
		}
	}

	if opts.DryRun {
		res.Switched = true
		return res, nil
	}

	classification := ClassifyOutgoing(live, outgoingRec, outgoingSnap, allCodex)
	var outgoingGen int64
	if outgoingSnap != nil {
		outgoingGen = outgoingSnap.Generation
	} else if outgoingRec != nil {
		outgoingGen = outgoingRec.Generation
	}

	switch classification.Class {
	case ClassOwnBytes, ClassOwnRotated:
		if outgoingRec != nil && outgoingSnap != nil && live.Fingerprint != "" && live.Fingerprint != outgoingSnap.Fingerprint() {
			oldFP := outgoingSnap.Fingerprint()
			outgoingSnap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(live.RawAuthBytes)...))
			if live.Auth.Email != "" {
				outgoingSnap.Email = live.Auth.Email
			}
			if pPlan := live.Auth.EffectivePlan(); pPlan != "" {
				outgoingSnap.Plan = pPlan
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
			// If switching onto the same account (e.g. --force), reload targetSnap so we
			// never overwrite live with the pre-capture stale snapshot.
			if outgoingRec.ID == targetRec.ID {
				targetSnap = outgoingSnap
				targetRec = *outgoingRec
				if parsedTarget, pErr := targetSnap.ParseAuth(); pErr == nil {
					targetAuth = parsedTarget
					targetFP = CredentialFingerprint(targetAuth, targetSnap.AuthJSON)
					secrets = append(secrets, CollectSecrets(targetAuth)...)
				}
			}
		}
	case ClassWiped:
		res.Warnings = append(res.Warnings, "live Codex credentials appear wiped; preserved outgoing vault snapshot")
	case ClassCorrupt:
		if len(live.RawAuthBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawAuthBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("corrupt live credentials quarantined to %s", bakPath))
			}
		}
		if !opts.Force {
			return provider.SwitchResult{}, errors.New("live Codex auth.json is corrupt; quarantined backup saved, re-run with --force to overwrite")
		}
	case ClassStaleAncestor:
		if len(live.RawAuthBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawAuthBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("live credentials match a known spent ancestor token; quarantined to %s and preserved newer vault successor", bakPath))
			}
		}
	case ClassForeign, ClassUnverified:
		if len(live.RawAuthBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawAuthBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("unowned/foreign live credentials quarantined to %s; outgoing vault snapshot preserved", bakPath))
			}
		}
	}

	writeFile, writeKeyring, err := p.resolveWriteTargets(cp, live)
	if err != nil {
		return provider.SwitchResult{}, err
	}
	expectedCommitGen := int64(reg.ActiveGen(ProviderName) + 1)
	entry := store.JournalEntry{
		Provider:   ProviderName,
		StartedAt:  p.clock(),
		TargetID:   targetRec.ID,
		BackupGen:  outgoingGen,
		JournalGen: expectedCommitGen,
		Phase:      "prepared",
	}
	if outgoingRec != nil {
		entry.OutgoingID = outgoingRec.ID
	}

	if writeFile {
		sj := store.SurfaceJournal{
			Surface:                  surfaceAuthFile,
			Path:                     cp.AuthFile,
			Existed:                  live.FileExisted,
			BeforeFingerprint:        live.Fingerprint,
			ExpectedAfterFingerprint: targetFP,
		}
		if live.FileExisted && len(live.RawFileBytes) > 0 {
			bak, bErr := p.vault.SaveBackup("active", ProviderName, live.RawFileBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live auth.json: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}

	if writeKeyring {
		sj := store.SurfaceJournal{
			Surface:                  surfaceKeyring,
			Path:                     cp.KeyringAccount,
			Existed:                  live.KeyringExisted,
			BeforeFingerprint:        live.Fingerprint,
			ExpectedAfterFingerprint: targetFP,
		}
		if live.KeyringExisted && len(live.RawKeyringBytes) > 0 {
			bak, bErr := p.vault.SaveBackup("active", ProviderName, live.RawKeyringBytes)
			if bErr != nil {
				return provider.SwitchResult{}, redactSecrets(fmt.Errorf("backup live keyring credentials: %w", bErr), secrets...)
			}
			sj.BackupPath = bak
		}
		entry.Surfaces = append(entry.Surfaces, sj)
	}

	if err := p.vault.BeginJournal(entry); err != nil {
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("begin switch journal: %w", err), secrets...)
	}

	entry.Phase = "mutating"
	if err := p.vault.UpdateJournal(entry); err != nil {
		_ = p.commitCodexJournal()
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("advance switch journal: %w", err), secrets...)
	}

	if writeErr := p.applyLiveWrites(ctx, cp, live, targetSnap.AuthJSON, writeFile, writeKeyring); writeErr != nil {
		rbErr := p.rollbackSurfacesLocked(ctx, cp, entry)
		if rbErr == nil {
			_ = p.commitCodexJournal()
		}
		combined := writeErr
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", writeErr, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}

	targetRec.LastUsedAt = p.clock()
	reg.UpsertAccount(targetRec)
	reg.Activate(ProviderName, targetRec.ID)
	if err := p.vault.SaveRegistry(reg); err != nil {
		rbErr := p.rollbackSurfacesLocked(ctx, cp, entry)
		if rbErr == nil {
			_ = p.commitCodexJournal()
		}
		combined := fmt.Errorf("save registry after switch: %w", err)
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", combined, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}
	if err := p.commitCodexJournal(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("switch succeeded but clearing journal failed: %v", err))
	}

	res.Switched = true
	return res, nil
}

func (p *Provider) resolveWriteTargets(cp CodexPaths, live *LiveCredentials) (writeFile, writeKeyring bool, err error) {
	krAvail := p.keyring != nil && p.keyring.Available()
	switch cp.StorageMode {
	case storageModeEphemeral:
		return false, false, errors.New("codex cli_auth_credentials_store is set to ephemeral; refusing persistent credential switch")
	case storageModeKeyring:
		if !krAvail {
			return false, false, errors.New("codex cli_auth_credentials_store is set to keyring, but OS keyring is unavailable; refusing plaintext auth.json fallback")
		}
		return live.FileExisted, true, nil
	case storageModeAuto:
		if krAvail && (live.KeyringExisted || !live.FileExisted) {
			return live.FileExisted, true, nil
		}
		return true, krAvail && live.KeyringExisted, nil
	default:
		// File mode (Codex CLI default): always write auth.json; keep keyring in sync
		// only if an existing keyring entry was already present.
		return true, krAvail && live.KeyringExisted, nil
	}
}

func (p *Provider) applyLiveWrites(
	ctx context.Context,
	cp CodexPaths,
	live *LiveCredentials,
	targetAuthJSON []byte,
	writeFile, writeKeyring bool,
) error {
	if writeFile {
		baseDoc := live.RawFileBytes
		if live.Corrupt {
			baseDoc = nil
		}
		merged, err := MergeAuthPayload(baseDoc, targetAuthJSON)
		if err != nil {
			return fmt.Errorf("merge auth.json: %w", err)
		}
		if err := p.writeFileAtomic(cp.AuthFile, merged, 0o600); err != nil {
			return fmt.Errorf("write auth.json: %w", err)
		}
	}
	if writeKeyring {
		baseKR := live.RawKeyringBytes
		if live.Corrupt {
			baseKR = nil
		}
		merged, err := MergeAuthPayload(baseKR, targetAuthJSON)
		if err != nil {
			return fmt.Errorf("merge keyring payload: %w", err)
		}
		if err := p.keyring.Set(ctx, cp.KeyringService, cp.KeyringAccount, merged); err != nil {
			// Only allow graceful ignore if no authoritative keyring entry existed AND
			// auth.json was already written as part of the journaled switch (file mode).
			// Never silently write an unjournaled fallback file while an existing keyring
			// entry remains authoritative (split-brain hazard).
			if errors.Is(err, ErrKeyringUnavailable) && writeFile && !live.KeyringExisted && cp.StorageMode != storageModeKeyring {
				return nil
			}
			return fmt.Errorf("write codex keyring: %w", err)
		}
	}
	return nil
}

func (p *Provider) rollbackSurfacesLocked(ctx context.Context, cp CodexPaths, entry store.JournalEntry) error {
	// Never reinstall a spent backup if the outgoing account has a newer vault snapshot.
	var newerOutgoingRaw []byte
	if entry.OutgoingID != "" {
		if outSnap, err := p.readSnapshot(entry.OutgoingID); err == nil && outSnap != nil {
			for _, sj := range entry.Surfaces {
				if sj.BeforeFingerprint != "" && outSnap.IsSpentAncestor(sj.BeforeFingerprint) {
					newerOutgoingRaw = outSnap.AuthJSON
					break
				}
			}
		}
	}

	var errs []string
	for i := len(entry.Surfaces) - 1; i >= 0; i-- {
		sj := entry.Surfaces[i]
		switch sj.Surface {
		case surfaceAuthFile:
			targetPath := sj.Path
			if targetPath == "" {
				targetPath = cp.AuthFile
			}
			if !sj.Existed {
				if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Sprintf("remove %s: %v", targetPath, err))
				}
				continue
			}
			if sj.BackupPath == "" && len(newerOutgoingRaw) == 0 {
				continue
			}
			var raw []byte
			if len(newerOutgoingRaw) > 0 {
				raw = newerOutgoingRaw
			} else {
				var err error
				raw, err = p.vault.ReadBackup(sj.BackupPath)
				if err != nil {
					errs = append(errs, fmt.Sprintf("read backup %s: %v", sj.BackupPath, err))
					continue
				}
			}
			if err := p.writeFileAtomic(targetPath, raw, 0o600); err != nil {
				errs = append(errs, fmt.Sprintf("restore %s: %v", targetPath, err))
			}
		case surfaceKeyring:
			if p.keyring == nil || !p.keyring.Available() {
				errs = append(errs, "codex keyring unavailable during rollback; retaining journal until keyring is accessible")
				continue
			}
			acct := sj.Path
			if acct == "" {
				acct = cp.KeyringAccount
			}
			if !sj.Existed {
				if err := p.keyring.Delete(ctx, cp.KeyringService, acct); err != nil && !errors.Is(err, ErrKeyringNotFound) {
					errs = append(errs, fmt.Sprintf("delete keyring entry: %v", err))
				}
				continue
			}
			if sj.BackupPath == "" && len(newerOutgoingRaw) == 0 {
				continue
			}
			var raw []byte
			if len(newerOutgoingRaw) > 0 {
				raw = newerOutgoingRaw
			} else {
				var err error
				raw, err = p.vault.ReadBackup(sj.BackupPath)
				if err != nil {
					errs = append(errs, fmt.Sprintf("read keyring backup %s: %v", sj.BackupPath, err))
					continue
				}
			}
			if err := p.keyring.Set(ctx, cp.KeyringService, acct, raw); err != nil {
				errs = append(errs, fmt.Sprintf("restore keyring entry: %v", err))
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// RecoverJournal recovers an interrupted Codex switch journal under ToolLock and auth.lock.
// If SaveRegistry already committed TargetID and live credentials match ExpectedAfterFingerprint,
// it rolls forward cleanly instead of reverting live back to OutgoingID.
func (p *Provider) RecoverJournal(ctx context.Context, entry store.JournalEntry) error {
	if entry.Provider != "" && entry.Provider != ProviderName {
		return fmt.Errorf("journal provider %q does not match %q", entry.Provider, ProviderName)
	}
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire tool lock for journal recovery: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	pending, _, err := p.pendingCodexJournal()
	if err != nil {
		return fmt.Errorf("re-read pending journal under lock: %w", err)
	}
	if pending == nil {
		return nil
	}
	return p.recoverJournalWithToolLock(ctx, *pending)
}

func (p *Provider) recoverJournalWithToolLock(ctx context.Context, entry store.JournalEntry) error {
	if entry.Phase == "prepared" || entry.Phase == "committed" {
		return p.commitCodexJournal()
	}

	cp := p.codexPaths()
	authLock, err := p.acquireCodexAuthLock(ctx, cp)
	if err != nil {
		return fmt.Errorf("acquire codex auth lock for journal recovery: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	reg, regErr := p.vault.LoadRegistry()
	if regErr == nil && reg != nil && entry.TargetID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		// Roll forward if SaveRegistry already bumped ActivationGen for this transaction
		// (even if native Codex subsequently rotated TargetID's live token) OR if live
		// matches the journal's expected post-switch fingerprint.
		committedByGen := entry.JournalGen > 0 && reg.ActiveGen(ProviderName) >= uint64(entry.JournalGen)
		if committedByGen || p.liveMatchesJournalTarget(ctx, cp, entry) {
			return p.commitCodexJournal()
		}
	}

	if err := p.rollbackSurfacesLocked(ctx, cp, entry); err != nil {
		return err
	}
	if regErr == nil && reg != nil && entry.OutgoingID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		reg.SetActive(ProviderName, entry.OutgoingID)
		_ = p.vault.SaveRegistry(reg)
	}
	return p.commitCodexJournal()
}

func (p *Provider) liveMatchesJournalTarget(ctx context.Context, cp CodexPaths, entry store.JournalEntry) bool {
	expectedFP := ""
	for _, s := range entry.Surfaces {
		if (s.Surface == surfaceAuthFile || s.Surface == surfaceKeyring) && s.ExpectedAfterFingerprint != "" {
			expectedFP = s.ExpectedAfterFingerprint
			break
		}
	}
	if expectedFP == "" {
		return false
	}
	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() || live.KeyringFileDrift {
		return false
	}
	return live.Fingerprint == expectedFP
}

func (p *Provider) pendingCodexJournal() (*store.JournalEntry, *store.JournalEntry, error) {
	own, err := p.vault.PendingJournalFor(ProviderName)
	if err != nil {
		return nil, nil, err
	}
	if own != nil {
		return own, nil, nil
	}
	all, err := p.vault.PendingJournals()
	if err != nil {
		return nil, nil, err
	}
	for i := range all {
		if all[i].Provider != ProviderName {
			other := all[i]
			return nil, &other, nil
		}
	}
	return nil, nil, nil
}

func (p *Provider) commitCodexJournal() error {
	return p.vault.CommitJournalFor(ProviderName)
}

func (p *Provider) reconcileLiveForAccount(ctx context.Context, acctID string) (*Snapshot, bool) {
	cp := p.codexPaths()
	preLive, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !preLive.Found || preLive.Corrupt || preLive.IsWiped() || preLive.Fingerprint == "" {
		return nil, false
	}
	snapCheck, err := p.readSnapshot(acctID)
	if err != nil || snapCheck == nil {
		return nil, false
	}
	if preLive.Fingerprint == snapCheck.Fingerprint() || snapCheck.IsSpentAncestor(preLive.Fingerprint) {
		return nil, false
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
	if !p.reconcileLiveForAccountWithToolLock(ctx, cp, reg, &rec) {
		return nil, false
	}
	_ = p.vault.SaveRegistry(reg)
	updated, rerr := p.readSnapshot(acctID)
	if rerr != nil {
		return nil, false
	}
	return updated, true
}

func (p *Provider) reconcileLiveForAccountWithToolLock(ctx context.Context, cp CodexPaths, reg *store.Registry, rec *store.AccountRecord) bool {
	if rec == nil || reg == nil {
		return false
	}
	snap, err := p.readSnapshot(rec.ID)
	if err != nil || snap == nil {
		return false
	}
	authLock, err := p.acquireCodexAuthLock(ctx, cp)
	if err != nil {
		return false
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() || live.Fingerprint == "" {
		return false
	}
	if live.Fingerprint == snap.Fingerprint() || snap.IsSpentAncestor(live.Fingerprint) {
		return false
	}
	cls := ClassifyOutgoing(live, rec, snap, reg.AccountsForProvider(ProviderName))
	if cls.Class != ClassOwnRotated {
		return false
	}

	oldFP := snap.Fingerprint()
	snap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(live.RawAuthBytes)...))
	if live.Auth.Email != "" {
		snap.Email = live.Auth.Email
	}
	if live.Auth.EffectiveSubject() != "" {
		snap.Subject = live.Auth.EffectiveSubject()
	}
	if live.Auth.ChatGPTAccountID != "" {
		snap.ChatGPTAccountID = live.Auth.ChatGPTAccountID
	}
	if plan := live.Auth.EffectivePlan(); plan != "" {
		snap.Plan = plan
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
	if snap.Email != "" {
		rec.Email = snap.Email
	}
	if snap.Subject != "" {
		rec.Subject = snap.Subject
	}
	if snap.ChatGPTAccountID != "" {
		rec.OrgID = snap.ChatGPTAccountID
	}
	if snap.Plan != "" {
		rec.Plan = snap.Plan
	}
	rec.Quarantined = false
	rec.QuarantineMsg = ""
	rec.QuarantineAt = nil
	reg.UpsertAccount(*rec)
	return true
}

// RebuildAccountFromSnapshot reconstructs an AccountRecord from a decrypted vault snapshot.
func (p *Provider) RebuildAccountFromSnapshot(id string, plaintext []byte) (store.AccountRecord, error) {
	var snap Snapshot
	if err := json.Unmarshal(plaintext, &snap); err != nil {
		return store.AccountRecord{}, fmt.Errorf("parse codex snapshot %s: %w", id, err)
	}
	if snap.AccountID == "" {
		snap.AccountID = id
	}
	parsed, err := snap.ParseAuth()
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("parse auth_json in codex snapshot %s: %w", id, err)
	}
	fp := CredentialFingerprint(parsed, snap.AuthJSON)
	email := snap.Email
	if email == "" {
		email = parsed.Email
	}
	if email == "" && parsed.IsAPIKeyMode() && len(fp) >= 8 {
		email = "api-key:" + fp[:8]
	}
	subject := snap.Subject
	if subject == "" {
		subject = parsed.EffectiveSubject()
	}
	orgID := snap.ChatGPTAccountID
	if orgID == "" {
		orgID = parsed.ChatGPTAccountID
	}
	plan := snap.Plan
	if plan == "" {
		plan = parsed.EffectivePlan()
	}
	authMethod := snap.AuthMethod
	if authMethod == "" {
		authMethod = parsed.EffectiveAuthMethod()
	}
	addedAt := snap.CapturedAt
	if addedAt.IsZero() {
		addedAt = p.clock()
	}
	lastUsed := snap.UpdatedAt
	if lastUsed.IsZero() {
		lastUsed = addedAt
	}
	return store.AccountRecord{
		ID:          snap.AccountID,
		Provider:    ProviderName,
		Email:       email,
		Subject:     subject,
		OrgID:       orgID,
		OrgName:     snap.OrgName,
		AuthMethod:  authMethod,
		Plan:        plan,
		Fingerprint: fp,
		Generation:  snap.Generation,
		AddedAt:     addedAt,
		LastUsedAt:  lastUsed,
	}, nil
}

// DoctorPermissionTargets exposes Codex local auth.json for `doctor --fix`.
func (p *Provider) DoctorPermissionTargets() []provider.DoctorPermissionTarget {
	cp := p.codexPaths()
	return []provider.DoctorPermissionTarget{
		{Path: cp.AuthFile, Mode: 0o600},
	}
}

// DoctorLockTargets exposes Codex local locks for `doctor --fix`.
func (p *Provider) DoctorLockTargets() []provider.DoctorLockTarget {
	return nil
}

// ReconcileQuarantinedLive reconciles healthy live Codex credentials and clears false quarantine.
func (p *Provider) ReconcileQuarantinedLive(ctx context.Context, accountID string) (bool, error) {
	_, healed := p.reconcileLiveForAccount(ctx, accountID)
	return healed, nil
}

// Doctor runs read-only diagnostics for OpenAI Codex CLI health, security,
// permissions, pending journals, token expiry, duplicate lineage, and active drift.
func (p *Provider) Doctor(ctx context.Context, reg *store.Registry) []provider.DoctorCheck {
	cp := p.codexPaths()
	var checks []provider.DoctorCheck

	// 1. Codex CLI binary check.
	if bin, err := exec.LookPath(p.codexBin); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.binary",
			Status:      "warn",
			Detail:      fmt.Sprintf("%q not found in PATH", p.codexBin),
			Remediation: "Install Codex CLI (`npm i -g @openai/codex`) and ensure `codex` is in PATH",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "codex.binary",
			Status: "ok",
			Detail: bin,
		})
	}

	// 2. Symlink guard on auth.json and CODEX_HOME.
	checks = append(checks, checkCodexPaths(cp))

	// 3. 0600 permissions check on auth.json.
	checks = append(checks, checkCodexPermissions(cp))

	// 4. Pending .journal-codex.json check.
	if j, jErr := p.vault.PendingJournalFor(ProviderName); jErr != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.journal",
			Status:      "fail",
			Detail:      "unreadable codex switch journal: " + jErr.Error(),
			Remediation: "Run `subhop rebuild --recover-journal`",
		})
	} else if j != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.journal",
			Status:      "warn",
			Detail:      fmt.Sprintf("pending switch journal (phase=%s, target=%s)", j.Phase, j.TargetID),
			Remediation: "Run `subhop rebuild --recover-journal` to complete or roll back",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "codex.journal",
			Status: "ok",
			Detail: "no pending codex switch journal",
		})
	}

	// 5. Live credentials & active drift check.
	var accounts []store.AccountRecord
	if reg != nil {
		accounts = reg.AccountsForProvider(ProviderName)
	}
	live, liveErr := p.readLiveCredentials(ctx, cp)
	switch {
	case liveErr != nil:
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.live",
			Status:      "fail",
			Detail:      "failed to read live Codex credentials: " + liveErr.Error(),
			Remediation: "Inspect " + cp.AuthFile + " or run `codex login`",
		})
	case !live.Found:
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.live",
			Status:      "warn",
			Detail:      "no active Codex credentials found",
			Remediation: "Run `codex login` or `subhop login --provider codex`",
		})
	case live.Corrupt:
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.live",
			Status:      "fail",
			Detail:      "live Codex auth.json is corrupt",
			Remediation: "Run `subhop use --provider codex <account> --force` or `codex login`",
		})
	case live.IsWiped():
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.live",
			Status:      "warn",
			Detail:      "live Codex credentials are empty/wiped",
			Remediation: "Run `subhop use --provider codex <account>` or `codex login`",
		})
	case live.KeyringFileDrift:
		checks = append(checks, provider.DoctorCheck{
			Name:        "codex.live",
			Status:      "warn",
			Detail:      "Codex OS keyring and auth.json hold different credentials (storage drift)",
			Remediation: "Run `subhop use --provider codex <account> --force` to resynchronize",
		})
	default:
		matchedID := matchAccountID(live, accounts)
		expectedID := ""
		if reg != nil {
			expectedID = strings.TrimSpace(reg.Providers[ProviderName].ActiveID)
		}
		if expectedID != "" && matchedID != expectedID {
			detail := fmt.Sprintf("active drift: registry expects %s, live is %s", expectedID, matchedID)
			if matchedID == "" {
				detail = fmt.Sprintf("active drift: registry expects %s, live is unmanaged (%s)", expectedID, live.Auth.Email)
			}
			checks = append(checks, provider.DoctorCheck{
				Name:        "codex.live",
				Status:      "warn",
				Detail:      detail,
				Remediation: "Run `subhop add --provider codex` to adopt live login or `subhop use --provider codex <account>`",
			})
		} else {
			checks = append(checks, provider.DoctorCheck{
				Name:   "codex.live",
				Status: "ok",
				Detail: fmt.Sprintf("live %s credentials healthy (source=%s)", live.Auth.EffectiveAuthMethod(), live.Source),
			})
		}
	}

	// 6. Token expiry & refresh intents.
	checks = append(checks, p.checkRefreshIntentsAndExpiry(accounts)...)

	// 7. Duplicate refresh lineage & OPENAI_API_KEY env override.
	checks = append(checks, p.checkDuplicateLineage(accounts))

	return checks
}

func checkCodexPaths(cp CodexPaths) provider.DoctorCheck {
	if info, err := os.Lstat(cp.CodexHome); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return provider.DoctorCheck{
				Name:        "codex.paths",
				Status:      "warn",
				Detail:      fmt.Sprintf("CODEX_HOME %s is a symlink", cp.CodexHome),
				Remediation: "Point CODEX_HOME to a regular private directory (chmod 0700)",
			}
		}
	}
	if err := store.CheckRegularOrAbsent(cp.AuthFile); err != nil {
		return provider.DoctorCheck{
			Name:        "codex.paths",
			Status:      "fail",
			Detail:      err.Error(),
			Remediation: fmt.Sprintf("Replace symlink/special file at %s with a regular 0600 file", cp.AuthFile),
		}
	}
	return provider.DoctorCheck{
		Name:   "codex.paths",
		Status: "ok",
		Detail: fmt.Sprintf("%s (mode=%s)", cp.AuthFile, cp.StorageMode),
	}
}

func checkCodexPermissions(cp CodexPaths) provider.DoctorCheck {
	if runtime.GOOS == "windows" {
		return provider.DoctorCheck{
			Name:   "codex.permissions",
			Status: "ok",
			Detail: "POSIX mode bits skipped on Windows",
		}
	}
	info, err := os.Lstat(cp.AuthFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return provider.DoctorCheck{
				Name:   "codex.permissions",
				Status: "ok",
				Detail: "auth.json not present yet",
			}
		}
		return provider.DoctorCheck{
			Name:   "codex.permissions",
			Status: "warn",
			Detail: err.Error(),
		}
	}
	if !info.Mode().IsRegular() {
		return provider.DoctorCheck{
			Name:        "codex.permissions",
			Status:      "fail",
			Detail:      cp.AuthFile + " is not a regular file",
			Remediation: "Replace with a regular file (chmod 0600)",
		}
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return provider.DoctorCheck{
			Name:        "codex.permissions",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s has permissive mode %04o (want 0600)", cp.AuthFile, mode),
			Remediation: fmt.Sprintf("chmod 0600 %s", cp.AuthFile),
		}
	}
	return provider.DoctorCheck{
		Name:   "codex.permissions",
		Status: "ok",
		Detail: "auth.json has strict 0600 permissions",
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
		auth, err := snap.ParseAuth()
		if err != nil {
			expiryWarns = append(expiryWarns, fmt.Sprintf("%s snapshot invalid", label))
			continue
		}
		if auth.IsAPIKeyMode() {
			continue
		}
		if auth.AccessExpiresAt != nil && !auth.AccessExpiresAt.After(now) {
			if strings.TrimSpace(auth.RefreshToken) == "" {
				expiryWarns = append(expiryWarns, fmt.Sprintf("%s access token expired and has no refresh token", label))
			}
		}
	}

	out := make([]provider.DoctorCheck, 0, 2)
	if len(intentWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "codex.refresh_intents",
			Status:      "warn",
			Detail:      strings.Join(intentWarns, "; "),
			Remediation: "Re-authenticate quarantined accounts via `subhop login --provider codex`",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "codex.refresh_intents",
			Status: "ok",
			Detail: fmt.Sprintf("all %d codex accounts have clean refresh state", len(accounts)),
		})
	}

	if len(expiryWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "codex.token_expiry",
			Status:      "warn",
			Detail:      strings.Join(expiryWarns, "; "),
			Remediation: "Re-login affected accounts with `subhop login --provider codex`",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "codex.token_expiry",
			Status: "ok",
			Detail: fmt.Sprintf("all %d codex accounts have healthy token lifetimes", len(accounts)),
		})
	}
	return out
}

func (p *Provider) checkDuplicateLineage(accounts []store.AccountRecord) provider.DoctorCheck {
	byRT := make(map[string][]string)
	for _, acct := range accounts {
		snap, err := p.readSnapshot(acct.ID)
		if err != nil {
			continue
		}
		auth, err := snap.ParseAuth()
		if err != nil {
			continue
		}
		rt := strings.TrimSpace(auth.RefreshToken)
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
			issues = append(issues, fmt.Sprintf("saved slots share the same refresh token: %s", strings.Join(labels, ", ")))
		}
	}
	lookup := p.envLookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup("OPENAI_API_KEY"); ok && strings.TrimSpace(v) != "" {
		issues = append(issues, "OPENAI_API_KEY is set in env (may override ChatGPT OAuth sessions)")
	}
	if len(issues) > 0 {
		return provider.DoctorCheck{
			Name:        "codex.duplicate_lineage",
			Status:      "warn",
			Detail:      strings.Join(issues, "; "),
			Remediation: "Remove duplicate Codex slots (`subhop remove --provider codex <id>`) or unset OPENAI_API_KEY when using ChatGPT OAuth",
		}
	}
	return provider.DoctorCheck{
		Name:   "codex.duplicate_lineage",
		Status: "ok",
		Detail: "all saved Codex accounts have distinct refresh token lineage",
	}
}

func (p *Provider) readLiveCredentials(ctx context.Context, cp CodexPaths) (*LiveCredentials, error) {
	live := &LiveCredentials{Source: "file"}

	fileBytes, fileExisted, err := readFileIfPresent(cp.AuthFile)
	if err != nil {
		return nil, fmt.Errorf("read live codex auth.json: %w", err)
	}
	live.FileExisted = fileExisted
	live.RawFileBytes = fileBytes

	var krBytes []byte
	var krExisted bool
	if p.keyring != nil && p.keyring.Available() {
		raw, kerr := p.keyring.Get(ctx, cp.KeyringService, cp.KeyringAccount)
		switch {
		case kerr == nil && len(bytes.TrimSpace(raw)) > 0:
			krBytes = raw
			krExisted = true
		case kerr == nil || errors.Is(kerr, ErrKeyringNotFound):
			// Absent in keyring.
		case errors.Is(kerr, ErrKeyringUnavailable):
			// Locked keychain / headless session: fall back cleanly to auth.json when present.
			if cp.StorageMode == storageModeKeyring && !fileExisted {
				return nil, fmt.Errorf("read live codex keyring: %w", kerr)
			}
		default:
			if cp.StorageMode == storageModeKeyring && !fileExisted {
				return nil, fmt.Errorf("read live codex keyring: %w", kerr)
			}
		}
		live.KeyringExisted = krExisted
		live.RawKeyringBytes = krBytes
	}

	switch {
	case krExisted && fileExisted:
		live.Source = "both"
		live.Found = true
		if cp.StorageMode == storageModeKeyring || cp.StorageMode == storageModeAuto {
			live.RawAuthBytes = krBytes
		} else {
			live.RawAuthBytes = fileBytes
		}
	case krExisted:
		live.Source = "keyring"
		live.Found = true
		live.RawAuthBytes = krBytes
	case fileExisted:
		live.Source = "file"
		live.Found = true
		live.RawAuthBytes = fileBytes
	default:
		if cp.StorageMode == storageModeKeyring && p.keyring != nil && p.keyring.Available() {
			live.Source = "keyring"
		}
	}

	if live.Found {
		live.RawAuthHash = store.SHA256Hex(live.RawAuthBytes)
		parsed, parseErr := ParseAuthJSON(live.RawAuthBytes)
		if parseErr != nil {
			live.Corrupt = true
		} else {
			live.Auth = parsed
			live.Fingerprint = CredentialFingerprint(parsed, live.RawAuthBytes)
		}
		if krExisted && fileExisted {
			fParsed, fErr := ParseAuthJSON(fileBytes)
			kParsed, kErr := ParseAuthJSON(krBytes)
			if fErr != nil || kErr != nil || CredentialFingerprint(fParsed, fileBytes) != CredentialFingerprint(kParsed, krBytes) {
				live.KeyringFileDrift = true
			}
		}
	}

	return live, nil
}

func readFileIfPresent(path string) ([]byte, bool, error) {
	data, err := store.ReadFileNoFollow(path, 4<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func (p *Provider) readSnapshot(id string) (*Snapshot, error) {
	raw, err := p.vault.ReadSnapshot(ProviderName, id)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode codex snapshot %s: %w", id, err)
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
		return fmt.Errorf("encode codex snapshot: %w", err)
	}
	return p.vault.WriteSnapshot(ProviderName, snap.AccountID, append(encoded, '\n'))
}

func matchAccountID(live *LiveCredentials, accounts []store.AccountRecord) string {
	if live == nil || !live.Found || live.Corrupt || live.IsWiped() {
		return ""
	}
	// 1. Exact credential fingerprint match.
	if live.Fingerprint != "" {
		for _, a := range accounts {
			if a.Fingerprint == live.Fingerprint {
				return a.ID
			}
		}
	}
	// 2. ChatGPT account ID + subject match.
	acctID := strings.TrimSpace(live.Auth.ChatGPTAccountID)
	sub := live.Auth.EffectiveSubject()
	if acctID != "" {
		for _, a := range accounts {
			if a.OrgID == acctID && (a.Subject == "" || sub == "" || a.Subject == sub) {
				return a.ID
			}
		}
	}
	// 3. Subject match.
	if sub != "" {
		for _, a := range accounts {
			if a.Subject == sub && (a.OrgID == "" || acctID == "" || a.OrgID == acctID) {
				return a.ID
			}
		}
	}
	// 4. Case-insensitive email match (only when non-empty org/subject IDs do not conflict).
	email := strings.TrimSpace(live.Auth.Email)
	if email != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, email) &&
				(a.OrgID == "" || acctID == "" || a.OrgID == acctID) &&
				(a.Subject == "" || sub == "" || a.Subject == sub) {
				return a.ID
			}
		}
	}
	return ""
}

func findExistingAccount(accounts []store.AccountRecord, subject, chatgptAccountID, email, fp string) (store.AccountRecord, bool) {
	if chatgptAccountID != "" {
		for _, a := range accounts {
			if a.OrgID == chatgptAccountID && (a.Subject == "" || subject == "" || a.Subject == subject) {
				return a, true
			}
		}
	}
	if subject != "" {
		for _, a := range accounts {
			if a.Subject == subject && (a.OrgID == "" || chatgptAccountID == "" || a.OrgID == chatgptAccountID) {
				return a, true
			}
		}
	}
	if email != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, email) &&
				(a.OrgID == "" || chatgptAccountID == "" || a.OrgID == chatgptAccountID) &&
				(a.Subject == "" || subject == "" || a.Subject == subject) {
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
