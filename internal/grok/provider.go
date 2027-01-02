package grok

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
	surfaceAuthFile = "grok_auth_file"
)

// Provider implements provider.Provider, provider.ForceQuotaFetcher,
// provider.APIKeyAdder, provider.DoctorFixProvider, and provider.ManagedRunner
// for Grok CLI.
type Provider struct {
	paths           config.Paths
	vault           *store.Vault
	settings        config.Settings
	usageCache      *provider.UsageCache
	httpClient      *http.Client
	grokBin         string
	tokenURL        string
	usageURL        string
	getMeURL        string
	userAgent       string
	envLookup       func(string) (string, bool)
	envList         func() []string
	now             func() time.Time
	stdin           io.Reader
	stdout          io.Writer
	stderr          io.Writer
	lockTimeout     time.Duration
	writeFileAtomic func(string, []byte, os.FileMode) error
}

var (
	_ provider.Provider          = (*Provider)(nil)
	_ provider.APIKeyAdder       = (*Provider)(nil)
	_ provider.DoctorFixProvider = (*Provider)(nil)
)

// New creates a Grok CLI Provider wired to paths, vault, and settings.
func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider {
	settings = settings.Normalize()
	return &Provider{
		paths:           paths,
		vault:           vault,
		settings:        settings,
		usageCache:      provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		httpClient:      &http.Client{Timeout: RefreshHTTPTimeout},
		grokBin:         "grok",
		userAgent:       DefaultGrokUserAgent,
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

// Name returns the canonical provider name ("grok").
func (p *Provider) Name() string { return ProviderName }

// SetVersion configures an honest User-Agent header ("subhop/<version>") for
// all Grok HTTP requests.
func (p *Provider) SetVersion(ver string) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ver), "v"))
	if v == "" {
		v = "dev"
	}
	p.userAgent = "subhop/" + v
}

// SetEndpoints overrides the OIDC token, DashboardService usage, and GetMe URLs (for tests).
func (p *Provider) SetEndpoints(tokenURL, usageURL, getMeURL string) {
	if tokenURL != "" {
		p.tokenURL = tokenURL
	}
	if usageURL != "" {
		p.usageURL = usageURL
	}
	if getMeURL != "" {
		p.getMeURL = getMeURL
	}
}

// SetHTTPClient overrides the HTTP client used for quota and OAuth refresh calls (for tests).
func (p *Provider) SetHTTPClient(c *http.Client) {
	if c != nil {
		p.httpClient = c
	}
}

// SetGrokBin overrides the grok executable name or path (for tests).
func (p *Provider) SetGrokBin(bin string) {
	if strings.TrimSpace(bin) != "" {
		p.grokBin = strings.TrimSpace(bin)
	}
}

func (p *Provider) userAgentHeader() string {
	if p != nil && strings.TrimSpace(p.userAgent) != "" {
		return p.userAgent
	}
	return DefaultGrokUserAgent
}

// SupportsRun reports that Grok supports isolated parallel `subhop run grok` sessions.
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

func (p *Provider) grokPaths() GrokPaths {
	return ResolveGrokPaths(p.paths.Home, p.envLookup)
}

func (p *Provider) acquireGrokAuthLock(ctx context.Context, gp GrokPaths) (lock.Handle, error) {
	if err := config.EnsurePrivateDir(gp.GrokHome); err != nil {
		return nil, fmt.Errorf("ensure grok home %s: %w", gp.GrokHome, err)
	}
	return lock.AcquireFile(ctx, gp.AuthLockFile, p.lockTimeout)
}

// InspectLive reads the active live Grok credentials and matches them against
// known accounts. Returns strictly non-secret metadata.
func (p *Provider) InspectLive(_ context.Context, accounts []store.AccountRecord) (provider.LiveIdentity, error) {
	gp := p.grokPaths()
	live, err := p.readLiveCredentials(gp)
	if err != nil {
		return provider.LiveIdentity{}, err
	}
	if !live.Found {
		return provider.LiveIdentity{Found: false, Source: live.Source}, nil
	}

	email := live.Auth.EffectiveEmail()
	if email == "" && live.Auth.IsAPIKeyMode() && len(live.Fingerprint) >= 8 {
		email = "api-key:" + live.Fingerprint[:8]
	}

	id := provider.LiveIdentity{
		Found:       true,
		Source:      live.Source,
		Email:       email,
		Subject:     live.Auth.EffectiveSubject(),
		OrgID:       live.Auth.EffectiveOrgID(),
		AuthMethod:  live.Auth.EffectiveAuthMethod(),
		Fingerprint: live.Fingerprint,
		Wiped:       live.IsWiped(),
		Corrupt:     live.Corrupt,
	}
	if !live.Corrupt && !live.IsWiped() {
		id.MatchedID = matchAccountID(live, accounts)
	}
	return id, nil
}

// CaptureLive adopts the currently active Grok login into the encrypted vault.
func (p *Provider) CaptureLive(ctx context.Context, alias string) (store.AccountRecord, error) {
	gp := p.grokPaths()

	// Pre-read outside lock so any network metadata enrichment (email/plan) never holds locks.
	var preAuthHash, enrichedEmail, enrichedPlan, enrichedSub string
	if preLive, preErr := p.readLiveCredentials(gp); preErr == nil && preLive.Found && !preLive.Corrupt && !preLive.IsWiped() {
		preAuthHash = preLive.RawAuthHash
		if preLive.Auth.CursorAccessToken != "" && (preLive.Auth.EffectiveEmail() == "" || preLive.Auth.EffectivePlan() == "") {
			ectx, cancel := context.WithTimeout(ctx, 4*time.Second)
			if me, mErr := p.fetchCursorProfile(ectx, preLive.Auth); mErr == nil && me != nil {
				enrichedEmail = strings.TrimSpace(me.Email)
				enrichedPlan = strings.ToLower(strings.TrimSpace(me.MembershipType))
				enrichedSub = strings.TrimSpace(me.AuthID)
			}
			cancel()
		}
	}

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	authLock, err := p.acquireGrokAuthLock(ctx, gp)
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("acquire grok auth lock: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(gp)
	if err != nil {
		return store.AccountRecord{}, err
	}
	if !live.Found {
		return store.AccountRecord{}, errors.New("no live Grok credentials found")
	}
	if live.Corrupt {
		return store.AccountRecord{}, errors.New("live Grok auth.json is corrupt")
	}
	if live.IsWiped() {
		return store.AccountRecord{}, errors.New("live Grok credentials are wiped (empty tokens); log in first")
	}

	auth := live.Auth
	if preAuthHash != "" && live.RawAuthHash == preAuthHash {
		if auth.EffectiveEmail() == "" && enrichedEmail != "" {
			auth.Email = enrichedEmail
		}
		if auth.EffectivePlan() == "" && enrichedPlan != "" {
			auth.Plan = enrichedPlan
		}
		if auth.EffectiveSubject() == "" && enrichedSub != "" {
			auth.CursorUserID = enrichedSub
		}
	}

	rec, err := p.saveCapturedAccountLocked(captureInput{
		Alias:     alias,
		Auth:      auth,
		RawAuth:   live.RawAuthBytes,
		SetActive: true,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, CollectSecrets(live.Auth)...)
	}
	return rec, nil
}

// AddAPIKey stores a managed xAI API-key Grok account directly in the vault.
func (p *Provider) AddAPIKey(ctx context.Context, apiKey, alias string) (store.AccountRecord, error) {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return store.AccountRecord{}, errors.New("grok API key must not be empty")
	}
	raw, err := BuildAPIKeyAuthJSON(key, p.clock())
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, key)
	}
	parsed, err := ParseAuthJSON(raw)
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, key)
	}
	rec, err := p.saveCapturedAccount(ctx, captureInput{
		Alias:     alias,
		Auth:      parsed,
		RawAuth:   raw,
		SetActive: false,
	})
	if err != nil {
		return store.AccountRecord{}, redactSecrets(err, key)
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

	email := in.Auth.EffectiveEmail()
	if email == "" && in.Auth.IsAPIKeyMode() && len(fp) >= 8 {
		email = "api-key:" + fp[:8]
	}
	subject := in.Auth.EffectiveSubject()
	teamID := in.Auth.EffectiveOrgID()
	plan := in.Auth.EffectivePlan()
	authMethod := in.Auth.EffectiveAuthMethod()

	existing, found := findExistingAccount(reg.AccountsForProvider(ProviderName), subject, teamID, email, fp)
	acctID := DeriveAccountID(subject, teamID, email, fp, in.Auth.IsAPIKeyMode())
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
		Email:         email,
		Subject:       subject,
		TeamID:        teamID,
		Plan:          plan,
		AuthMethod:    authMethod,
		Generation:    1,
		AuthJSON:      json.RawMessage(append([]byte(nil), bytes.TrimSpace(in.RawAuth)...)),
		CapturedAt:    now,
		UpdatedAt:     now,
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
		if snap.TeamID == "" {
			snap.TeamID = prevSnap.TeamID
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
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		}
	}

	rec := store.AccountRecord{
		ID:          acctID,
		Provider:    ProviderName,
		Email:       snap.Email,
		Alias:       strings.TrimSpace(in.Alias),
		Subject:     snap.Subject,
		OrgID:       snap.TeamID,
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

// Switch atomically switches Grok CLI's active credentials to targetID with
// strict lock ordering (ToolLock -> auth.json.lock), outgoing rotation capture,
// durable .journal-grok.json rollback, and post-SaveRegistry roll-forward.
func (p *Provider) Switch(ctx context.Context, targetID string, opts provider.SwitchOptions) (provider.SwitchResult, error) {
	if err := p.vault.ValidateID(targetID); err != nil {
		return provider.SwitchResult{}, err
	}
	gp := p.grokPaths()

	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	pending, otherPending, jErr := p.pendingGrokJournal()
	if jErr != nil {
		return provider.SwitchResult{}, fmt.Errorf("read pending journal before switch: %w", jErr)
	}
	if otherPending != nil {
		return provider.SwitchResult{}, fmt.Errorf("cannot switch grok while %q has an unrecovered switch journal; run `subhop rebuild --recover-journal` first", otherPending.Provider)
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
	if opts.ExpectVaultActiveID != "" && reg.Providers[ProviderName].ActiveID != opts.ExpectVaultActiveID {
		return provider.SwitchResult{Provider: ProviderName, Switched: false, ToID: targetID}, nil
	}

	targetRec, ok := reg.FindAccount(ProviderName, targetID)
	if !ok {
		return provider.SwitchResult{}, fmt.Errorf("grok account %q not found", targetID)
	}
	if targetRec.Quarantined && !opts.Force {
		if p.reconcileLiveForAccountWithToolLock(ctx, gp, reg, &targetRec) {
			_ = p.vault.SaveRegistry(reg)
		}
	}
	if targetRec.Quarantined && !opts.Force {
		return provider.SwitchResult{}, fmt.Errorf("grok account %q is quarantined (%s); re-login or pass --force", targetID, targetRec.QuarantineMsg)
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
			return provider.SwitchResult{}, fmt.Errorf("cannot activate grok account %q while a refresh intent is pending (started %s)", targetID, intent.StartedAt.Format(time.RFC3339))
		}
	}
	secrets := CollectSecrets(targetAuth)

	authLock, err := p.acquireGrokAuthLock(ctx, gp)
	if err != nil {
		return provider.SwitchResult{}, fmt.Errorf("acquire grok auth lock: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(gp)
	if err != nil {
		return provider.SwitchResult{}, redactSecrets(err, secrets...)
	}
	secrets = append(secrets, CollectSecrets(live.Auth)...)

	allGrok := reg.AccountsForProvider(ProviderName)
	var outgoingRec *store.AccountRecord
	var outgoingSnap *Snapshot
	matchedLiveID := ""
	if live.Found && !live.Corrupt && !live.IsWiped() {
		matchedLiveID = matchAccountID(live, allGrok)
	}
	if opts.ExpectLiveID != "" && matchedLiveID != opts.ExpectLiveID {
		return provider.SwitchResult{Provider: ProviderName, Switched: false, ToID: targetID}, nil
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
		return provider.SwitchResult{}, fmt.Errorf("grok account %q is disabled", targetID)
	}
	if targetRec.Disabled {
		res.Warnings = append(res.Warnings, fmt.Sprintf("grok account %q is disabled (skipped by best/rotate; run 'subhop enable grok %s' to re-enable)", targetID, targetID))
	}
	if outgoingRec != nil {
		res.FromID = outgoingRec.ID
		res.FromDesc = accountDesc(*outgoingRec)
	}

	// Benign idempotent no-op when target is already live and clean.
	if !opts.Force && live.Found && !live.Corrupt && !live.IsWiped() {
		if live.Fingerprint == targetFP {
			if !opts.DryRun && reg.Providers[ProviderName].ActiveID != targetID {
				reg.SetActive(ProviderName, targetID)
				_ = p.vault.SaveRegistry(reg)
			}
			res.Switched = false
			return res, nil
		}
		targetClass := ClassifyOutgoing(live, &targetRec, targetSnap, allGrok)
		if targetClass.SafeToCapture() {
			if !opts.DryRun {
				oldFP := targetSnap.Fingerprint()
				targetSnap.AuthJSON = json.RawMessage(append([]byte(nil), bytes.TrimSpace(live.RawAuthBytes)...))
				if e := live.Auth.EffectiveEmail(); e != "" {
					targetSnap.Email = e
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

	classification := ClassifyOutgoing(live, outgoingRec, outgoingSnap, allGrok)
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
			if e := live.Auth.EffectiveEmail(); e != "" {
				outgoingSnap.Email = e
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
		res.Warnings = append(res.Warnings, "live Grok credentials appear wiped; preserved outgoing vault snapshot")
	case ClassCorrupt:
		if len(live.RawAuthBytes) > 0 {
			if bakPath, bErr := p.vault.SaveBackup("foreign", ProviderName, live.RawAuthBytes); bErr == nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("corrupt live credentials quarantined to %s", bakPath))
			}
		}
		if !opts.Force {
			return provider.SwitchResult{}, errors.New("live Grok auth.json is corrupt; quarantined backup saved, re-run with --force to overwrite")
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

	sj := store.SurfaceJournal{
		Surface:                  surfaceAuthFile,
		Path:                     gp.AuthFile,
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

	if err := p.vault.BeginJournal(entry); err != nil {
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("begin switch journal: %w", err), secrets...)
	}

	entry.Phase = "mutating"
	if err := p.vault.UpdateJournal(entry); err != nil {
		_ = p.commitGrokJournal()
		return provider.SwitchResult{}, redactSecrets(fmt.Errorf("advance switch journal: %w", err), secrets...)
	}

	payload := append(bytes.TrimSpace(targetSnap.AuthJSON), '\n')
	if writeErr := p.writeFileAtomic(gp.AuthFile, payload, 0o600); writeErr != nil {
		rbErr := p.rollbackSurfacesLocked(gp, entry)
		if rbErr == nil {
			_ = p.commitGrokJournal()
		}
		combined := fmt.Errorf("write grok auth.json: %w", writeErr)
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", combined, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}

	// Clear short-lived SuperGrok route/token caches so outgoing account caches cannot bleed across accounts.
	removeRegularIfPresent(gp.SubTokenFile)
	removeRegularIfPresent(gp.SubRouteFile)

	targetRec.LastUsedAt = p.clock()
	reg.UpsertAccount(targetRec)
	reg.Activate(ProviderName, targetRec.ID)
	if err := p.vault.SaveRegistry(reg); err != nil {
		rbErr := p.rollbackSurfacesLocked(gp, entry)
		if rbErr == nil {
			_ = p.commitGrokJournal()
		}
		combined := fmt.Errorf("save registry after switch: %w", err)
		if rbErr != nil {
			combined = fmt.Errorf("%w (rollback also failed: %w)", combined, rbErr)
		}
		return provider.SwitchResult{}, redactSecrets(combined, secrets...)
	}
	if err := p.commitGrokJournal(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("switch succeeded but clearing journal failed: %v", err))
	}

	res.Switched = true
	return res, nil
}

func removeRegularIfPresent(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	_ = os.Remove(path)
}

func (p *Provider) rollbackSurfacesLocked(gp GrokPaths, entry store.JournalEntry) error {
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
		if sj.Surface != surfaceAuthFile {
			continue
		}
		targetPath := sj.Path
		if targetPath == "" {
			targetPath = gp.AuthFile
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
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// RecoverJournal recovers an interrupted Grok switch journal under ToolLock and auth.json.lock.
func (p *Provider) RecoverJournal(ctx context.Context, entry store.JournalEntry) error {
	if entry.Provider != "" && entry.Provider != ProviderName {
		return fmt.Errorf("journal provider %q does not match %q", entry.Provider, ProviderName)
	}
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire tool lock for journal recovery: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	pending, _, err := p.pendingGrokJournal()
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
		return p.commitGrokJournal()
	}

	gp := p.grokPaths()
	authLock, err := p.acquireGrokAuthLock(ctx, gp)
	if err != nil {
		return fmt.Errorf("acquire grok auth lock for journal recovery: %w", err)
	}
	defer func() { _ = authLock.Unlock() }()

	reg, regErr := p.vault.LoadRegistry()
	if regErr == nil && reg != nil && entry.TargetID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		committedByGen := entry.JournalGen > 0 && reg.ActiveGen(ProviderName) >= uint64(entry.JournalGen)
		if committedByGen || p.liveMatchesJournalTarget(gp, entry) {
			return p.commitGrokJournal()
		}
	}

	if err := p.rollbackSurfacesLocked(gp, entry); err != nil {
		return err
	}
	if regErr == nil && reg != nil && entry.OutgoingID != "" && reg.Providers[ProviderName].ActiveID == entry.TargetID {
		reg.SetActive(ProviderName, entry.OutgoingID)
		_ = p.vault.SaveRegistry(reg)
	}
	return p.commitGrokJournal()
}

func (p *Provider) liveMatchesJournalTarget(gp GrokPaths, entry store.JournalEntry) bool {
	expectedFP := ""
	for _, s := range entry.Surfaces {
		if s.Surface == surfaceAuthFile && s.ExpectedAfterFingerprint != "" {
			expectedFP = s.ExpectedAfterFingerprint
			break
		}
	}
	if expectedFP == "" {
		return false
	}
	live, err := p.readLiveCredentials(gp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() {
		return false
	}
	return live.Fingerprint == expectedFP
}

func (p *Provider) pendingGrokJournal() (*store.JournalEntry, *store.JournalEntry, error) {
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

func (p *Provider) commitGrokJournal() error {
	return p.vault.CommitJournalFor(ProviderName)
}

func (p *Provider) reconcileLiveForAccount(ctx context.Context, acctID string) (*Snapshot, bool) {
	gp := p.grokPaths()
	preLive, err := p.readLiveCredentials(gp)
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
	if !p.reconcileLiveForAccountWithToolLock(ctx, gp, reg, &rec) {
		return nil, false
	}
	_ = p.vault.SaveRegistry(reg)
	updated, rerr := p.readSnapshot(acctID)
	if rerr != nil {
		return nil, false
	}
	return updated, true
}

func (p *Provider) reconcileLiveForAccountWithToolLock(ctx context.Context, gp GrokPaths, reg *store.Registry, rec *store.AccountRecord) bool {
	if rec == nil || reg == nil {
		return false
	}
	snap, err := p.readSnapshot(rec.ID)
	if err != nil || snap == nil {
		return false
	}
	authLock, err := p.acquireGrokAuthLock(ctx, gp)
	if err != nil {
		return false
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(gp)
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
	if e := live.Auth.EffectiveEmail(); e != "" {
		snap.Email = e
	}
	if s := live.Auth.EffectiveSubject(); s != "" {
		snap.Subject = s
	}
	if tid := live.Auth.EffectiveOrgID(); tid != "" {
		snap.TeamID = tid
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
	if snap.TeamID != "" {
		rec.OrgID = snap.TeamID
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
		return store.AccountRecord{}, fmt.Errorf("parse grok snapshot %s: %w", id, err)
	}
	if snap.AccountID == "" {
		snap.AccountID = id
	}
	parsed, err := snap.ParseAuth()
	if err != nil {
		return store.AccountRecord{}, fmt.Errorf("parse auth_json in grok snapshot %s: %w", id, err)
	}
	fp := CredentialFingerprint(parsed, snap.AuthJSON)
	email := snap.Email
	if email == "" {
		email = parsed.EffectiveEmail()
	}
	if email == "" && parsed.IsAPIKeyMode() && len(fp) >= 8 {
		email = "api-key:" + fp[:8]
	}
	subject := snap.Subject
	if subject == "" {
		subject = parsed.EffectiveSubject()
	}
	teamID := snap.TeamID
	if teamID == "" {
		teamID = parsed.EffectiveOrgID()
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
		OrgID:       teamID,
		AuthMethod:  authMethod,
		Plan:        plan,
		Fingerprint: fp,
		Generation:  snap.Generation,
		AddedAt:     addedAt,
		LastUsedAt:  lastUsed,
	}, nil
}

// DoctorPermissionTargets exposes Grok local auth.json for `doctor --fix`.
func (p *Provider) DoctorPermissionTargets() []provider.DoctorPermissionTarget {
	gp := p.grokPaths()
	return []provider.DoctorPermissionTarget{
		{Path: gp.AuthFile, Mode: 0o600},
	}
}

// DoctorLockTargets exposes Grok local locks for `doctor --fix`.
func (p *Provider) DoctorLockTargets() []provider.DoctorLockTarget {
	return nil
}

// ReconcileQuarantinedLive reconciles healthy live Grok credentials and clears false quarantine.
func (p *Provider) ReconcileQuarantinedLive(ctx context.Context, accountID string) (bool, error) {
	_, healed := p.reconcileLiveForAccount(ctx, accountID)
	return healed, nil
}

// Doctor runs read-only diagnostics for Grok CLI health, security, permissions,
// pending journals, token expiry, duplicate lineage, and active drift.
func (p *Provider) Doctor(_ context.Context, reg *store.Registry) []provider.DoctorCheck {
	gp := p.grokPaths()
	var checks []provider.DoctorCheck

	if bin, err := exec.LookPath(p.grokBin); err != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.binary",
			Status:      "warn",
			Detail:      fmt.Sprintf("%q not found in PATH", p.grokBin),
			Remediation: "Install Grok CLI and ensure `grok` is in PATH",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "grok.binary",
			Status: "ok",
			Detail: bin,
		})
	}

	checks = append(checks, checkGrokPaths(gp))
	checks = append(checks, checkGrokPermissions(gp))

	if j, jErr := p.vault.PendingJournalFor(ProviderName); jErr != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.journal",
			Status:      "fail",
			Detail:      "unreadable grok switch journal: " + jErr.Error(),
			Remediation: "Run `subhop rebuild --recover-journal`",
		})
	} else if j != nil {
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.journal",
			Status:      "warn",
			Detail:      fmt.Sprintf("pending switch journal (phase=%s, target=%s)", j.Phase, j.TargetID),
			Remediation: "Run `subhop rebuild --recover-journal` to complete or roll back",
		})
	} else {
		checks = append(checks, provider.DoctorCheck{
			Name:   "grok.journal",
			Status: "ok",
			Detail: "no pending grok switch journal",
		})
	}

	var accounts []store.AccountRecord
	if reg != nil {
		accounts = reg.AccountsForProvider(ProviderName)
	}
	live, liveErr := p.readLiveCredentials(gp)
	switch {
	case liveErr != nil:
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.live",
			Status:      "fail",
			Detail:      "failed to read live Grok credentials: " + liveErr.Error(),
			Remediation: "Inspect " + gp.AuthFile + " or run `grok login`",
		})
	case !live.Found:
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.live",
			Status:      "warn",
			Detail:      "no active Grok credentials found",
			Remediation: "Run `grok login` or `subhop login --provider grok`",
		})
	case live.Corrupt:
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.live",
			Status:      "fail",
			Detail:      "live Grok auth.json is corrupt",
			Remediation: "Run `subhop use --provider grok <account> --force` or `grok login`",
		})
	case live.IsWiped():
		checks = append(checks, provider.DoctorCheck{
			Name:        "grok.live",
			Status:      "warn",
			Detail:      "live Grok credentials are empty/wiped",
			Remediation: "Run `subhop use --provider grok <account>` or `grok login`",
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
				detail = fmt.Sprintf("active drift: registry expects %s, live is unmanaged (%s)", expectedID, live.Auth.EffectiveEmail())
			}
			checks = append(checks, provider.DoctorCheck{
				Name:        "grok.live",
				Status:      "warn",
				Detail:      detail,
				Remediation: "Run `subhop add --provider grok` to adopt live login or `subhop use --provider grok <account>`",
			})
		} else {
			checks = append(checks, provider.DoctorCheck{
				Name:   "grok.live",
				Status: "ok",
				Detail: fmt.Sprintf("live %s credentials healthy (source=%s)", live.Auth.EffectiveAuthMethod(), live.Source),
			})
		}
	}

	checks = append(checks, p.checkRefreshIntentsAndExpiry(accounts)...)
	checks = append(checks, p.checkDuplicateLineage(accounts))
	return checks
}

func checkGrokPaths(gp GrokPaths) provider.DoctorCheck {
	if info, err := os.Lstat(gp.GrokHome); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return provider.DoctorCheck{
				Name:        "grok.paths",
				Status:      "warn",
				Detail:      fmt.Sprintf("GROK_HOME %s is a symlink", gp.GrokHome),
				Remediation: "Point GROK_HOME to a regular private directory (chmod 0700)",
			}
		}
	}
	if err := store.CheckRegularOrAbsent(gp.AuthFile); err != nil {
		return provider.DoctorCheck{
			Name:        "grok.paths",
			Status:      "fail",
			Detail:      err.Error(),
			Remediation: fmt.Sprintf("Replace symlink/special file at %s with a regular 0600 file", gp.AuthFile),
		}
	}
	return provider.DoctorCheck{
		Name:   "grok.paths",
		Status: "ok",
		Detail: gp.AuthFile,
	}
}

func checkGrokPermissions(gp GrokPaths) provider.DoctorCheck {
	if runtime.GOOS == "windows" {
		return provider.DoctorCheck{
			Name:   "grok.permissions",
			Status: "ok",
			Detail: "POSIX mode bits skipped on Windows",
		}
	}
	info, err := os.Lstat(gp.AuthFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return provider.DoctorCheck{
				Name:   "grok.permissions",
				Status: "ok",
				Detail: "auth.json not present yet",
			}
		}
		return provider.DoctorCheck{
			Name:   "grok.permissions",
			Status: "warn",
			Detail: err.Error(),
		}
	}
	if !info.Mode().IsRegular() {
		return provider.DoctorCheck{
			Name:        "grok.permissions",
			Status:      "fail",
			Detail:      gp.AuthFile + " is not a regular file",
			Remediation: "Replace with a regular file (chmod 0600)",
		}
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return provider.DoctorCheck{
			Name:        "grok.permissions",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s has permissive mode %04o (want 0600)", gp.AuthFile, mode),
			Remediation: fmt.Sprintf("chmod 0600 %s", gp.AuthFile),
		}
	}
	return provider.DoctorCheck{
		Name:   "grok.permissions",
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
		if auth.CursorExpiresAt != nil && !auth.CursorExpiresAt.After(now) && strings.TrimSpace(auth.CursorRefreshToken) == "" {
			expiryWarns = append(expiryWarns, fmt.Sprintf("%s session expired and has no refresh token", label))
		}
	}

	out := make([]provider.DoctorCheck, 0, 2)
	if len(intentWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "grok.refresh_intents",
			Status:      "warn",
			Detail:      strings.Join(intentWarns, "; "),
			Remediation: "Re-authenticate quarantined accounts via `subhop login --provider grok`",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "grok.refresh_intents",
			Status: "ok",
			Detail: fmt.Sprintf("all %d grok accounts have clean refresh state", len(accounts)),
		})
	}

	if len(expiryWarns) > 0 {
		out = append(out, provider.DoctorCheck{
			Name:        "grok.token_expiry",
			Status:      "warn",
			Detail:      strings.Join(expiryWarns, "; "),
			Remediation: "Re-login affected accounts with `subhop login --provider grok`",
		})
	} else {
		out = append(out, provider.DoctorCheck{
			Name:   "grok.token_expiry",
			Status: "ok",
			Detail: fmt.Sprintf("all %d grok accounts have healthy token lifetimes", len(accounts)),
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
		rt := strings.TrimSpace(auth.XAIRefreshToken)
		if rt == "" {
			rt = strings.TrimSpace(auth.CursorRefreshToken)
		}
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
	if v, ok := lookup("XAI_API_KEY"); ok && strings.TrimSpace(v) != "" {
		issues = append(issues, "XAI_API_KEY is set in env (may override Grok subscription auth)")
	}
	if len(issues) > 0 {
		return provider.DoctorCheck{
			Name:        "grok.duplicate_lineage",
			Status:      "warn",
			Detail:      strings.Join(issues, "; "),
			Remediation: "Remove duplicate Grok slots (`subhop remove --provider grok <id>`) or unset XAI_API_KEY when using subscription login",
		}
	}
	return provider.DoctorCheck{
		Name:   "grok.duplicate_lineage",
		Status: "ok",
		Detail: "all saved Grok accounts have distinct refresh token lineage",
	}
}

func (p *Provider) readLiveCredentials(gp GrokPaths) (*LiveCredentials, error) {
	live := &LiveCredentials{Source: "file"}
	fileBytes, fileExisted, err := readFileIfPresent(gp.AuthFile)
	if err != nil {
		return nil, fmt.Errorf("read live grok auth.json: %w", err)
	}
	live.FileExisted = fileExisted
	live.RawFileBytes = fileBytes
	if fileExisted {
		live.Found = true
		live.RawAuthBytes = fileBytes
		live.RawAuthHash = store.SHA256Hex(fileBytes)
		parsed, parseErr := ParseAuthJSON(fileBytes)
		if parseErr != nil {
			live.Corrupt = true
		} else {
			live.Auth = parsed
			live.Fingerprint = CredentialFingerprint(parsed, fileBytes)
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
		return nil, fmt.Errorf("decode grok snapshot %s: %w", id, err)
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
		return fmt.Errorf("encode grok snapshot: %w", err)
	}
	return p.vault.WriteSnapshot(ProviderName, snap.AccountID, append(encoded, '\n'))
}

func matchAccountID(live *LiveCredentials, accounts []store.AccountRecord) string {
	if live == nil || !live.Found || live.Corrupt || live.IsWiped() {
		return ""
	}
	if live.Fingerprint != "" {
		for _, a := range accounts {
			if a.Fingerprint == live.Fingerprint {
				return a.ID
			}
		}
	}
	sub := live.Auth.EffectiveSubject()
	orgID := live.Auth.EffectiveOrgID()
	if sub != "" {
		for _, a := range accounts {
			if a.Subject == sub && (a.OrgID == "" || orgID == "" || a.OrgID == orgID) {
				return a.ID
			}
		}
	}
	email := live.Auth.EffectiveEmail()
	if email != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, email) &&
				(a.OrgID == "" || orgID == "" || a.OrgID == orgID) &&
				(a.Subject == "" || sub == "" || a.Subject == sub) {
				return a.ID
			}
		}
	}
	return ""
}

func findExistingAccount(accounts []store.AccountRecord, subject, teamID, email, fp string) (store.AccountRecord, bool) {
	if subject != "" {
		for _, a := range accounts {
			if a.Subject == subject && (a.OrgID == "" || teamID == "" || a.OrgID == teamID) {
				return a, true
			}
		}
	}
	if email != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, email) &&
				(a.OrgID == "" || teamID == "" || a.OrgID == teamID) &&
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
