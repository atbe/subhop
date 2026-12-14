package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	DefaultTokenURL          = "https://platform.claude.com/v1/oauth/token"
	DefaultUsageURL          = "https://api.anthropic.com/api/oauth/usage"
	DefaultProfileURL        = "https://api.anthropic.com/api/oauth/profile"
	DefaultMessagesURL       = "https://api.anthropic.com/v1/messages"
	DefaultOAuthClientID     = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	DefaultClaudeOAuthScopes = "user:file_upload user:inference user:mcp_servers user:profile user:sessions:claude_code"
	AnthropicOAuthBeta       = "oauth-2025-04-20"
	AnthropicAPIVersion      = "2023-06-01"
	DefaultClaudeUserAgent   = "subhop/dev"
	DefaultHaikuProbeModel   = "claude-haiku-4-5"
	HaikuProbeSystemPrompt   = "You are Claude Code, Anthropic's official CLI for Claude."
	RefreshHTTPTimeout       = 30 * time.Second
	UsageHTTPTimeout         = 15 * time.Second
	ProfileHTTPTimeout       = 5 * time.Second
	RefreshExpiryWarnWindow  = 7 * 24 * time.Hour
	maxAPIResponseBytes      = 1 << 20
)

// RateLimitError carries a parsed Retry-After duration from an HTTP 429 response
// (e.g. token refresh) so callers can record UsageCache backoff without quarantining.
type RateLimitError struct {
	StatusCode int
	RetryAfter time.Duration
	Message    string
}

func (e *RateLimitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("rate limited (HTTP %d)", e.StatusCode)
}

type tokenRefreshRequest struct {
	GrantType    string `json:"grant_type"`
	RefreshToken string `json:"refresh_token"`
	ClientID     string `json:"client_id"`
	Scope        string `json:"scope,omitempty"`
}

type tokenRefreshResponse struct {
	AccessToken           string `json:"access_token"`
	RefreshToken          string `json:"refresh_token"`
	ExpiresIn             int64  `json:"expires_in"`
	RefreshTokenExpiresIn int64  `json:"refresh_token_expires_in"`
	Scope                 string `json:"scope"`
	Error                 string `json:"error"`
	ErrorDescription      string `json:"error_description"`
}

type usageWindowResp struct {
	Utilization        *float64 `json:"utilization"`
	UtilizationPrecise *float64 `json:"utilization_precise"`
	ResetsAt           string   `json:"resets_at"`
}

type usageLimitScope struct {
	Model *struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	} `json:"model"`
}

type usageLimitResp struct {
	Kind           string           `json:"kind"`
	Group          string           `json:"group"`
	Percent        *float64         `json:"percent"`
	PercentPrecise *float64         `json:"percent_precise"`
	ResetsAt       string           `json:"resets_at"`
	Scope          *usageLimitScope `json:"scope"`
}

type usageAPIResponse struct {
	FiveHour          *usageWindowResp `json:"five_hour"`
	SevenDay          *usageWindowResp `json:"seven_day"`
	SevenDaySonnet    *usageWindowResp `json:"seven_day_sonnet"`
	SevenDayOpus      *usageWindowResp `json:"seven_day_opus"`
	SevenDayOAuthApps *usageWindowResp `json:"seven_day_oauth_apps"`
	Limits            []usageLimitResp `json:"limits"`
}

var _ provider.ForceQuotaFetcher = (*Provider)(nil)

type profileAPIResponse struct {
	Account struct {
		UUID  string `json:"uuid"`
		Email string `json:"email"`
	} `json:"account"`
	Organization struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"organization"`
}

// CLIAuthStatus holds parsed output from `claude auth status`.
type CLIAuthStatus struct {
	LoggedIn   bool   `json:"loggedIn"`
	AuthMethod string `json:"authMethod,omitempty"`
	Email      string `json:"email,omitempty"`
	OrgID      string `json:"orgId,omitempty"`
	OrgName    string `json:"orgName,omitempty"`
	Plan       string `json:"subscriptionType,omitempty"`
}

// CheckCLIAuthStatus runs `claude auth status` locally to inspect CLI auth state.
func (p *Provider) CheckCLIAuthStatus(ctx context.Context) (*CLIAuthStatus, error) {
	if p.claudeBin == "" {
		return nil, errors.New("claude binary not configured")
	}
	bin, err := exec.LookPath(p.claudeBin)
	if err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, "auth", "status")
	cmd.Env = p.baseEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Some versions return non-zero when logged out while still writing JSON.
		if parsed, ok := parseCLIAuthStatus(stdout.Bytes()); ok {
			return parsed, nil
		}
		return nil, redactSecrets(fmt.Errorf("claude auth status: %w", err))
	}
	parsed, ok := parseCLIAuthStatus(stdout.Bytes())
	if !ok {
		return nil, errors.New("unexpected claude auth status output")
	}
	return parsed, nil
}

func parseCLIAuthStatus(raw []byte) (*CLIAuthStatus, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	var st CLIAuthStatus
	if err := json.Unmarshal(trimmed, &st); err == nil {
		return &st, true
	}
	lower := strings.ToLower(string(trimmed))
	if strings.Contains(lower, "not logged in") || strings.Contains(lower, "logged out") {
		return &CLIAuthStatus{LoggedIn: false}, true
	}
	if strings.Contains(lower, "logged in") {
		return &CLIAuthStatus{LoggedIn: true}, true
	}
	return nil, false
}

// FetchProfile fetches /api/oauth/profile for a live access token and binds the
// returned identity to rawCredHash. Must never be called while holding locks.
func (p *Provider) FetchProfile(ctx context.Context, accessToken, rawCredHash string) (*ProfileProof, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" || rawCredHash == "" {
		return nil, errors.New("missing access token or credential hash")
	}
	tctx, cancel := context.WithTimeout(ctx, ProfileHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, p.profileURL, http.NoBody)
	if err != nil {
		return nil, redactSecrets(err, accessToken)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("anthropic-beta", AnthropicOAuthBeta)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.userAgentHeader())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, redactSecrets(err, accessToken)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return nil, redactSecrets(err, accessToken)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, redactSecrets(fmt.Errorf("profile API returned HTTP %d", resp.StatusCode), accessToken, string(body))
	}
	var parsed profileAPIResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse profile response: %w", err)
	}
	return &ProfileProof{
		RawCredHash:      rawCredHash,
		AccountUUID:      strings.TrimSpace(parsed.Account.UUID),
		OrganizationUUID: strings.TrimSpace(parsed.Organization.UUID),
		Email:            strings.TrimSpace(parsed.Account.Email),
	}, nil
}

// RefreshAccount serializes single-use refresh-token consumption for acctID using
// a per-slot consume lock and durable RefreshIntent marker.
//
// Invariants:
//   - Never holds ToolLock across network I/O.
//   - Refuses to consume when an active isolated session owns the slot's refresh token.
//   - If an unresolved RefreshIntent already exists, quarantines the slot instead of
//     retrying a potentially spent single-use refresh token.
//   - Clears RefreshIntent ONLY after the successor credential is durably persisted.
func (p *Provider) RefreshAccount(ctx context.Context, acctID string, isActive bool) (*Snapshot, error) {
	if err := p.vault.ValidateID(acctID); err != nil {
		return nil, err
	}
	consumeLockPath := filepath.Join(p.paths.AccountsDir, ProviderName, ".consume-"+acctID+".lock")
	consumeLock, err := lock.AcquireFile(ctx, consumeLockPath, p.lockTimeout)
	if err != nil {
		return nil, fmt.Errorf("acquire consume lock for %s: %w", acctID, err)
	}
	defer func() { _ = consumeLock.Unlock() }()

	// Refuse to consume if an isolated `subhop run` session currently owns this slot.
	if p.isIsolatedSessionRunning(acctID) {
		return nil, fmt.Errorf("cannot refresh %s while an isolated claude session is running for this slot", acctID)
	}

	// Refuse to consume if active native Claude Code currently holds a fresh OAuth refresh lock.
	if isActive {
		cp := p.claudePaths()
		if isFreshLockDir(lock.ClaudeOAuthRefreshLockDir(cp.ConfigHome), lock.ClaudeCredentialsStaleness) {
			return nil, fmt.Errorf("cannot refresh %s while active claude process holds oauth refresh lock", acctID)
		}
	}

	// Before checking unresolved intents or POSTing a stored refresh token,
	// reconcile any fresher verified token from live credentials so a token
	// already rotated by native Claude Code is never overwritten or falsely quarantined.
	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acctID); ok && reconciled != nil {
			if rOAuth, parseErr := reconciled.ParseOAuth(); parseErr == nil {
				now := p.clock()
				if exp := rOAuth.AccessExpiresAtTime(); rOAuth.AccessToken != "" && exp != nil && exp.After(now.Add(60*time.Second)) {
					return reconciled, nil
				}
			}
		}
	}

	// Check for an unresolved prior refresh intent (crash between POST and persist).
	intent, err := p.vault.ReadRefreshIntent(ProviderName, acctID)
	if err != nil {
		return nil, fmt.Errorf("read refresh intent for %s: %w", acctID, err)
	}
	if intent != nil {
		p.quarantineSlot(ctx, acctID, "interrupted refresh; reconcile or re-login")
		return nil, fmt.Errorf("account %s quarantined: unresolved refresh intent from %s (reconcile or re-login)", acctID, intent.StartedAt.Format(time.RFC3339))
	}

	snap, err := p.readSnapshot(acctID)
	if err != nil {
		return nil, err
	}
	if snap.IsAPIKeyMode() {
		return snap, nil
	}
	oauth, err := snap.ParseOAuth()
	if err != nil {
		return nil, err
	}

	// If another caller already refreshed the token with >60s remaining, skip POST.
	now := p.clock()
	if exp := oauth.AccessExpiresAtTime(); oauth.AccessToken != "" && exp != nil && exp.After(now.Add(60*time.Second)) {
		return snap, nil
	}
	if strings.TrimSpace(oauth.RefreshToken) == "" {
		return nil, fmt.Errorf("account %s has no refresh token", acctID)
	}

	// Abort before writing intent if caller context is already canceled.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	beforeFP := snap.Fingerprint()
	secrets := collectOAuthSecrets(oauth)

	// Persist durable RefreshIntent BEFORE POSTing the single-use grant.
	if err := p.vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         acctID,
		StartedAt:         now,
		BeforeFingerprint: beforeFP,
	}); err != nil {
		return nil, fmt.Errorf("write refresh intent: %w", err)
	}

	// Detach single-use token POST & persistence from interactive caller cancellation
	// (e.g. quitting the TUI) once committed to send, bounded by RefreshHTTPTimeout,
	// so an already-consumed rotation is not dropped mid-flight.
	postCtx := context.WithoutCancel(ctx)
	refreshed, statusCode, retryAfter, bodyText, sentOnWire, postErr := p.postTokenRefresh(postCtx, oauth.RefreshToken, oauth.Scopes)

	// Test hook to simulate crash immediately after server POST before persisting successor.
	if postErr == nil && p.afterRefreshPOST != nil {
		if hookErr := p.afterRefreshPOST(); hookErr != nil {
			// Leave RefreshIntent on disk to model abrupt process termination.
			return nil, redactSecrets(hookErr, secrets...)
		}
	}

	if postErr != nil {
		if !sentOnWire {
			// Request failed before any bytes were written to the server (offline, DNS,
			// connection refused, or pre-send cancellation): grant was NOT consumed.
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, redactSecrets(fmt.Errorf("token refresh request failed before send: %w", postErr), secrets...)
		}
		// Uncertain outcome: server may have consumed the single-use refresh token.
		// Leave RefreshIntent in place AND quarantine the slot.
		p.quarantineSlot(postCtx, acctID, "uncertain refresh outcome; reconcile or re-login")
		return nil, redactSecrets(fmt.Errorf("token refresh request failed: %w", postErr), secrets...)
	}

	if statusCode != http.StatusOK {
		if statusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(bodyText), "invalid_grant") {
			// Re-check live credentials in case native Claude rotated concurrently while POST ran.
			if isActive {
				if reconciled, ok := p.reconcileLiveForAccount(postCtx, acctID); ok && reconciled != nil {
					_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
					return reconciled, nil
				}
			}
			p.quarantineSlot(postCtx, acctID, "refresh token rejected (invalid_grant); re-login required")
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, fmt.Errorf("account %s refresh token rejected (invalid_grant); re-login required", acctID)
		}
		if statusCode >= 500 {
			// Server 5xx could have rotated server-side before failing response.
			p.quarantineSlot(postCtx, acctID, fmt.Sprintf("uncertain refresh outcome (HTTP %d); reconcile or re-login", statusCode))
			return nil, fmt.Errorf("token refresh failed with HTTP %d; slot quarantined", statusCode)
		}
		if statusCode == http.StatusTooManyRequests {
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, &RateLimitError{
				StatusCode: statusCode,
				RetryAfter: retryAfter,
				Message:    fmt.Sprintf("token refresh rate limited (HTTP %d)", statusCode),
			}
		}
		// 4xx other than invalid_grant: grant not consumed.
		_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		return nil, redactSecrets(fmt.Errorf("token refresh failed with HTTP %d", statusCode), secrets...)
	}

	if strings.TrimSpace(refreshed.AccessToken) == "" {
		p.quarantineSlot(postCtx, acctID, "empty access token in refresh response; reconcile or re-login")
		return nil, errors.New("token refresh returned empty access_token")
	}

	// Update claudeAiOauth preserving any unknown fields.
	newOAuthRaw, err := patchOAuthJSON(snap.ClaudeAiOAuth, func(m map[string]any) {
		m["accessToken"] = refreshed.AccessToken
		if strings.TrimSpace(refreshed.RefreshToken) != "" {
			m["refreshToken"] = refreshed.RefreshToken
		}
		if refreshed.ExpiresIn > 0 {
			m["expiresAt"] = p.clock().Add(time.Duration(refreshed.ExpiresIn) * time.Second).UnixMilli()
		}
		if refreshed.RefreshTokenExpiresIn > 0 {
			m["refreshTokenExpiresAt"] = p.clock().Add(time.Duration(refreshed.RefreshTokenExpiresIn) * time.Second).UnixMilli()
		}
		if strings.TrimSpace(refreshed.Scope) != "" {
			m["scopes"] = strings.Fields(refreshed.Scope)
		}
	})
	if err != nil {
		return nil, redactSecrets(err, secrets...)
	}

	snap.ClaudeAiOAuth = newOAuthRaw
	snap.Generation++
	snap.RecordSpentAncestor(beforeFP)
	snap.UpdatedAt = p.clock()

	// Persist successor to vault and registry under short ToolLock.
	if err := p.persistRefreshedSnapshot(postCtx, snap); err != nil {
		return nil, redactSecrets(err, secrets...)
	}

	// Always re-check live ownership under the Claude lock triad after POST:
	// even if the slot was inactive pre-POST, it may have become active while
	// POST was in flight, so live must never be left holding the spent token.
	if err := p.syncRefreshedToLive(postCtx, snap, beforeFP); err != nil {
		return nil, redactSecrets(fmt.Errorf("sync refreshed credentials to live: %w", err), secrets...)
	}

	// Only clear RefreshIntent AFTER successor is durably persisted.
	if err := p.vault.ClearRefreshIntent(ProviderName, acctID); err != nil {
		return snap, fmt.Errorf("clear refresh intent: %w", err)
	}
	return snap, nil
}

func (p *Provider) postTokenRefresh(ctx context.Context, refreshToken string, scopes []string) (tokenRefreshResponse, int, time.Duration, string, bool, error) {
	tctx, cancel := context.WithTimeout(ctx, RefreshHTTPTimeout)
	defer cancel()

	var wroteHeaders atomic.Bool
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() {
			wroteHeaders.Store(true)
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				wroteHeaders.Store(true)
			}
		},
	}
	tctx = httptrace.WithClientTrace(tctx, trace)

	scopeStr := strings.TrimSpace(strings.Join(scopes, " "))
	if scopeStr == "" {
		scopeStr = DefaultClaudeOAuthScopes
	}
	payload, err := json.Marshal(tokenRefreshRequest{
		GrantType:    "refresh_token",
		RefreshToken: refreshToken,
		ClientID:     p.oauthClientID,
		Scope:        scopeStr,
	})
	if err != nil {
		return tokenRefreshResponse{}, 0, 0, "", false, err
	}
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, p.tokenURL, bytes.NewReader(payload))
	if err != nil {
		return tokenRefreshResponse{}, 0, 0, "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.userAgentHeader())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return tokenRefreshResponse{}, 0, 0, "", wroteHeaders.Load(), err
	}
	defer func() { _ = resp.Body.Close() }()

	var retryAfter time.Duration
	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), p.clock())
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return tokenRefreshResponse{}, resp.StatusCode, retryAfter, "", true, err
	}
	var parsed tokenRefreshResponse
	_ = json.Unmarshal(body, &parsed)
	return parsed, resp.StatusCode, retryAfter, string(body), true, nil
}

func (p *Provider) persistRefreshedSnapshot(ctx context.Context, snap *Snapshot) error {
	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire tool lock to persist refresh: %w", err)
	}
	defer func() { _ = tl.Unlock() }()

	if err := p.writeSnapshot(snap); err != nil {
		return err
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return err
	}
	if rec, ok := reg.FindAccount(ProviderName, snap.AccountID); ok {
		rec.Fingerprint = snap.Fingerprint()
		rec.Generation = snap.Generation
		rec.Quarantined = false
		rec.QuarantineMsg = ""
		rec.QuarantineAt = nil
		reg.UpsertAccount(rec)
		return p.vault.SaveRegistry(reg)
	}
	return nil
}

func (p *Provider) syncRefreshedToLive(ctx context.Context, snap *Snapshot, beforeFP string) error {
	cp := p.claudePaths()
	triad, err := lock.AcquireClaudeTriad(ctx, cp.ConfigHome, cp.GlobalConfig, p.lockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = triad.Unlock() }()

	if isLockLost(triad) {
		return lock.ErrLockLost
	}

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() {
		return err
	}
	newFP := snap.Fingerprint()
	if live.Fingerprint == newFP {
		return nil
	}
	// Update live if it currently holds the spent token or matches this slot's identity.
	liveOwnsSlot := live.Fingerprint == beforeFP ||
		(snap.Subject != "" && live.EffectiveSubject() == snap.Subject &&
			(snap.OrgID == "" || live.EffectiveOrgID() == "" || live.EffectiveOrgID() == snap.OrgID))
	if !liveOwnsSlot {
		return nil
	}
	return p.writeLiveCredentials(ctx, cp, live, snap.ClaudeAiOAuth)
}

func (p *Provider) quarantineSlot(ctx context.Context, acctID, msg string) {
	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return
	}
	defer func() { _ = tl.Unlock() }()

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return
	}
	rec, ok := reg.FindAccount(ProviderName, acctID)
	if !ok {
		return
	}
	now := p.clock()
	rec.Quarantined = true
	rec.QuarantineMsg = msg
	rec.QuarantineAt = &now
	reg.UpsertAccount(rec)
	_ = p.vault.SaveRegistry(reg)
}

// FetchQuota fetches normalized remaining quota for acct using the lease-based
// UsageCache (180s freshness floor, AIMD backoff, Retry-After handling).
func (p *Provider) FetchQuota(ctx context.Context, acct store.AccountRecord, isActive bool) (provider.QuotaSnapshot, error) {
	return p.FetchQuotaWithForce(ctx, acct, isActive, false)
}

func (p *Provider) freshnessFloor() time.Duration {
	floor := provider.DefaultClaudeFreshness
	if p.settings.UsageFreshnessSec > 0 {
		if custom := time.Duration(p.settings.UsageFreshnessSec) * time.Second; custom > floor {
			floor = custom
		}
	}
	return floor
}

// FetchQuotaWithForce allows callers to bypass the freshness floor when explicitly refreshing.
func (p *Provider) FetchQuotaWithForce(ctx context.Context, acct store.AccountRecord, isActive, force bool) (provider.QuotaSnapshot, error) {
	key := provider.CacheKey(ProviderName, acct.ID)
	floor := p.freshnessFloor()
	toFetch, cached, lease, err := p.usageCache.Reserve(ctx, []string{key}, floor, force)
	if err != nil {
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      acct.Plan,
			Error:     err.Error(),
		}, err
	}

	if len(toFetch) == 0 {
		if snap, ok := cached[key]; ok {
			snap.Source = "cache"
			return snap, nil
		}
		errMsg := "quota fetch deferred by cache lease or rate-limit backoff"
		var backoff *time.Time
		if entry, ok, peekErr := p.usageCache.Peek(ctx, key); peekErr == nil && ok {
			if strings.TrimSpace(entry.LastError) != "" {
				errMsg = entry.LastError
			}
			if entry.BackoffUntil != nil && p.clock().Before(*entry.BackoffUntil) {
				backoff = entry.BackoffUntil
			}
		}
		return provider.QuotaSnapshot{
			Provider:     ProviderName,
			AccountID:    acct.ID,
			Plan:         acct.Plan,
			Source:       "cache",
			Stale:        true,
			Error:        errMsg,
			BackoffUntil: backoff,
		}, nil
	}

	if strings.EqualFold(acct.AuthMethod, AuthMethodAPIKey) {
		qSnap := provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      PlanAPIKey,
			Source:    "api-key",
			FetchedAt: p.clock(),
		}
		_ = p.usageCache.RecordSuccess(ctx, key, lease, qSnap, floor)
		return qSnap, nil
	}

	// Reconcile any fresher verified live credentials into the vault before using
	// the snapshot (prevents posting a spent refresh token when native Claude Code
	// rotated tokens on disk, and self-heals false quarantine on active slots).
	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acct.ID); ok && reconciled != nil {
			acct.Quarantined = false
			acct.QuarantineMsg = ""
		}
	}

	// Best-effort local CLI auth status check for active account.
	cliPlan := acct.Plan
	if isActive {
		if st, stErr := p.CheckCLIAuthStatus(ctx); stErr == nil && st != nil && st.Plan != "" && cliPlan == "" {
			cliPlan = st.Plan
		}
	}

	snapDoc, err := p.readSnapshot(acct.ID)
	if err != nil {
		_ = p.usageCache.RecordFailure(ctx, key, lease, err.Error(), false, 0)
		return fallbackOrError(cached[key], acct, err), err
	}
	if snapDoc.IsAPIKeyMode() {
		qSnap := provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      PlanAPIKey,
			Source:    "api-key",
			FetchedAt: p.clock(),
		}
		_ = p.usageCache.RecordSuccess(ctx, key, lease, qSnap, floor)
		return qSnap, nil
	}
	oauth, err := snapDoc.ParseOAuth()
	if err != nil {
		_ = p.usageCache.RecordFailure(ctx, key, lease, err.Error(), false, 0)
		return fallbackOrError(cached[key], acct, err), err
	}
	if cliPlan == "" {
		cliPlan = EffectivePlan(oauth, snapDoc.ParseAccount())
	}

	// Check if access token needs refresh before calling usage endpoint.
	refreshedThisCall := false
	now := p.clock()
	if exp := oauth.AccessExpiresAtTime(); (oauth.AccessToken == "" || (exp != nil && !exp.After(now.Add(30*time.Second)))) && !oauth.IsSetupToken() && oauth.RefreshToken != "" && !acct.Quarantined {
		updated, refErr := p.RefreshAccount(ctx, acct.ID, isActive)
		if refErr != nil {
			redacted := redactSecrets(refErr, collectOAuthSecrets(oauth)...)
			var rle *RateLimitError
			if errors.As(refErr, &rle) {
				_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), true, rle.RetryAfter)
				return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
			}
			_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), false, 0)
			return fallbackOrError(cached[key], acct, redacted), redacted
		}
		snapDoc = updated
		oauth, _ = snapDoc.ParseOAuth()
		refreshedThisCall = true
	}

	loginExp := oauth.RefreshExpiresAtTime()

	if oauth.IsSetupToken() {
		if !p.headerProbeEnabled() {
			msg := "setup-token (user:inference only) cannot query /api/oauth/usage; set SUBHOP_CLAUDE_HEADER_PROBE=1 for 1-token Haiku header probe"
			_ = p.usageCache.RecordFailure(ctx, key, lease, msg, false, 0)
			return provider.QuotaSnapshot{
				Provider:       ProviderName,
				AccountID:      acct.ID,
				Plan:           cliPlan,
				Source:         "header_probe",
				FetchedAt:      p.clock(),
				Stale:          true,
				Error:          msg,
				LoginExpiresAt: loginExp,
			}, nil
		}
		qSnap, is429, retryAfter, probeErr := p.fetchHaikuHeaderProbe(ctx, acct, cliPlan, oauth, loginExp)
		if probeErr != nil {
			redacted := redactSecrets(probeErr, collectOAuthSecrets(oauth)...)
			_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), is429, retryAfter)
			return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
		}
		_ = p.usageCache.RecordSuccess(ctx, key, lease, qSnap, floor)
		return qSnap, nil
	}

	qSnap, statusCode, retryAfter, fetchErr := p.fetchUsageAPI(ctx, acct, cliPlan, oauth, loginExp)
	if fetchErr != nil && statusCode == http.StatusUnauthorized && !refreshedThisCall && oauth.RefreshToken != "" && !acct.Quarantined {
		updated, refErr := p.RefreshAccount(ctx, acct.ID, isActive)
		if refErr == nil {
			snapDoc = updated
			oauth, _ = snapDoc.ParseOAuth()
			loginExp = oauth.RefreshExpiresAtTime()
			qSnap, statusCode, retryAfter, fetchErr = p.fetchUsageAPI(ctx, acct, cliPlan, oauth, loginExp)
		} else {
			var rle *RateLimitError
			if errors.As(refErr, &rle) {
				redacted := redactSecrets(refErr, collectOAuthSecrets(oauth)...)
				_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), true, rle.RetryAfter)
				return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
			}
		}
	}

	if fetchErr != nil {
		redacted := redactSecrets(fetchErr, collectOAuthSecrets(oauth)...)
		is429 := statusCode == http.StatusTooManyRequests
		_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), is429, retryAfter)
		return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
	}

	_ = p.usageCache.RecordSuccess(ctx, key, lease, qSnap, floor)
	return qSnap, nil
}

func (p *Provider) fetchUsageAPI(
	ctx context.Context,
	acct store.AccountRecord,
	plan string,
	oauth OAuthCredential,
	loginExp *time.Time,
) (provider.QuotaSnapshot, int, time.Duration, error) {
	if strings.TrimSpace(oauth.AccessToken) == "" {
		return provider.QuotaSnapshot{}, 0, 0, errors.New("account has no access token")
	}
	tctx, cancel := context.WithTimeout(ctx, UsageHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, p.usageURL, http.NoBody)
	if err != nil {
		return provider.QuotaSnapshot{}, 0, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+oauth.AccessToken)
	req.Header.Set("anthropic-beta", AnthropicOAuthBeta)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.userAgentHeader())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return provider.QuotaSnapshot{}, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return provider.QuotaSnapshot{}, resp.StatusCode, 0, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		ra := parseRetryAfter(resp.Header.Get("Retry-After"), p.clock())
		return provider.QuotaSnapshot{}, resp.StatusCode, ra, fmt.Errorf("usage API rate limited (HTTP 429)")
	}
	if resp.StatusCode != http.StatusOK {
		return provider.QuotaSnapshot{}, resp.StatusCode, 0, fmt.Errorf("usage API returned HTTP %d", resp.StatusCode)
	}

	var parsed usageAPIResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return provider.QuotaSnapshot{}, resp.StatusCode, 0, fmt.Errorf("parse usage response: %w", err)
	}

	buckets := buildClaudeUsageBuckets(parsed)
	binding, limiting := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:       ProviderName,
		AccountID:      acct.ID,
		Plan:           plan,
		Source:         "api",
		Buckets:        buckets,
		BindingRemPct:  binding,
		LimitingGroup:  limiting,
		FetchedAt:      p.clock(),
		LoginExpiresAt: loginExp,
	}, resp.StatusCode, 0, nil
}

func buildClaudeUsageBuckets(resp usageAPIResponse) []provider.Bucket {
	type entry struct {
		id     string
		group  string
		window string
		win    *usageWindowResp
	}
	entries := []entry{
		{id: "5h", group: "Claude", window: "5h", win: resp.FiveHour},
		{id: "7d", group: "Claude", window: "weekly", win: resp.SevenDay},
		{id: "7d-sonnet", group: "Sonnet", window: "weekly", win: resp.SevenDaySonnet},
		{id: "7d-opus", group: "Opus", window: "weekly", win: resp.SevenDayOpus},
		{id: "7d-oauth-apps", group: "OAuth Apps", window: "weekly", win: resp.SevenDayOAuthApps},
	}
	buckets := make([]provider.Bucket, 0, len(entries)+len(resp.Limits))
	seen := make(map[string]struct{}, len(entries)+len(resp.Limits))
	for _, e := range entries {
		if e.win == nil {
			continue
		}
		used := e.win.UtilizationPrecise
		if used == nil {
			used = e.win.Utilization
		}
		if used == nil {
			continue
		}
		buckets = append(buckets, provider.Bucket{
			ID:           e.id,
			Group:        e.group,
			Window:       e.window,
			RemainingPct: provider.NormalizeUsedToRemaining(*used),
			ResetsAt:     parseOptionalTimestamp(e.win.ResetsAt),
		})
		seen[strings.ToLower(e.group)+"|"+e.window] = struct{}{}
	}
	for _, lim := range resp.Limits {
		used := lim.PercentPrecise
		if used == nil {
			used = lim.Percent
		}
		if used == nil {
			continue
		}
		win := "weekly"
		lowKind := strings.ToLower(strings.TrimSpace(lim.Kind))
		lowGrp := strings.ToLower(strings.TrimSpace(lim.Group))
		if strings.Contains(lowKind, "5h") || strings.Contains(lowKind, "five_hour") || lowGrp == "5h" {
			win = "5h"
		}
		group := "Claude"
		idPrefix := "7d"
		if win == "5h" {
			idPrefix = "5h"
		}
		id := idPrefix
		if lim.Scope != nil && lim.Scope.Model != nil {
			name := strings.TrimSpace(lim.Scope.Model.DisplayName)
			if name == "" {
				name = strings.TrimSpace(lim.Scope.Model.ID)
			}
			if name != "" {
				group = name
				id = idPrefix + "-" + slugifyBucketName(name)
			}
		} else if lowKind != "weekly_all" && lowKind != "five_hour" && lowKind != "" && !strings.HasPrefix(lowKind, "5h") {
			continue
		}
		dedupKey := strings.ToLower(group) + "|" + win
		if _, ok := seen[dedupKey]; ok {
			continue
		}
		seen[dedupKey] = struct{}{}
		buckets = append(buckets, provider.Bucket{
			ID:           id,
			Group:        group,
			Window:       win,
			RemainingPct: provider.NormalizeUsedToRemaining(*used),
			ResetsAt:     parseOptionalTimestamp(lim.ResetsAt),
		})
	}
	return buckets
}

func slugifyBucketName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func (p *Provider) fetchHaikuHeaderProbe(
	ctx context.Context,
	acct store.AccountRecord,
	plan string,
	oauth OAuthCredential,
	loginExp *time.Time,
) (provider.QuotaSnapshot, bool, time.Duration, error) {
	if strings.TrimSpace(oauth.AccessToken) == "" {
		return provider.QuotaSnapshot{}, false, 0, errors.New("account has no access token")
	}
	tctx, cancel := context.WithTimeout(ctx, UsageHTTPTimeout)
	defer cancel()

	bodyBytes, err := json.Marshal(map[string]any{
		"model":      DefaultHaikuProbeModel,
		"max_tokens": 1,
		"system":     HaikuProbeSystemPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": "."},
		},
	})
	if err != nil {
		return provider.QuotaSnapshot{}, false, 0, err
	}
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, p.messagesURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return provider.QuotaSnapshot{}, false, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+oauth.AccessToken)
	req.Header.Set("anthropic-version", AnthropicAPIVersion)
	req.Header.Set("anthropic-beta", AnthropicOAuthBeta)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", p.userAgentHeader())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return provider.QuotaSnapshot{}, false, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAPIResponseBytes))

	if resp.StatusCode == http.StatusTooManyRequests {
		ra := parseRetryAfter(resp.Header.Get("Retry-After"), p.clock())
		return provider.QuotaSnapshot{}, true, ra, fmt.Errorf("header probe rate limited (HTTP 429)")
	}
	if resp.StatusCode != http.StatusOK {
		return provider.QuotaSnapshot{}, false, 0, fmt.Errorf("header probe returned HTTP %d", resp.StatusCode)
	}

	buckets := parseUnifiedRateLimitHeaders(resp.Header)
	binding, limiting := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:       ProviderName,
		AccountID:      acct.ID,
		Plan:           plan,
		Source:         "header_probe",
		Buckets:        buckets,
		BindingRemPct:  binding,
		LimitingGroup:  limiting,
		FetchedAt:      p.clock(),
		LoginExpiresAt: loginExp,
	}, false, 0, nil
}

func parseUnifiedRateLimitHeaders(h http.Header) []provider.Bucket {
	type hdrSpec struct {
		id     string
		window string
		util   string
		reset  string
	}
	specs := []hdrSpec{
		{id: "5h", window: "5h", util: "anthropic-ratelimit-unified-5h-utilization", reset: "anthropic-ratelimit-unified-5h-reset"},
		{id: "7d", window: "weekly", util: "anthropic-ratelimit-unified-7d-utilization", reset: "anthropic-ratelimit-unified-7d-reset"},
	}
	var buckets []provider.Bucket
	for _, s := range specs {
		rawUtil := strings.TrimSpace(h.Get(s.util))
		if rawUtil == "" {
			continue
		}
		v, err := strconv.ParseFloat(rawUtil, 64)
		if err != nil {
			continue
		}
		// Unified headers report fraction [0,1]; convert to percentage [0,100].
		usedPct := v
		if usedPct <= 1.0 && usedPct >= 0 {
			usedPct *= 100.0
		}
		var resetsAt *time.Time
		if rawReset := strings.TrimSpace(h.Get(s.reset)); rawReset != "" {
			if epoch, err := strconv.ParseInt(rawReset, 10, 64); err == nil && epoch > 0 {
				t := time.Unix(epoch, 0).UTC()
				resetsAt = &t
			} else {
				resetsAt = parseOptionalTimestamp(rawReset)
			}
		}
		buckets = append(buckets, provider.Bucket{
			ID:           s.id,
			Group:        "Claude",
			Window:       s.window,
			RemainingPct: provider.NormalizeUsedToRemaining(usedPct),
			ResetsAt:     resetsAt,
		})
	}
	return buckets
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func parseOptionalTimestamp(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func (p *Provider) headerProbeEnabled() bool {
	if p.enableHeaderProbe {
		return true
	}
	if v, ok := p.envLookup("SUBHOP_CLAUDE_HEADER_PROBE"); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func fallbackOrError(cached provider.QuotaSnapshot, acct store.AccountRecord, err error) provider.QuotaSnapshot {
	if !cached.FetchedAt.IsZero() {
		cached.Stale = true
		cached.Error = err.Error()
		return cached
	}
	return provider.QuotaSnapshot{
		Provider:  ProviderName,
		AccountID: acct.ID,
		Plan:      acct.Plan,
		Stale:     true,
		Error:     err.Error(),
	}
}

func (p *Provider) staleWithBackoff(ctx context.Context, key string, cached provider.QuotaSnapshot, acct store.AccountRecord, err error) provider.QuotaSnapshot {
	snap := fallbackOrError(cached, acct, err)
	if entry, ok, peekErr := p.usageCache.Peek(ctx, key); peekErr == nil && ok && entry.BackoffUntil != nil && p.clock().Before(*entry.BackoffUntil) {
		snap.BackoffUntil = entry.BackoffUntil
	}
	return snap
}

func isFreshLockDir(lockDir string, staleAfter time.Duration) bool {
	info, err := os.Lstat(lockDir)
	if err != nil || !info.IsDir() {
		return false
	}
	return time.Since(info.ModTime()) <= staleAfter
}
