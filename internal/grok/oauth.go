package grok

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	DefaultGrokUserAgent = "subhop/dev"
	DefaultGrokFreshness = 180 * time.Second
	RefreshHTTPTimeout   = 20 * time.Second
	UsageHTTPTimeout     = 15 * time.Second
	CLIUsageTimeout      = 25 * time.Second
	RefreshSkewWindow    = 5 * time.Minute
	maxAPIResponseBytes  = 1 << 20

	dashboardUsagePath = "/aiserver.v1.DashboardService/GetCurrentPeriodUsage"
	dashboardGetMePath = "/aiserver.v1.DashboardService/GetMe"
)

var _ provider.ForceQuotaFetcher = (*Provider)(nil)

// RateLimitError carries a parsed Retry-After duration from an HTTP 429 response
// so callers can record UsageCache backoff without quarantining the account.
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

type tokenRefreshResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            any    `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type cursorUsageResponse struct {
	BillingCycleStart any `json:"billingCycleStart"`
	BillingCycleEnd   any `json:"billingCycleEnd"`
	PlanUsage         *struct {
		RemainingBonus   bool    `json:"remainingBonus"`
		AutoPercentUsed  float64 `json:"autoPercentUsed"`
		APIPercentUsed   float64 `json:"apiPercentUsed"`
		TotalPercentUsed float64 `json:"totalPercentUsed"`
	} `json:"planUsage"`
	SpendLimitUsage *struct {
		LimitType        string `json:"limitType"`
		OverallLimit     any    `json:"overallLimit"`
		OverallRemaining any    `json:"overallRemaining"`
	} `json:"spendLimitUsage"`
}

type cursorGetMeResponse struct {
	AuthID         string `json:"authId"`
	Email          string `json:"email"`
	FirstName      string `json:"firstName"`
	MembershipType string `json:"membershipType"`
}

type cliUsageResponse struct {
	Status      string   `json:"status"`
	Plan        string   `json:"plan"`
	Period      string   `json:"period"`
	UsedPercent *float64 `json:"usedPercent"`
	ResetsAt    string   `json:"resetsAt"`
	PayAsYouGo  *struct {
		Mode       string `json:"mode"`
		UsedCents  int64  `json:"usedCents"`
		LimitCents int64  `json:"limitCents"`
	} `json:"payAsYouGo"`
	PartialFailure string `json:"partialFailure"`
}

// FetchQuota fetches or returns cached normalized quota for acct.
func (p *Provider) FetchQuota(ctx context.Context, acct store.AccountRecord, isActive bool) (provider.QuotaSnapshot, error) {
	return p.FetchQuotaWithForce(ctx, acct, isActive, false)
}

// FetchQuotaWithForce fetches normalized Grok quota, coordinating through
// UsageCache leases with AIMD rate-limit backoff and live reconciliation.
func (p *Provider) FetchQuotaWithForce(ctx context.Context, acct store.AccountRecord, isActive, force bool) (provider.QuotaSnapshot, error) {
	if err := p.vault.ValidateID(acct.ID); err != nil {
		return provider.QuotaSnapshot{Provider: ProviderName, AccountID: acct.ID}, err
	}

	snap, err := p.readSnapshot(acct.ID)
	if err != nil {
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      acct.Plan,
			Source:    "api",
			FetchedAt: p.clock(),
			Error:     err.Error(),
		}, err
	}

	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acct.ID); ok && reconciled != nil {
			snap = reconciled
		}
	}

	auth, err := snap.ParseAuth()
	if err != nil {
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      acct.Plan,
			Source:    "api",
			FetchedAt: p.clock(),
			Error:     err.Error(),
		}, err
	}

	// API-key accounts are pay-as-you-go with no subscription quota buckets.
	if auth.IsAPIKeyMode() || strings.EqualFold(acct.AuthMethod, AuthMethodAPIKey) || strings.EqualFold(acct.Plan, "api-key") {
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      "api-key",
			Source:    "api",
			FetchedAt: p.clock(),
		}, nil
	}

	cacheKey := provider.CacheKey(ProviderName, acct.ID)
	floor := DefaultGrokFreshness
	if p.settings.UsageFreshnessSec > 0 {
		custom := time.Duration(p.settings.UsageFreshnessSec) * time.Second
		if custom > floor {
			floor = custom
		}
	}

	var lease string
	if p.usageCache != nil {
		toFetch, cached, tok, rerr := p.usageCache.Reserve(ctx, []string{cacheKey}, floor, force)
		if rerr == nil {
			lease = tok
			if len(toFetch) == 0 {
				if snap, ok := cached[cacheKey]; ok {
					snap.Source = "cache"
					return snap, nil
				}
				if entry, ok, _ := p.usageCache.Peek(ctx, cacheKey); ok && entry.LastError != "" {
					return provider.QuotaSnapshot{
						Provider:     ProviderName,
						AccountID:    acct.ID,
						Plan:         acct.Plan,
						Source:       "cache",
						Stale:        true,
						Error:        entry.LastError,
						BackoffUntil: entry.BackoffUntil,
						FetchedAt:    p.clock(),
					}, errors.New(entry.LastError)
				}
				return provider.QuotaSnapshot{
					Provider:  ProviderName,
					AccountID: acct.ID,
					Plan:      acct.Plan,
					Source:    "cache",
					FetchedAt: p.clock(),
				}, errors.New("deferred by cache lease")
			}
		}
	}

	secrets := CollectSecrets(auth)
	now := p.clock()

	// Refresh xAI OIDC token if expiring soon and refresh token is available.
	if auth.XAIKey != "" && auth.XAIRefreshToken != "" && auth.XAIExpiresAt != nil && !auth.XAIExpiresAt.After(now.Add(RefreshSkewWindow)) {
		if refreshedSnap, rErr := p.RefreshXAIAccount(ctx, acct.ID, isActive); rErr == nil && refreshedSnap != nil {
			snap = refreshedSnap
			if parsed2, pErr := snap.ParseAuth(); pErr == nil {
				auth = parsed2
				secrets = append(secrets, CollectSecrets(auth)...)
			}
		}
	}

	var quota provider.QuotaSnapshot
	var fetchErr error

	// Primary fast path: direct Connect-RPC call when Cursor unified session token is present.
	if strings.TrimSpace(auth.CursorAccessToken) != "" {
		quota, fetchErr = p.fetchQuotaViaDashboardAPI(ctx, acct, snap, auth)
		// If the direct endpoint is unavailable (404/501) or returned no planUsage, fall back to `grok usage --json`.
		if fetchErr != nil && shouldFallbackToCLI(fetchErr) {
			if cliQ, cliErr := p.fetchQuotaViaCLI(ctx, acct, snap); cliErr == nil {
				quota = cliQ
				fetchErr = nil
			}
		}
	} else {
		quota, fetchErr = p.fetchQuotaViaCLI(ctx, acct, snap)
	}

	if fetchErr != nil {
		fetchErr = redactSecrets(fetchErr, secrets...)
		cacheCtx, cacheCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cacheCancel()
		if p.usageCache != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				_ = p.usageCache.ReleaseLease(cacheCtx, cacheKey, lease)
			} else {
				var rlErr *RateLimitError
				if errors.As(fetchErr, &rlErr) {
					_ = p.usageCache.RecordFailure(cacheCtx, cacheKey, lease, fetchErr.Error(), rlErr.StatusCode == http.StatusTooManyRequests, rlErr.RetryAfter)
				} else {
					_ = p.usageCache.RecordFailure(cacheCtx, cacheKey, lease, fetchErr.Error(), false, 0)
				}
			}
			var backoff *time.Time
			if entry, ok, _ := p.usageCache.Peek(cacheCtx, cacheKey); ok {
				backoff = entry.BackoffUntil
			}
			if cached, ok, _ := p.usageCache.Get(cacheCtx, cacheKey); ok && cached != nil {
				stale := *cached
				stale.Stale = true
				stale.Error = fetchErr.Error()
				stale.BackoffUntil = backoff
				return stale, fetchErr
			}
			return provider.QuotaSnapshot{
				Provider:     ProviderName,
				AccountID:    acct.ID,
				Plan:         acct.Plan,
				Source:       "api",
				Stale:        true,
				Error:        fetchErr.Error(),
				BackoffUntil: backoff,
				FetchedAt:    p.clock(),
			}, fetchErr
		}
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      acct.Plan,
			Source:    "api",
			Stale:     true,
			FetchedAt: p.clock(),
			Error:     fetchErr.Error(),
		}, fetchErr
	}

	if p.usageCache != nil {
		cacheCtx, cacheCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cacheCancel()
		_ = p.usageCache.RecordSuccess(cacheCtx, cacheKey, lease, quota, floor)
	}
	return quota, nil
}

type fallbackEligibleError struct {
	err error
}

func (e *fallbackEligibleError) Error() string { return e.err.Error() }
func (e *fallbackEligibleError) Unwrap() error { return e.err }

func shouldFallbackToCLI(err error) bool {
	var fe *fallbackEligibleError
	return errors.As(err, &fe)
}

func (p *Provider) fetchQuotaViaDashboardAPI(
	ctx context.Context,
	acct store.AccountRecord,
	snap *Snapshot,
	auth ParsedAuth,
) (provider.QuotaSnapshot, error) {
	tctx, cancel := context.WithTimeout(ctx, UsageHTTPTimeout)
	defer cancel()

	usageURL := p.usageURL
	if strings.TrimSpace(usageURL) == "" {
		usageURL = auth.EffectiveAPIOrigin() + dashboardUsagePath
	}
	body, statusCode, retryAfter, err := p.postConnectJSON(tctx, usageURL, auth.CursorAccessToken)
	if err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("grok usage request failed: %w", err)
	}
	if statusCode == http.StatusTooManyRequests {
		return provider.QuotaSnapshot{}, &RateLimitError{
			StatusCode: statusCode,
			RetryAfter: retryAfter,
			Message:    "grok usage rate limited (HTTP 429)",
		}
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return provider.QuotaSnapshot{}, fmt.Errorf("grok session unauthorized (HTTP %d); re-login with 'subhop login --provider grok'", statusCode)
	}
	if statusCode == http.StatusNotFound || statusCode == http.StatusNotImplemented {
		return provider.QuotaSnapshot{}, &fallbackEligibleError{err: fmt.Errorf("grok usage endpoint returned HTTP %d", statusCode)}
	}
	if statusCode != http.StatusOK {
		return provider.QuotaSnapshot{}, fmt.Errorf("grok usage request failed (HTTP %d)", statusCode)
	}

	var resp cursorUsageResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return provider.QuotaSnapshot{}, &fallbackEligibleError{err: fmt.Errorf("parse grok usage response: %w", err)}
	}
	if resp.PlanUsage == nil {
		return provider.QuotaSnapshot{}, &fallbackEligibleError{err: errors.New("grok usage response missing planUsage")}
	}

	usedPct := resp.PlanUsage.TotalPercentUsed
	if usedPct <= 0 {
		if resp.PlanUsage.AutoPercentUsed > usedPct {
			usedPct = resp.PlanUsage.AutoPercentUsed
		}
		if resp.PlanUsage.APIPercentUsed > usedPct {
			usedPct = resp.PlanUsage.APIPercentUsed
		}
	}
	if math.IsNaN(usedPct) || math.IsInf(usedPct, 0) {
		usedPct = 0
	}

	resetsAt := parseEpochMillisAny(resp.BillingCycleEnd)
	plan := strings.TrimSpace(acct.Plan)
	if plan == "" {
		plan = strings.TrimSpace(snap.Plan)
	}
	email := strings.TrimSpace(acct.Email)
	if email == "" {
		email = auth.EffectiveEmail()
	}

	// Best-effort profile enrichment when email or plan is missing.
	if email == "" || plan == "" {
		if me, mErr := p.fetchCursorProfile(tctx, auth); mErr == nil && me != nil {
			changed := false
			if plan == "" && strings.TrimSpace(me.MembershipType) != "" {
				plan = strings.ToLower(strings.TrimSpace(me.MembershipType))
				changed = true
			}
			if email == "" && strings.TrimSpace(me.Email) != "" {
				email = strings.TrimSpace(me.Email)
				changed = true
			}
			if changed {
				p.updateAccountMetadataBestEffort(ctx, acct.ID, email, plan, strings.TrimSpace(me.AuthID))
			}
		}
	}

	remPct := provider.NormalizeUsedToRemaining(usedPct)
	buckets := []provider.Bucket{
		{
			ID:           "grok:plan",
			Group:        "grok",
			Window:       "other",
			RemainingPct: remPct,
			ResetsAt:     resetsAt,
		},
	}
	binding, limGroup := provider.ComputeBinding(buckets)

	return provider.QuotaSnapshot{
		Provider:       ProviderName,
		AccountID:      acct.ID,
		Plan:           plan,
		Source:         "api",
		Buckets:        buckets,
		BindingRemPct:  binding,
		LimitingGroup:  limGroup,
		FetchedAt:      p.clock(),
		LoginExpiresAt: auth.CursorExpiresAt,
	}, nil
}

func (p *Provider) fetchCursorProfile(ctx context.Context, auth ParsedAuth) (*cursorGetMeResponse, error) {
	if strings.TrimSpace(auth.CursorAccessToken) == "" {
		return nil, errors.New("no cursor session token")
	}
	meURL := p.getMeURL
	if strings.TrimSpace(meURL) == "" {
		meURL = auth.EffectiveAPIOrigin() + dashboardGetMePath
	}
	body, statusCode, _, err := p.postConnectJSON(ctx, meURL, auth.CursorAccessToken)
	if err != nil {
		return nil, err
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("grok profile request failed (HTTP %d)", statusCode)
	}
	var me cursorGetMeResponse
	if err := json.Unmarshal(body, &me); err != nil {
		return nil, err
	}
	return &me, nil
}

func (p *Provider) postConnectJSON(ctx context.Context, endpoint, bearerToken string) ([]byte, int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	req.Header.Set("User-Agent", p.userAgentHeader())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	var retryAfter time.Duration
	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), p.clock())
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, retryAfter, err
	}
	return body, resp.StatusCode, retryAfter, nil
}

// fetchQuotaViaCLI runs `grok usage --json` inside an isolated temporary GROK_HOME
// containing only the target snapshot's auth.json (XAI_API_KEY stripped).
func (p *Provider) fetchQuotaViaCLI(ctx context.Context, acct store.AccountRecord, snap *Snapshot) (provider.QuotaSnapshot, error) {
	if p.grokBin == "" {
		return provider.QuotaSnapshot{}, errors.New("grok binary not configured")
	}
	bin, err := exec.LookPath(p.grokBin)
	if err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("grok binary not found in PATH: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "subhop-grok-usage-*")
	if err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("create grok usage scratch dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpDir, 0o700)
	}
	if err := p.writeFileAtomic(filepath.Join(tmpDir, "auth.json"), snap.AuthJSON, 0o600); err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("seed scratch grok auth.json: %w", err)
	}

	cctx, cancel := context.WithTimeout(ctx, CLIUsageTimeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, bin, "usage", "--json")
	cmd.Env = buildIsolatedGrokEnv(p.baseEnv(), tmpDir, "")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("grok usage --json failed: %w", err)
	}

	var parsed cliUsageResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("parse grok usage --json output: %w", err)
	}

	plan := strings.ToLower(strings.TrimSpace(parsed.Plan))
	if plan == "" {
		plan = strings.TrimSpace(acct.Plan)
	} else if strings.TrimSpace(acct.Plan) == "" {
		p.updateAccountMetadataBestEffort(ctx, acct.ID, "", plan, "")
	}

	switch strings.ToLower(strings.TrimSpace(parsed.Status)) {
	case "apikey", "api_key":
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      "api-key",
			Source:    "cli",
			FetchedAt: p.clock(),
		}, nil
	case "ok", "":
		if parsed.UsedPercent == nil {
			return provider.QuotaSnapshot{}, errors.New("grok usage --json returned no usedPercent")
		}
		remPct := provider.NormalizeUsedToRemaining(*parsed.UsedPercent)
		win := "other"
		if strings.EqualFold(strings.TrimSpace(parsed.Period), "weekly") {
			win = "weekly"
		}
		buckets := []provider.Bucket{
			{
				ID:           "grok:plan",
				Group:        "grok",
				Window:       win,
				RemainingPct: remPct,
				ResetsAt:     parseTimestamp(parsed.ResetsAt),
			},
		}
		binding, limGroup := provider.ComputeBinding(buckets)
		return provider.QuotaSnapshot{
			Provider:      ProviderName,
			AccountID:     acct.ID,
			Plan:          plan,
			Source:        "cli",
			Buckets:       buckets,
			BindingRemPct: binding,
			LimitingGroup: limGroup,
			FetchedAt:     p.clock(),
		}, nil
	default:
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      plan,
			Source:    "cli",
			FetchedAt: p.clock(),
			Error:     fmt.Sprintf("grok usage status: %s", parsed.Status),
		}, fmt.Errorf("grok usage status: %s", parsed.Status)
	}
}

// RefreshXAIAccount refreshes the xAI OIDC access token inside acctID's snapshot
// using a per-slot consume lock and durable RefreshIntent marker.
func (p *Provider) RefreshXAIAccount(ctx context.Context, acctID string, isActive bool) (*Snapshot, error) {
	if err := p.vault.ValidateID(acctID); err != nil {
		return nil, err
	}
	consumeLockPath := filepath.Join(p.paths.AccountsDir, ProviderName, ".consume-"+acctID+".lock")
	consumeLock, err := lock.AcquireFile(ctx, consumeLockPath, p.lockTimeout)
	if err != nil {
		return nil, fmt.Errorf("acquire consume lock for %s: %w", acctID, err)
	}
	defer func() { _ = consumeLock.Unlock() }()

	if p.isIsolatedSessionRunning(acctID) {
		return nil, fmt.Errorf("cannot refresh %s while an isolated grok session is running for this slot", acctID)
	}

	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acctID); ok && reconciled != nil {
			if rAuth, parseErr := reconciled.ParseAuth(); parseErr == nil {
				now := p.clock()
				if rAuth.XAIAccessToken != "" && (rAuth.XAIExpiresAt == nil || rAuth.XAIExpiresAt.After(now.Add(RefreshSkewWindow))) {
					return reconciled, nil
				}
			}
		}
	}

	intent, err := p.vault.ReadRefreshIntent(ProviderName, acctID)
	if err != nil {
		return nil, fmt.Errorf("read refresh intent for %s: %w", acctID, err)
	}

	snap, err := p.readSnapshot(acctID)
	if err != nil {
		return nil, err
	}

	if intent != nil {
		curFP := snap.Fingerprint()
		if curFP != "" && curFP != intent.BeforeFingerprint && !snap.IsSpentAncestor(curFP) {
			if err := p.syncRefreshedToLive(ctx, snap, intent.BeforeFingerprint); err != nil {
				parsedSnap, _ := snap.ParseAuth()
				return nil, redactSecrets(fmt.Errorf("finish live sync for recovered refresh intent: %w", err), CollectSecrets(parsedSnap)...)
			}
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		} else {
			p.quarantineSlot(ctx, acctID, "interrupted refresh; reconcile or re-login")
			return nil, fmt.Errorf("account %s quarantined: unresolved refresh intent from %s", acctID, intent.StartedAt.Format(time.RFC3339))
		}
	}

	auth, err := snap.ParseAuth()
	if err != nil {
		return nil, err
	}
	if auth.IsAPIKeyMode() || auth.XAIKey == "" || strings.TrimSpace(auth.XAIRefreshToken) == "" {
		return snap, nil
	}

	now := p.clock()
	if auth.XAIAccessToken != "" && auth.XAIExpiresAt != nil && auth.XAIExpiresAt.After(now.Add(RefreshSkewWindow)) {
		return snap, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	clientID := strings.TrimSpace(auth.OIDCClientID)
	if clientID == "" {
		if _, rhs, ok := strings.Cut(auth.XAIKey, "::"); ok {
			clientID = strings.TrimSpace(rhs)
		}
	}
	if clientID == "" {
		return snap, nil
	}

	beforeFP := snap.Fingerprint()
	secrets := CollectSecrets(auth)

	if err := p.vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         acctID,
		StartedAt:         now,
		BeforeFingerprint: beforeFP,
	}); err != nil {
		return nil, fmt.Errorf("write refresh intent: %w", err)
	}

	tokenURL := p.tokenURL
	if strings.TrimSpace(tokenURL) == "" {
		tokenURL = auth.EffectiveOIDCIssuer() + "/oauth2/token"
	}

	postCtx := context.WithoutCancel(ctx)
	refreshed, statusCode, retryAfter, bodyText, sentOnWire, postErr := p.postXAITokenRefresh(postCtx, tokenURL, auth.XAIRefreshToken, clientID)

	if postErr != nil {
		if !sentOnWire {
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, redactSecrets(fmt.Errorf("grok token refresh failed before send: %w", postErr), secrets...)
		}
		p.quarantineSlot(postCtx, acctID, "uncertain refresh outcome; reconcile or re-login")
		return nil, redactSecrets(fmt.Errorf("grok token refresh failed: %w", postErr), secrets...)
	}

	if statusCode != http.StatusOK {
		if statusCode == http.StatusTooManyRequests {
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, &RateLimitError{
				StatusCode: statusCode,
				RetryAfter: retryAfter,
				Message:    fmt.Sprintf("grok token refresh rate limited (HTTP %d)", statusCode),
			}
		}
		if isTerminalOAuthFailure(statusCode, bodyText) {
			if isActive {
				if reconciled, ok := p.reconcileLiveForAccount(postCtx, acctID); ok && reconciled != nil {
					_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
					return reconciled, nil
				}
			}
			p.quarantineSlot(postCtx, acctID, fmt.Sprintf("refresh rejected (HTTP %d); re-login required", statusCode))
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, fmt.Errorf("grok refresh token rejected (HTTP %d)", statusCode)
		}
		_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		return nil, redactSecrets(fmt.Errorf("grok token refresh failed with HTTP %d", statusCode), secrets...)
	}

	if strings.TrimSpace(refreshed.AccessToken) == "" {
		_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		return nil, errors.New("grok token refresh returned empty access_token")
	}
	secrets = append(secrets, refreshed.AccessToken, refreshed.RefreshToken)

	newRaw, err := ApplyRefreshedXAITokens(snap.AuthJSON, auth.XAIKey, refreshed.AccessToken, refreshed.RefreshToken, refreshed.ExpiresIn, p.clock())
	if err != nil {
		_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		return nil, redactSecrets(err, secrets...)
	}
	snap.AuthJSON = newRaw
	snap.Generation++
	snap.RecordSpentAncestor(beforeFP)
	snap.UpdatedAt = p.clock()

	if err := p.persistRefreshedSnapshot(postCtx, snap); err != nil {
		return nil, redactSecrets(err, secrets...)
	}
	if err := p.syncRefreshedToLive(postCtx, snap, beforeFP); err != nil {
		return nil, redactSecrets(fmt.Errorf("sync refreshed grok credentials to live: %w", err), secrets...)
	}
	_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
	return snap, nil
}

func (p *Provider) postXAITokenRefresh(ctx context.Context, tokenURL, refreshToken, clientID string) (tokenRefreshResponse, int, time.Duration, string, bool, error) {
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

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)

	req, err := http.NewRequestWithContext(tctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenRefreshResponse{}, 0, 0, "", false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
		return fmt.Errorf("acquire tool lock for refreshed grok snapshot: %w", err)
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
	gp := p.grokPaths()
	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = tl.Unlock() }()

	al, err := p.acquireGrokAuthLock(ctx, gp)
	if err != nil {
		return err
	}
	defer func() { _ = al.Unlock() }()

	live, err := p.readLiveCredentials(gp)
	if err != nil {
		return err
	}
	if !live.Found || live.Corrupt || live.IsWiped() {
		return nil
	}
	if live.Fingerprint != beforeFP {
		return nil
	}
	return p.writeFileAtomic(gp.AuthFile, append(bytes.TrimSpace(snap.AuthJSON), '\n'), 0o600)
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

func (p *Provider) updateAccountMetadataBestEffort(ctx context.Context, acctID, email, plan, subject string) {
	tl, err := lock.AcquireFile(ctx, p.paths.ToolLock, 2*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = tl.Unlock() }()

	reg, err := p.vault.LoadRegistry()
	if err != nil || reg == nil {
		return
	}
	rec, ok := reg.FindAccount(ProviderName, acctID)
	if !ok {
		return
	}
	changed := false
	if email != "" && rec.Email == "" {
		rec.Email = email
		changed = true
	}
	if plan != "" && rec.Plan == "" {
		rec.Plan = plan
		changed = true
	}
	if subject != "" && rec.Subject == "" {
		rec.Subject = subject
		changed = true
	}
	if !changed {
		return
	}
	if snap, sErr := p.readSnapshot(acctID); sErr == nil && snap != nil {
		if email != "" && snap.Email == "" {
			snap.Email = email
		}
		if plan != "" && snap.Plan == "" {
			snap.Plan = plan
		}
		if subject != "" && snap.Subject == "" {
			snap.Subject = subject
		}
		snap.UpdatedAt = p.clock()
		_ = p.writeSnapshot(snap)
	}
	reg.UpsertAccount(rec)
	_ = p.vault.SaveRegistry(reg)
}

func parseEpochMillisAny(v any) *time.Time {
	if v == nil {
		return nil
	}
	var ms int64
	switch n := v.(type) {
	case float64:
		ms = int64(n)
	case int64:
		ms = n
	case json.Number:
		iv, err := n.Int64()
		if err != nil {
			return nil
		}
		ms = iv
	case string:
		iv, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		if err != nil {
			return nil
		}
		ms = iv
	default:
		return nil
	}
	if ms <= 0 {
		return nil
	}
	// Handle both milliseconds (13 digits) and seconds (10 digits).
	var t time.Time
	if ms >= 1_000_000_000_000 {
		t = time.UnixMilli(ms).UTC()
	} else {
		t = time.Unix(ms, 0).UTC()
	}
	return &t
}

func parseRetryAfter(val string, now time.Time) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

var terminalOAuthCodes = []string{
	"refresh_token_reused",
	"invalid_grant",
	"access_denied",
	"already been used",
}

func isTerminalOAuthFailure(statusCode int, body string) bool {
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return true
	}
	lower := strings.ToLower(body)
	for _, code := range terminalOAuthCodes {
		if strings.Contains(lower, code) {
			return true
		}
	}
	return false
}
