package codex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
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
	DefaultTokenURL       = "https://auth.openai.com/oauth/token"
	DefaultUsageURL       = "https://chatgpt.com/backend-api/wham/usage"
	DefaultOAuthClientID  = "app_EMoamEEZ73f0CkXaXp7hrann"
	DefaultCodexUserAgent = "subhop/dev"
	DefaultCodexFreshness = 180 * time.Second
	RefreshHTTPTimeout    = 20 * time.Second
	UsageHTTPTimeout      = 15 * time.Second
	RefreshSkewWindow     = 5 * time.Minute
	maxAPIResponseBytes   = 1 << 20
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
	IDToken          string `json:"id_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            any    `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// RefreshAccount serializes single-use refresh-token consumption for acctID using
// a per-slot consume lock and durable RefreshIntent marker.
//
// Invariants:
//   - Never holds ToolLock across network I/O.
//   - Reconciles fresher live tokens before checking unresolved intents or POSTing.
//   - Uses an httptrace pre-send guard so pre-send cancel/offline errors never falsely quarantine.
//   - Clears RefreshIntent only after the rotated credential is durably persisted.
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

	if p.isIsolatedSessionRunning(acctID) {
		return nil, fmt.Errorf("cannot refresh %s while an isolated codex session is running for this slot", acctID)
	}

	// Reconcile any fresher verified live token before checking unresolved intents or POSTing.
	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acctID); ok && reconciled != nil {
			if rAuth, parseErr := reconciled.ParseAuth(); parseErr == nil {
				now := p.clock()
				if rAuth.AccessToken != "" && (rAuth.AccessExpiresAt == nil || rAuth.AccessExpiresAt.After(now.Add(60*time.Second))) {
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
		// If the vault snapshot already moved past BeforeFingerprint (e.g. crash occurred
		// after durable vault persistence or user re-logged in), finish syncing any live
		// surface still holding the predecessor and clear the intent without quarantining.
		curFP := snap.Fingerprint()
		if curFP != "" && curFP != intent.BeforeFingerprint && !snap.IsSpentAncestor(curFP) {
			if err := p.syncRefreshedToLive(ctx, snap, intent.BeforeFingerprint); err != nil {
				parsedSnap, _ := snap.ParseAuth()
				return nil, redactSecrets(fmt.Errorf("finish live sync for recovered refresh intent: %w", err), CollectSecrets(parsedSnap)...)
			}
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		} else {
			p.quarantineSlot(ctx, acctID, "interrupted refresh; reconcile or re-login")
			return nil, fmt.Errorf("account %s quarantined: unresolved refresh intent from %s (reconcile or re-login)", acctID, intent.StartedAt.Format(time.RFC3339))
		}
	}

	auth, err := snap.ParseAuth()
	if err != nil {
		return nil, err
	}
	if auth.IsAPIKeyMode() {
		return snap, nil
	}

	now := p.clock()
	if auth.AccessToken != "" && auth.AccessExpiresAt != nil && auth.AccessExpiresAt.After(now.Add(60*time.Second)) {
		return snap, nil
	}
	if strings.TrimSpace(auth.RefreshToken) == "" {
		return nil, fmt.Errorf("account %s has no refresh token", acctID)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	beforeFP := snap.Fingerprint()
	secrets := CollectSecrets(auth)

	// Persist durable RefreshIntent BEFORE POSTing the single-use refresh token.
	if err := p.vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         acctID,
		StartedAt:         now,
		BeforeFingerprint: beforeFP,
	}); err != nil {
		return nil, fmt.Errorf("write refresh intent: %w", err)
	}

	clientID := strings.TrimSpace(auth.OAuthClientID)
	if clientID == "" {
		clientID = p.oauthClientID
	}

	// Detach from interactive caller cancel once committed to wire send so an
	// already-consumed single-use refresh token is not abandoned mid-flight.
	postCtx := context.WithoutCancel(ctx)
	refreshed, statusCode, retryAfter, bodyText, sentOnWire, postErr := p.postTokenRefresh(postCtx, auth.RefreshToken, clientID)

	if postErr == nil && p.afterRefreshPOST != nil {
		if hookErr := p.afterRefreshPOST(); hookErr != nil {
			return nil, redactSecrets(hookErr, secrets...)
		}
	}

	if postErr != nil {
		if !sentOnWire {
			// Failed before any bytes hit the wire (offline, DNS, refused, pre-send cancel):
			// refresh token was NOT consumed, so clear intent and do NOT quarantine.
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, redactSecrets(fmt.Errorf("token refresh request failed before send: %w", postErr), secrets...)
		}
		p.quarantineSlot(postCtx, acctID, "uncertain refresh outcome; reconcile or re-login")
		return nil, redactSecrets(fmt.Errorf("token refresh request failed: %w", postErr), secrets...)
	}

	if statusCode != http.StatusOK {
		if statusCode == http.StatusTooManyRequests {
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, &RateLimitError{
				StatusCode: statusCode,
				RetryAfter: retryAfter,
				Message:    fmt.Sprintf("token refresh rate limited (HTTP %d)", statusCode),
			}
		}
		if isTerminalOAuthFailure(statusCode, bodyText) {
			if isActive {
				if reconciled, ok := p.reconcileLiveForAccount(postCtx, acctID); ok && reconciled != nil {
					_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
					return reconciled, nil
				}
			}
			p.quarantineSlot(postCtx, acctID, fmt.Sprintf("refresh token rejected (HTTP %d); re-login required", statusCode))
			_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
			return nil, fmt.Errorf("account %s refresh token rejected (HTTP %d); re-login required", acctID, statusCode)
		}
		if statusCode >= 500 {
			p.quarantineSlot(postCtx, acctID, fmt.Sprintf("uncertain refresh outcome (HTTP %d); reconcile or re-login", statusCode))
			return nil, fmt.Errorf("token refresh failed with HTTP %d; slot quarantined", statusCode)
		}
		_ = p.vault.ClearRefreshIntent(ProviderName, acctID)
		return nil, redactSecrets(fmt.Errorf("token refresh failed with HTTP %d", statusCode), secrets...)
	}

	if strings.TrimSpace(refreshed.AccessToken) == "" {
		p.quarantineSlot(postCtx, acctID, "empty access token in refresh response; reconcile or re-login")
		return nil, errors.New("token refresh returned empty access_token")
	}
	secrets = append(secrets, refreshed.AccessToken, refreshed.RefreshToken, refreshed.IDToken)

	newRaw, err := ApplyRefreshedTokens(snap.AuthJSON, refreshed.AccessToken, refreshed.RefreshToken, refreshed.IDToken, p.clock())
	if err != nil {
		return nil, redactSecrets(err, secrets...)
	}
	newParsed, parseErr := ParseAuthJSON(newRaw)
	if parseErr != nil {
		return nil, redactSecrets(parseErr, secrets...)
	}

	snap.AuthJSON = newRaw
	if newParsed.Email != "" {
		snap.Email = newParsed.Email
	}
	if newParsed.EffectiveSubject() != "" {
		snap.Subject = newParsed.EffectiveSubject()
	}
	if newParsed.ChatGPTAccountID != "" {
		snap.ChatGPTAccountID = newParsed.ChatGPTAccountID
	}
	if plan := newParsed.EffectivePlan(); plan != "" {
		snap.Plan = plan
	}
	snap.Generation++
	snap.RecordSpentAncestor(beforeFP)
	snap.UpdatedAt = p.clock()

	if err := p.persistRefreshedSnapshot(postCtx, snap); err != nil {
		return nil, redactSecrets(err, secrets...)
	}

	if err := p.syncRefreshedToLive(postCtx, snap, beforeFP); err != nil {
		return nil, redactSecrets(fmt.Errorf("sync refreshed credentials to live: %w", err), secrets...)
	}

	if err := p.vault.ClearRefreshIntent(ProviderName, acctID); err != nil {
		return snap, fmt.Errorf("clear refresh intent: %w", err)
	}
	return snap, nil
}

func (p *Provider) postTokenRefresh(ctx context.Context, refreshToken, clientID string) (tokenRefreshResponse, int, time.Duration, string, bool, error) {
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

	req, err := http.NewRequestWithContext(tctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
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
	if statusCode == http.StatusBadRequest && strings.Contains(lower, "refresh_token") && strings.Contains(lower, "invalid") {
		return true
	}
	return false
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
		reg.UpsertAccount(rec)
		return p.vault.SaveRegistry(reg)
	}
	return nil
}

func (p *Provider) syncRefreshedToLive(ctx context.Context, snap *Snapshot, beforeFP string) error {
	cp := p.codexPaths()
	authLock, err := p.acquireCodexAuthLock(ctx, cp)
	if err != nil {
		return err
	}
	defer func() { _ = authLock.Unlock() }()

	live, err := p.readLiveCredentials(ctx, cp)
	if err != nil || !live.Found || live.Corrupt || live.IsWiped() {
		return err
	}
	newFP := snap.Fingerprint()
	if live.Fingerprint == newFP {
		return nil
	}
	liveOwnsSlot := live.Fingerprint == beforeFP ||
		(snap.ChatGPTAccountID != "" && live.Auth.ChatGPTAccountID == snap.ChatGPTAccountID &&
			(snap.Subject == "" || live.Auth.EffectiveSubject() == "" || live.Auth.EffectiveSubject() == snap.Subject))
	if !liveOwnsSlot {
		return nil
	}
	writeFile, writeKeyring, err := p.resolveWriteTargets(cp, live)
	if err != nil {
		return err
	}
	return p.applyLiveWrites(ctx, cp, live, snap.AuthJSON, writeFile, writeKeyring)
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
// UsageCache (180s freshness floor, AIMD backoff, strict HTTP 429 handling).
func (p *Provider) FetchQuota(ctx context.Context, acct store.AccountRecord, isActive bool) (provider.QuotaSnapshot, error) {
	return p.FetchQuotaWithForce(ctx, acct, isActive, false)
}

func (p *Provider) freshnessFloor() time.Duration {
	floor := DefaultCodexFreshness
	if p.settings.UsageFreshnessSec > 0 {
		if custom := time.Duration(p.settings.UsageFreshnessSec) * time.Second; custom > floor {
			floor = custom
		}
	}
	return floor
}

// FetchQuotaWithForce allows callers to bypass the freshness floor on explicit refresh
// while still strictly honoring active HTTP 429 backoffs.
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

	if isActive {
		if reconciled, ok := p.reconcileLiveForAccount(ctx, acct.ID); ok && reconciled != nil {
			acct.Quarantined = false
			acct.QuarantineMsg = ""
		}
	}

	snapDoc, err := p.readSnapshot(acct.ID)
	if err != nil {
		_ = p.usageCache.RecordFailure(ctx, key, lease, err.Error(), false, 0)
		return fallbackOrError(cached[key], acct, err), err
	}
	auth, err := snapDoc.ParseAuth()
	if err != nil {
		_ = p.usageCache.RecordFailure(ctx, key, lease, err.Error(), false, 0)
		return fallbackOrError(cached[key], acct, err), err
	}

	if auth.IsAPIKeyMode() {
		msg := "API-key accounts do not expose ChatGPT usage quotas"
		_ = p.usageCache.RecordFailure(ctx, key, lease, msg, false, 0)
		return provider.QuotaSnapshot{
			Provider:  ProviderName,
			AccountID: acct.ID,
			Plan:      "api-key",
			Source:    "api",
			FetchedAt: p.clock(),
			Stale:     true,
			Error:     msg,
		}, nil
	}

	plan := acct.Plan
	if plan == "" {
		plan = auth.EffectivePlan()
	}

	// Proactive refresh when access token is missing or within RefreshSkewWindow of expiry.
	refreshedThisCall := false
	now := p.clock()
	needsRefresh := auth.AccessToken == "" || (auth.AccessExpiresAt != nil && !auth.AccessExpiresAt.After(now.Add(RefreshSkewWindow)))
	if needsRefresh && auth.RefreshToken != "" && !acct.Quarantined {
		updated, refErr := p.RefreshAccount(ctx, acct.ID, isActive)
		if refErr != nil {
			redacted := redactSecrets(refErr, CollectSecrets(auth)...)
			var rle *RateLimitError
			if errors.As(refErr, &rle) {
				_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), true, rle.RetryAfter)
				return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
			}
			_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), false, 0)
			return fallbackOrError(cached[key], acct, redacted), redacted
		}
		snapDoc = updated
		auth, _ = snapDoc.ParseAuth()
		if p2 := auth.EffectivePlan(); p2 != "" {
			plan = p2
		}
		refreshedThisCall = true
	}

	qSnap, statusCode, retryAfter, fetchErr := p.fetchUsageAPI(ctx, acct, plan, snapDoc, auth)
	if fetchErr != nil && statusCode == http.StatusUnauthorized && !refreshedThisCall && auth.RefreshToken != "" && !acct.Quarantined {
		updated, refErr := p.RefreshAccount(ctx, acct.ID, isActive)
		if refErr == nil {
			snapDoc = updated
			auth, _ = snapDoc.ParseAuth()
			qSnap, statusCode, retryAfter, fetchErr = p.fetchUsageAPI(ctx, acct, plan, snapDoc, auth)
		} else {
			var rle *RateLimitError
			if errors.As(refErr, &rle) {
				redacted := redactSecrets(refErr, CollectSecrets(auth)...)
				_ = p.usageCache.RecordFailure(ctx, key, lease, redacted.Error(), true, rle.RetryAfter)
				return p.staleWithBackoff(ctx, key, cached[key], acct, redacted), redacted
			}
		}
	}

	if fetchErr != nil {
		redacted := redactSecrets(fetchErr, CollectSecrets(auth)...)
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
	snap *Snapshot,
	auth ParsedAuth,
) (provider.QuotaSnapshot, int, time.Duration, error) {
	accessToken := strings.TrimSpace(auth.AccessToken)
	if accessToken == "" {
		return provider.QuotaSnapshot{}, 0, 0, errors.New("account has no access token")
	}
	chatgptAccountID := strings.TrimSpace(auth.ChatGPTAccountID)
	if chatgptAccountID == "" && snap != nil {
		chatgptAccountID = strings.TrimSpace(snap.ChatGPTAccountID)
	}
	if chatgptAccountID == "" {
		chatgptAccountID = strings.TrimSpace(acct.OrgID)
	}

	tctx, cancel := context.WithTimeout(ctx, UsageHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, p.usageURL, http.NoBody)
	if err != nil {
		return provider.QuotaSnapshot{}, 0, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if chatgptAccountID != "" {
		req.Header.Set("ChatGPT-Account-Id", chatgptAccountID)
	}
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
		return provider.QuotaSnapshot{}, resp.StatusCode, ra, errors.New("usage API rate limited (HTTP 429)")
	}
	if resp.StatusCode != http.StatusOK {
		return provider.QuotaSnapshot{}, resp.StatusCode, 0, fmt.Errorf("usage API returned HTTP %d", resp.StatusCode)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return provider.QuotaSnapshot{}, resp.StatusCode, 0, fmt.Errorf("parse usage response: %w", err)
	}

	if respPlan := strings.ToLower(jsonString(raw, "plan_type")); respPlan != "" {
		plan = respPlan
	}

	buckets := parseWhamUsageBuckets(raw)
	binding, limiting := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:      ProviderName,
		AccountID:     acct.ID,
		Plan:          plan,
		Source:        "api",
		Buckets:       buckets,
		BindingRemPct: binding,
		LimitingGroup: limiting,
		FetchedAt:     p.clock(),
	}, resp.StatusCode, 0, nil
}

type whamWindow struct {
	key                string
	usedPercent        *float64
	used               *float64
	limit              *float64
	resetsAt           *time.Time
	windowMinutes      int64
	limitWindowSeconds int64
}

var skipWhamRecurseKeys = map[string]bool{
	"additional_rate_limits": true,
	"code_review_rate_limit": true,
	"model_usage":            true,
}

func parseWhamUsageBuckets(raw map[string]any) []provider.Bucket {
	var windows []whamWindow
	collectWhamWindows(raw, &windows)
	if len(windows) == 0 {
		// Flat or nested usage/quota/limits fallback.
		w := extractWhamWindow("primary", raw)
		for _, subKey := range []string{"usage", "quota", "limits"} {
			if sub, ok := raw[subKey].(map[string]any); ok {
				mergeWhamWindow(&w, sub)
			}
		}
		if w.hasQuotaSignal() {
			windows = append(windows, w)
		}
	}

	buckets := make([]provider.Bucket, 0, len(windows))
	seenID := make(map[string]bool, len(windows))
	for idx, w := range windows {
		usedPct, ok := w.effectiveUsedPercent()
		if !ok {
			continue
		}
		id, win := classifyWhamWindow(w, idx)
		if seenID[id] {
			continue
		}
		seenID[id] = true
		buckets = append(buckets, provider.Bucket{
			ID:           id,
			Group:        "Codex",
			Window:       win,
			RemainingPct: provider.NormalizeUsedToRemaining(usedPct),
			ResetsAt:     w.resetsAt,
		})
	}
	return buckets
}

func collectWhamWindows(node any, out *[]whamWindow) {
	switch val := node.(type) {
	case map[string]any:
		for _, key := range []string{"primary", "secondary", "primary_window", "secondary_window"} {
			if child, ok := val[key].(map[string]any); ok && child != nil {
				w := extractWhamWindow(key, child)
				if w.hasQuotaSignal() {
					*out = append(*out, w)
				}
			}
		}
		for k, child := range val {
			if skipWhamRecurseKeys[k] || k == "primary" || k == "secondary" || k == "primary_window" || k == "secondary_window" {
				continue
			}
			collectWhamWindows(child, out)
		}
	case []any:
		for _, child := range val {
			collectWhamWindows(child, out)
		}
	}
}

func extractWhamWindow(key string, m map[string]any) whamWindow {
	w := whamWindow{key: key}
	mergeWhamWindow(&w, m)
	return w
}

func mergeWhamWindow(w *whamWindow, m map[string]any) {
	if m == nil {
		return
	}
	if w.usedPercent == nil {
		if v, ok := jsonFloat64(m, "used_percent"); ok {
			w.usedPercent = &v
		} else if v, ok := jsonFloat64(m, "percent"); ok {
			w.usedPercent = &v
		}
	}
	if w.used == nil {
		if v, ok := jsonFloat64(m, "used"); ok {
			w.used = &v
		}
	}
	if w.limit == nil {
		if v, ok := jsonFloat64(m, "limit"); ok {
			w.limit = &v
		}
	}
	if w.resetsAt == nil {
		if t := parseFlexibleResetTime(m["resets_at"]); t != nil {
			w.resetsAt = t
		} else if t := parseFlexibleResetTime(m["reset_at"]); t != nil {
			w.resetsAt = t
		}
	}
	if w.windowMinutes == 0 {
		if v, ok := jsonInt64(m, "window_minutes"); ok && v > 0 {
			w.windowMinutes = v
		}
	}
	if w.limitWindowSeconds == 0 {
		if v, ok := jsonInt64(m, "limit_window_seconds"); ok && v > 0 {
			w.limitWindowSeconds = v
		}
	}
}

func (w whamWindow) hasQuotaSignal() bool {
	return w.usedPercent != nil || (w.used != nil && w.limit != nil && *w.limit > 0)
}

func (w whamWindow) effectiveUsedPercent() (float64, bool) {
	if w.usedPercent != nil {
		return *w.usedPercent, true
	}
	if w.used != nil && w.limit != nil && *w.limit > 0 {
		pct := (*w.used / *w.limit) * 100.0
		return math.Min(100, math.Max(0, pct)), true
	}
	return 0, false
}

func classifyWhamWindow(w whamWindow, idx int) (string, string) {
	secs := w.limitWindowSeconds
	if secs <= 0 && w.windowMinutes > 0 {
		secs = w.windowMinutes * 60
	}
	switch {
	case secs >= 4*3600 && secs <= 6*3600:
		return "5h", "5h"
	case secs >= 6*86400 && secs <= 8*86400:
		return "7d", "weekly"
	case secs > 0:
		if secs%86400 == 0 {
			return fmt.Sprintf("%dd", secs/86400), "other"
		}
		if secs%3600 == 0 {
			return fmt.Sprintf("%dh", secs/3600), "other"
		}
		return fmt.Sprintf("%dm", secs/60), "other"
	default:
		if strings.HasPrefix(w.key, "primary") || idx == 0 {
			return "5h", "5h"
		}
		if strings.HasPrefix(w.key, "secondary") || idx == 1 {
			return "7d", "weekly"
		}
		return fmt.Sprintf("window-%d", idx+1), "other"
	}
}

func jsonFloat64(m map[string]any, key string) (float64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func parseFlexibleResetTime(raw any) *time.Time {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return nil
		}
		return epochToTime(int64(v))
	case int64:
		if v <= 0 {
			return nil
		}
		return epochToTime(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil || n <= 0 {
			return nil
		}
		return epochToTime(n)
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			u := t.UTC()
			return &u
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			u := t.UTC()
			return &u
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			return epochToTime(n)
		}
	}
	return nil
}

func epochToTime(v int64) *time.Time {
	var t time.Time
	if v >= 1_000_000_000_000 {
		t = time.UnixMilli(v).UTC()
	} else {
		t = time.Unix(v, 0).UTC()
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

func fallbackOrError(cachedSnap provider.QuotaSnapshot, acct store.AccountRecord, err error) provider.QuotaSnapshot {
	if cachedSnap.Provider != "" && len(cachedSnap.Buckets) > 0 {
		cachedSnap.Stale = true
		cachedSnap.Error = err.Error()
		return cachedSnap
	}
	return provider.QuotaSnapshot{
		Provider:  ProviderName,
		AccountID: acct.ID,
		Plan:      acct.Plan,
		Source:    "error",
		Stale:     true,
		Error:     err.Error(),
	}
}

func (p *Provider) staleWithBackoff(ctx context.Context, key string, cachedSnap provider.QuotaSnapshot, acct store.AccountRecord, err error) provider.QuotaSnapshot {
	snap := fallbackOrError(cachedSnap, acct, err)
	if entry, ok, perr := p.usageCache.Peek(ctx, key); perr == nil && ok && entry.BackoffUntil != nil && p.clock().Before(*entry.BackoffUntil) {
		snap.BackoffUntil = entry.BackoffUntil
	}
	return snap
}
