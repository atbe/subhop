package agy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

const (
	defaultDailyCloudCodeAPI = "https://daily-cloudcode-pa.googleapis.com/v1internal"
	defaultProdCloudCodeAPI  = "https://cloudcode-pa.googleapis.com/v1internal"
	defaultAgyCLIUserAgent   = "antigravity/cli/1.6.1"
	clockSkewFloor           = 5 * time.Second
	maxRetryAfter            = 30 * time.Minute
	projectMemoTTL           = 24 * time.Hour
	maxQuotaRespBytes        = 1 << 20
)

var tierDisplayMap = map[string]string{
	"free-tier":          "Free",
	"standard-tier":      "Standard",
	"gcp-standard-tier":  "Standard",
	"g1-pro-tier":        "Pro",
	"g1-ultra-tier":      "Ultra",
	"gcp-ge-ultra-tier":  "Ultra",
	"g1-ultra-lite-tier": "Ultra Lite",
}

type projectMemo struct {
	project string
	plan    string
	at      time.Time
}

type quotaHTTPClient struct {
	dailyBase   string
	prodBase    string
	tokenURL    string
	baseClient  *http.Client // optional test override; if nil, creates isolated per-account transport
	clockSkewNs atomic.Int64

	mu    sync.Mutex
	memos map[string]projectMemo
}

func newQuotaHTTPClient() *quotaHTTPClient {
	return &quotaHTTPClient{
		dailyBase: defaultDailyCloudCodeAPI,
		prodBase:  defaultProdCloudCodeAPI,
		tokenURL:  defaultTokenEndpoint,
		memos:     make(map[string]projectMemo),
	}
}

// newIsolatedClient builds an ephemeral HTTP client with TLS session resumption
// disabled so separate Google accounts never share TCP sockets, TLS session
// tickets, or HTTP/2 connections.
func (q *quotaHTTPClient) newIsolatedClient() (*http.Client, func()) {
	if q.baseClient != nil {
		return q.baseClient, func() {}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: nil,
	}
	tr.MaxIdleConns = 4
	tr.MaxIdleConnsPerHost = 2
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}, tr.CloseIdleConnections
}

func (q *quotaHTTPClient) observeDate(resp *http.Response, now time.Time) {
	if resp == nil {
		return
	}
	if dateStr := resp.Header.Get("Date"); dateStr != "" {
		if serverTime, err := http.ParseTime(dateStr); err == nil {
			q.clockSkewNs.Store(int64(serverTime.Sub(now)))
		}
	}
}

// ClockSkew returns Google's clock minus local clock when exceeding 5s, else 0.
func (q *quotaHTTPClient) ClockSkew() time.Duration {
	skew := time.Duration(q.clockSkewNs.Load())
	if skew > -clockSkewFloor && skew < clockSkewFloor {
		return 0
	}
	return skew
}

type quotaHTTPError struct {
	Status     int
	Method     string
	RetryAfter time.Duration
}

func (e *quotaHTTPError) Error() string {
	return fmt.Sprintf("%s failed (HTTP %d)", e.Method, e.Status)
}

func parseRetryAfterHeader(val string, now time.Time) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if when, err := http.ParseTime(val); err == nil {
		d := when.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return 0
}

func cliUserAgent(authMethod string) string {
	if authMethod == "" {
		authMethod = AuthMethodConsumer
	}
	return fmt.Sprintf("%s (subhop; os_type=%s; arch=%s; auth_method=%s)", defaultAgyCLIUserAgent, runtime.GOOS, runtime.GOARCH, authMethod)
}

// FetchActiveUsageCLI runs `agy usage --json` locally (zero extra Google API
// calls beyond agy's own first-party command) and parses canonical buckets.
func FetchActiveUsageCLI(ctx context.Context, agyBin, accountID string, now time.Time) (provider.QuotaSnapshot, error) {
	if agyBin == "" {
		return provider.QuotaSnapshot{}, errors.New("agy binary not found")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, agyBin, "usage", "--json")
	// Bound pipe drain after context cancellation so wrapper scripts or child
	// processes that inherit stdout/stderr cannot hold cmd.Run past the deadline.
	cmd.WaitDelay = 200 * time.Millisecond
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("agy usage --json failed: %w", err)
	}
	return ParseAgyUsageJSON(stdout.Bytes(), accountID, now)
}

// ParseAgyUsageJSON decodes the JSON emitted by `agy usage --json` into a normalized QuotaSnapshot.
func ParseAgyUsageJSON(raw []byte, accountID string, now time.Time) (provider.QuotaSnapshot, error) {
	var payload struct {
		Status  string `json:"status"`
		Command struct {
			Name string `json:"name"`
			Data struct {
				Groups []struct {
					Name    string `json:"name"`
					Buckets []struct {
						ID                string  `json:"id"`
						Name              string  `json:"name"`
						Window            string  `json:"window"`
						RemainingFraction float64 `json:"remaining_fraction"`
						ResetTime         string  `json:"reset_time"`
					} `json:"buckets"`
				} `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return provider.QuotaSnapshot{}, fmt.Errorf("parse agy usage json: %w", err)
	}
	if len(payload.Command.Data.Groups) == 0 {
		return provider.QuotaSnapshot{}, errors.New("agy usage json returned no quota groups")
	}

	buckets := make([]provider.Bucket, 0, 4)
	for _, g := range payload.Command.Data.Groups {
		for _, b := range g.Buckets {
			var resets *time.Time
			if ts, ok := parseValidResetTime(b.ResetTime); ok {
				resets = &ts
			}
			buckets = append(buckets, provider.Bucket{
				ID:           b.ID,
				Group:        g.Name,
				Window:       normalizeWindowKind(b.Window, b.ID),
				RemainingPct: provider.NormalizeFractionToRemaining(b.RemainingFraction),
				ResetsAt:     resets,
			})
		}
	}

	binding, limitGroup := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     accountID,
		Source:        "cli",
		Buckets:       buckets,
		BindingRemPct: binding,
		LimitingGroup: limitGroup,
		FetchedAt:     now.UTC(),
	}, nil
}

// FetchRemoteQuota queries Code Assist (loadCodeAssist + retrieveUserQuotaSummary)
// using an isolated per-account HTTP transport and CLI User-Agent. NEVER calls onboardUser.
func (q *quotaHTTPClient) FetchRemoteQuota(ctx context.Context, accountID string, tf TokenFile, now time.Time) (provider.QuotaSnapshot, error) {
	client, cleanup := q.newIsolatedClient()
	defer cleanup()

	access := strings.TrimSpace(tf.Token.AccessToken)
	if access == "" {
		return provider.QuotaSnapshot{}, errors.New("missing access_token for remote quota fetch")
	}
	authMethod := tf.CanonicalAuthMethod()
	ua := cliUserAgent(authMethod)

	project, plan, err := q.resolveProjectAndPlan(ctx, client, accountID, access, ua, tf, now)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	if strings.EqualFold(plan, PlanPayGo) {
		return provider.QuotaSnapshot{
			Provider:  "agy",
			AccountID: accountID,
			Plan:      PlanPayGo,
			Source:    PlanPayGo,
			FetchedAt: now.UTC(),
		}, nil
	}

	body := map[string]any{"project": project}
	summaryRaw, err := q.postCloud(ctx, client, authMethod, project, "retrieveUserQuotaSummary", access, ua, body, now)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}

	buckets, err := parseQuotaSummaryGroups(summaryRaw)
	if err != nil {
		return provider.QuotaSnapshot{}, err
	}
	binding, limitGroup := provider.ComputeBinding(buckets)
	return provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     accountID,
		Plan:          plan,
		Source:        "api",
		Buckets:       buckets,
		BindingRemPct: binding,
		LimitingGroup: limitGroup,
		FetchedAt:     now.UTC(),
	}, nil
}

func (q *quotaHTTPClient) resolveProjectAndPlan(ctx context.Context, client *http.Client, accountID, access, ua string, tf TokenFile, now time.Time) (string, string, error) {
	q.mu.Lock()
	if m, ok := q.memos[accountID]; ok && now.Sub(m.at) < projectMemoTTL && m.project != "" {
		q.mu.Unlock()
		return m.project, m.plan, nil
	}
	q.mu.Unlock()

	// Passive loadCodeAssist ONLY (never calls onboardUser).
	respBytes, err := q.postCloud(ctx, client, tf.CanonicalAuthMethod(), strings.TrimSpace(tf.ProjectID), "loadCodeAssist", access, ua, map[string]any{
		"metadata": map[string]any{"ideType": "ANTIGRAVITY"},
	}, now)
	if err != nil {
		var httpErr *quotaHTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusUnauthorized {
			return "", "", err
		}
		knownTier := normalizeTier(tf.UserTier, tf.TierDisplayName)
		// Never fall through to retrieveUserQuotaSummary for a tierless GCP account
		// when loadCodeAssist fails: PayGo returns synthetic 100% buckets that would
		// otherwise be cached as free subscription quota without billing opt-in.
		if strings.TrimSpace(tf.ProjectID) != "" && (tf.CanonicalAuthMethod() != AuthMethodGCP || knownTier != "") {
			return strings.TrimSpace(tf.ProjectID), knownTier, nil
		}
		return "", "", err
	}

	var info struct {
		CloudProject any `json:"cloudaicompanionProject"`
		PaidTier     *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"paidTier"`
		CurrentTier *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"currentTier"`
	}
	if err := json.Unmarshal(respBytes, &info); err != nil {
		return "", "", fmt.Errorf("parse loadCodeAssist: %w", err)
	}
	project := extractProjectID(info.CloudProject)
	if project == "" {
		project = strings.TrimSpace(tf.ProjectID)
	}
	if project == "" {
		project = "default-cli-project"
	}
	plan := ""
	switch {
	case info.PaidTier != nil && (info.PaidTier.ID != "" || info.PaidTier.Name != ""):
		plan = normalizeTier(info.PaidTier.ID, info.PaidTier.Name)
	case info.CurrentTier != nil && (info.CurrentTier.ID != "" || info.CurrentTier.Name != ""):
		plan = normalizeTier(info.CurrentTier.ID, info.CurrentTier.Name)
	default:
		plan = normalizeTier(tf.UserTier, tf.TierDisplayName)
		if plan == "" && tf.CanonicalAuthMethod() == AuthMethodGCP {
			plan = PlanPayGo
		}
	}

	q.mu.Lock()
	q.memos[accountID] = projectMemo{project: project, plan: plan, at: now}
	q.mu.Unlock()
	return project, plan, nil
}

func (q *quotaHTTPClient) postCloud(ctx context.Context, client *http.Client, authMethod, quotaProject, method, access, ua string, payload any, now time.Time) ([]byte, error) {
	base := q.dailyBase
	if authMethod == AuthMethodGCP && q.prodBase != "" {
		base = q.prodBase
	}
	endpoint := strings.TrimRight(base, ":") + ":" + method
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ua)
	switch authMethod {
	case "", AuthMethodConsumer:
		// Antigravity CLI v1.6.1 unified consumer tokens use the unified OAuth client
		// and require X-Aicode-Account-Track: consumer so loadCodeAssist resolves
		// paidTier/aicode-consumers and retrieveUserQuotaSummary returns canonical
		// 5h/weekly quota groups instead of an untracked per-model dump.
		req.Header.Set("X-Aicode-Account-Track", AuthMethodConsumer)
	case AuthMethodGCP:
		if qp := strings.TrimSpace(quotaProject); qp != "" && qp != "default-cli-project" {
			req.Header.Set("X-Goog-User-Project", qp)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, provider.RedactError(fmt.Errorf("%s network error: %w", method, err), access)
	}
	defer func() { _ = resp.Body.Close() }()
	q.observeDate(resp, now)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ra := parseRetryAfterHeader(resp.Header.Get("Retry-After"), now)
		return nil, &quotaHTTPError{Status: resp.StatusCode, Method: method, RetryAfter: ra}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxQuotaRespBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxQuotaRespBytes {
		return nil, fmt.Errorf("%s response exceeded max size", method)
	}
	return data, nil
}

func parseQuotaSummaryGroups(raw []byte) ([]provider.Bucket, error) {
	type apiBucket struct {
		ID                string  `json:"id"`
		BucketID          string  `json:"bucketId"`
		Window            string  `json:"window"`
		RemainingFraction float64 `json:"remainingFraction"`
		RemainingSnake    float64 `json:"remaining_fraction"`
		ResetTime         string  `json:"resetTime"`
		ResetSnake        string  `json:"reset_time"`
	}
	type apiGroup struct {
		Name        string      `json:"name"`
		DisplayName string      `json:"displayName"`
		Buckets     []apiBucket `json:"buckets"`
	}
	var doc struct {
		Groups      []apiGroup `json:"groups"`
		QuotaGroups []apiGroup `json:"quotaGroups"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse retrieveUserQuotaSummary: %w", err)
	}
	appendGroups := func(groups []apiGroup, dst []provider.Bucket) []provider.Bucket {
		for _, g := range groups {
			grpName := strings.TrimSpace(g.Name)
			if grpName == "" {
				grpName = strings.TrimSpace(g.DisplayName)
			}
			for _, b := range g.Buckets {
				bid := strings.TrimSpace(b.ID)
				if bid == "" {
					bid = strings.TrimSpace(b.BucketID)
				}
				frac := b.RemainingFraction
				if frac == 0 && b.RemainingSnake > 0 {
					frac = b.RemainingSnake
				}
				rt := b.ResetTime
				if rt == "" {
					rt = b.ResetSnake
				}
				var resets *time.Time
				if ts, ok := parseValidResetTime(rt); ok {
					resets = &ts
				}
				dst = append(dst, provider.Bucket{
					ID:           bid,
					Group:        grpName,
					Window:       normalizeWindowKind(b.Window, bid),
					RemainingPct: provider.NormalizeFractionToRemaining(frac),
					ResetsAt:     resets,
				})
			}
		}
		return dst
	}
	var buckets []provider.Bucket
	buckets = appendGroups(doc.Groups, buckets)
	buckets = appendGroups(doc.QuotaGroups, buckets)
	if len(buckets) == 0 {
		return nil, errors.New("retrieveUserQuotaSummary returned no buckets")
	}
	return buckets, nil
}

func extractProjectID(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case map[string]any:
		if id, ok := t["id"].(string); ok {
			return strings.TrimSpace(id)
		}
	}
	return ""
}

func normalizeTier(id, display string) string {
	id = strings.TrimSpace(strings.ToLower(id))
	if label, ok := tierDisplayMap[id]; ok {
		return label
	}
	if strings.TrimSpace(display) != "" {
		return strings.TrimSpace(display)
	}
	return id
}

func normalizeWindowKind(window, id string) string {
	w := strings.ToLower(strings.TrimSpace(window))
	if w == "5h" || w == "weekly" {
		return w
	}
	lid := strings.ToLower(id)
	switch {
	case strings.Contains(lid, "5h"):
		return "5h"
	case strings.Contains(lid, "weekly"):
		return "weekly"
	default:
		return "other"
	}
}

func parseValidResetTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, false
		}
	}
	// Treat Unix epoch (1970-01-01T00:00:00Z) as unset reset timestamp.
	if ts.Unix() <= 0 {
		return time.Time{}, false
	}
	return ts.UTC(), true
}
