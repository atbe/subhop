package claude

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	currentSnapshotSchema = 1
	maxCredFileBytes      = 4 << 20
	maxSpentAncestors     = 8

	AuthMethodOAuth      = "claude.ai"
	AuthMethodSetupToken = "setup_token"
	AuthMethodAPIKey     = "api-key"
	PlanAPIKey           = "api-key"
)

var secretPatternRe = regexp.MustCompile(`sk-ant-[a-zA-Z0-9_-]{8,}`)

// OAuthCredential models the claudeAiOauth object inside Claude Code credentials.
type OAuthCredential struct {
	AccessToken           string   `json:"accessToken,omitempty"`
	RefreshToken          string   `json:"refreshToken,omitempty"`
	ExpiresAt             int64    `json:"expiresAt,omitempty"`
	RefreshTokenExpiresAt int64    `json:"refreshTokenExpiresAt,omitempty"`
	Scopes                []string `json:"scopes,omitempty"`
	SubscriptionType      string   `json:"subscriptionType,omitempty"`
	RateLimitTier         string   `json:"rateLimitTier,omitempty"`
	AccountUUID           string   `json:"accountUuid,omitempty"`
	OrganizationUUID      string   `json:"organizationUuid,omitempty"`
	EmailAddress          string   `json:"emailAddress,omitempty"`
}

// IsWiped returns true when both accessToken and refreshToken are empty.
func (c OAuthCredential) IsWiped() bool {
	return strings.TrimSpace(c.AccessToken) == "" && strings.TrimSpace(c.RefreshToken) == ""
}

// HasScope returns true if scope is present in Scopes.
func (c OAuthCredential) HasScope(scope string) bool {
	for _, s := range c.Scopes {
		if strings.EqualFold(strings.TrimSpace(s), scope) {
			return true
		}
	}
	return false
}

// IsSetupToken reports whether the credential is an inference-only setup-token
// (has user:inference scope without user:profile and without a refresh token).
func (c OAuthCredential) IsSetupToken() bool {
	if len(c.Scopes) == 0 {
		return false
	}
	return c.HasScope("user:inference") && !c.HasScope("user:profile")
}

// AccessExpiresAtTime returns the access token expiration as UTC time, if set.
func (c OAuthCredential) AccessExpiresAtTime() *time.Time {
	return epochMillisToTime(c.ExpiresAt)
}

// RefreshExpiresAtTime returns the refresh token expiration as UTC time, if set.
func (c OAuthCredential) RefreshExpiresAtTime() *time.Time {
	return epochMillisToTime(c.RefreshTokenExpiresAt)
}

func epochMillisToTime(ms int64) *time.Time {
	if ms <= 0 {
		return nil
	}
	// Handle seconds vs milliseconds defensively.
	if ms < 1_000_000_000_000 {
		t := time.Unix(ms, 0).UTC()
		return &t
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}

// OAuthAccount models the oauthAccount metadata stored in Claude Code's global config.
type OAuthAccount struct {
	AccountUUID      string `json:"accountUuid,omitempty"`
	EmailAddress     string `json:"emailAddress,omitempty"`
	OrganizationUUID string `json:"organizationUuid,omitempty"`
	OrganizationName string `json:"organizationName,omitempty"`
	OrganizationRole string `json:"organizationRole,omitempty"`
	WorkspaceRole    string `json:"workspaceRole,omitempty"`
	BillingType      string `json:"billingType,omitempty"`
	DisplayName      string `json:"displayName,omitempty"`
	HasExtraUsage    *bool  `json:"hasExtraUsageEnabled,omitempty"`
	ProfileFetchedAt int64  `json:"profileFetchedAt,omitempty"`
}

// ValidateAPIKey validates a managed Anthropic API key string.
// Accepts bare sk-ant-... keys and explicitly rejects Claude OAuth tokens
// (sk-ant-oat... / sk-ant-ort...). Never echoes the raw key in error messages.
func ValidateAPIKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", errors.New("API key must not be empty")
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return "", errors.New("API key must not contain whitespace")
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return "", errors.New("API key contains invalid control or non-ASCII characters")
		}
	}
	if !strings.HasPrefix(key, "sk-ant-") {
		return "", errors.New("anthropic API key must start with 'sk-ant-'")
	}
	lower := strings.ToLower(key)
	if strings.HasPrefix(lower, "sk-ant-oat") || strings.HasPrefix(lower, "sk-ant-ort") {
		return "", errors.New("OAuth tokens (sk-ant-oat/sk-ant-ort) are not Anthropic API keys; use 'subhop login --provider claude' or 'subhop add --provider claude'")
	}
	if len(key) < 16 {
		return "", errors.New("anthropic API key appears too short")
	}
	return key, nil
}

// APIKeyFingerprint computes a deterministic non-secret SHA-256 fingerprint for
// a managed Anthropic API key. Never returns raw key bytes.
func APIKeyFingerprint(apiKey string) string {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return ""
	}
	return store.SHA256Hex([]byte("claude-key:" + key))
}

// DeriveAPIKeyAccountID computes a deterministic, filesystem-safe account ID
// from an API-key SHA-256 fingerprint without revealing raw key bytes.
func DeriveAPIKeyAccountID(fingerprint string) string {
	h := strings.TrimSpace(fingerprint)
	if len(h) < 12 {
		h = store.SHA256Hex([]byte("claude-apikey:" + h))
	}
	return "claude-apikey-" + h[:8]
}

// DefaultAPIKeyEmail returns a non-secret display label derived from an API-key
// fingerprint when no email or alias is provided.
func DefaultAPIKeyEmail(fingerprint string) string {
	h := strings.TrimSpace(fingerprint)
	if len(h) < 8 {
		h = store.SHA256Hex([]byte("claude-apikey:" + h))
	}
	return "api-key:" + h[:8]
}

// Snapshot is the authoritative per-account payload persisted inside Vault.
type Snapshot struct {
	SchemaVersion       int             `json:"schema_version"`
	AccountID           string          `json:"account_id"`
	Email               string          `json:"email,omitempty"`
	Subject             string          `json:"subject,omitempty"`
	OrgID               string          `json:"org_id,omitempty"`
	OrgName             string          `json:"org_name,omitempty"`
	Plan                string          `json:"plan,omitempty"`
	AuthMethod          string          `json:"auth_method,omitempty"`
	Generation          int64           `json:"generation,omitempty"`
	ClaudeAiOAuth       json.RawMessage `json:"claudeAiOauth,omitempty"`
	OAuthAccount        json.RawMessage `json:"oauthAccount,omitempty"`
	PrimaryAPIKey       string          `json:"primaryApiKey,omitempty"`
	LineageHashes       []string        `json:"lineage_hashes,omitempty"`
	SpentAncestorHashes []string        `json:"spent_ancestor_hashes,omitempty"`
	CapturedAt          time.Time       `json:"captured_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// IsAPIKeyMode reports whether this snapshot stores a managed Anthropic API key.
func (s *Snapshot) IsAPIKeyMode() bool {
	if s == nil {
		return false
	}
	return strings.TrimSpace(s.PrimaryAPIKey) != ""
}

// ParseOAuth decodes the embedded claudeAiOauth JSON object.
func (s *Snapshot) ParseOAuth() (OAuthCredential, error) {
	if s == nil || len(bytes.TrimSpace(s.ClaudeAiOAuth)) == 0 {
		return OAuthCredential{}, errors.New("snapshot missing claudeAiOauth")
	}
	var oauth OAuthCredential
	if err := json.Unmarshal(s.ClaudeAiOAuth, &oauth); err != nil {
		return OAuthCredential{}, fmt.Errorf("parse snapshot claudeAiOauth: %w", err)
	}
	return oauth, nil
}

// ParseAccount decodes the optional embedded oauthAccount JSON object.
func (s *Snapshot) ParseAccount() OAuthAccount {
	if s == nil || len(bytes.TrimSpace(s.OAuthAccount)) == 0 {
		return OAuthAccount{}
	}
	var acct OAuthAccount
	_ = json.Unmarshal(s.OAuthAccount, &acct)
	return acct
}

// Fingerprint computes the canonical mutable token fingerprint for the snapshot.
func (s *Snapshot) Fingerprint() string {
	if s == nil {
		return ""
	}
	if s.IsAPIKeyMode() {
		return APIKeyFingerprint(s.PrimaryAPIKey)
	}
	oauth, err := s.ParseOAuth()
	if err != nil {
		return ""
	}
	return CredentialFingerprint(oauth, s.ClaudeAiOAuth)
}

// RecordSpentAncestor records a replaced/spent refresh-token SHA-256 hash
// (never raw token bytes) in a capped ring so outgoing classification refuses
// to overwrite a newer vault successor with a stale ancestor.
func (s *Snapshot) RecordSpentAncestor(fp string) {
	if s == nil || fp == "" {
		return
	}
	if !slices.Contains(s.SpentAncestorHashes, fp) {
		s.SpentAncestorHashes = append(s.SpentAncestorHashes, fp)
		if len(s.SpentAncestorHashes) > maxSpentAncestors {
			s.SpentAncestorHashes = s.SpentAncestorHashes[len(s.SpentAncestorHashes)-maxSpentAncestors:]
		}
	}
	if !slices.Contains(s.LineageHashes, fp) {
		s.LineageHashes = append(s.LineageHashes, fp)
		if len(s.LineageHashes) > maxSpentAncestors {
			s.LineageHashes = s.LineageHashes[len(s.LineageHashes)-maxSpentAncestors:]
		}
	}
}

// IsSpentAncestor reports whether fp is a known replaced/spent ancestor hash
// distinct from the snapshot's current token fingerprint.
func (s *Snapshot) IsSpentAncestor(fp string) bool {
	if s == nil || fp == "" {
		return false
	}
	if cur := s.Fingerprint(); cur != "" && cur == fp {
		return false
	}
	return slices.Contains(s.SpentAncestorHashes, fp) || slices.Contains(s.LineageHashes, fp)
}

// LiveCredentials holds parsed and raw state read from live Claude Code credential surfaces.
type LiveCredentials struct {
	Found               bool
	Corrupt             bool
	Source              string // "file" | "keychain" | "config" | "both"
	KeyringFileDrift    bool
	AuthMethod          string // "claude.ai" | "setup_token" | "api-key"
	OAuth               OAuthCredential
	RawOAuth            json.RawMessage
	RawCredBytes        []byte // authoritative credential document bytes (keychain if present, else file)
	RawFileBytes        []byte
	FileExisted         bool
	RawKeychainBytes    []byte
	KeychainExisted     bool
	RawCredHash         string // SHA-256 of authoritative RawCredBytes (binds pre-lock proofs)
	Fingerprint         string // canonical token or API-key SHA-256 fingerprint
	Account             OAuthAccount
	RawAccount          json.RawMessage
	RawConfigBytes      []byte
	ConfigExisted       bool
	APIKey              string // active managed Anthropic API key, if in API-key mode
	APIKeySource        string // "" | "config" | "keychain" | "both"
	APIKeyConfigExisted bool
	RawAPIKeyConfig     string
	APIKeyKeychainFound bool
	RawAPIKeyKeychain   []byte
	HelperState         apiKeyHelperState
	HelperDrift         bool
}

// IsAPIKeyMode reports whether live Claude Code credentials represent a managed Anthropic API key.
func (l *LiveCredentials) IsAPIKeyMode() bool {
	return l != nil && l.Found && !l.Corrupt && l.AuthMethod == AuthMethodAPIKey && strings.TrimSpace(l.APIKey) != ""
}

// IsWiped returns true when OAuth credentials exist but both tokens are empty.
func (l *LiveCredentials) IsWiped() bool {
	return l != nil && l.Found && !l.Corrupt && !l.IsAPIKeyMode() && l.OAuth.IsWiped()
}

// EffectiveEmail returns the best non-empty email from oauthAccount or claudeAiOauth.
func (l *LiveCredentials) EffectiveEmail() string {
	if l == nil {
		return ""
	}
	if s := strings.TrimSpace(l.Account.EmailAddress); s != "" {
		return s
	}
	return strings.TrimSpace(l.OAuth.EmailAddress)
}

// EffectiveSubject returns the best non-empty accountUuid from claudeAiOauth or oauthAccount.
func (l *LiveCredentials) EffectiveSubject() string {
	if l == nil {
		return ""
	}
	if s := strings.TrimSpace(l.OAuth.AccountUUID); s != "" {
		return s
	}
	return strings.TrimSpace(l.Account.AccountUUID)
}

// EffectiveOrgID returns the best non-empty organizationUuid.
func (l *LiveCredentials) EffectiveOrgID() string {
	if l == nil {
		return ""
	}
	if s := strings.TrimSpace(l.OAuth.OrganizationUUID); s != "" {
		return s
	}
	return strings.TrimSpace(l.Account.OrganizationUUID)
}

// EffectivePlan returns a human-readable plan label from subscriptionType or rateLimitTier.
func EffectivePlan(oauth OAuthCredential, acct OAuthAccount) string {
	if p := strings.TrimSpace(oauth.SubscriptionType); p != "" {
		return p
	}
	if p := strings.TrimSpace(oauth.RateLimitTier); p != "" {
		return p
	}
	return strings.TrimSpace(acct.BillingType)
}

// CredentialFingerprint computes a SHA-256 fingerprint of the active token material.
// Prefers refreshToken (tracks refresh rotation), then accessToken, then raw bytes.
func CredentialFingerprint(oauth OAuthCredential, rawOAuth []byte) string {
	if rt := strings.TrimSpace(oauth.RefreshToken); rt != "" {
		return store.SHA256Hex([]byte("rt:" + rt))
	}
	if at := strings.TrimSpace(oauth.AccessToken); at != "" {
		return store.SHA256Hex([]byte("at:" + at))
	}
	trimmed := bytes.TrimSpace(rawOAuth)
	if len(trimmed) > 0 {
		return store.SHA256Hex(trimmed)
	}
	return ""
}

// DeriveAccountID computes a deterministic vault-safe account ID from stable identity fields.
// Falls back to a random ID when neither subject nor email is available.
func DeriveAccountID(subject, orgID, email string) string {
	subject = strings.TrimSpace(subject)
	orgID = strings.TrimSpace(orgID)
	email = strings.ToLower(strings.TrimSpace(email))

	switch {
	case subject != "" && orgID != "":
		return "acct_" + store.SHA256Hex([]byte(subject + ":" + orgID))[:10]
	case subject != "":
		return "acct_" + store.SHA256Hex([]byte(subject))[:10]
	case email != "":
		return "acct_" + store.SHA256Hex([]byte(email))[:10]
	default:
		var b [6]byte
		_, _ = rand.Read(b[:])
		return "acct_" + hex.EncodeToString(b[:])
	}
}

// extractClaudeAiOAuth extracts the claudeAiOauth object from a credentials document.
func extractClaudeAiOAuth(docBytes []byte) (OAuthCredential, json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(docBytes, &top); err != nil {
		return OAuthCredential{}, nil, err
	}
	raw, ok := top["claudeAiOauth"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return OAuthCredential{}, nil, nil
	}
	var oauth OAuthCredential
	if err := json.Unmarshal(raw, &oauth); err != nil {
		return OAuthCredential{}, nil, err
	}
	return oauth, raw, nil
}

// extractOAuthAccount extracts the oauthAccount object from a global config document.
func extractOAuthAccount(cfgBytes []byte) (OAuthAccount, json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(cfgBytes, &top); err != nil {
		return OAuthAccount{}, nil, err
	}
	raw, ok := top["oauthAccount"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return OAuthAccount{}, nil, nil
	}
	var acct OAuthAccount
	if err := json.Unmarshal(raw, &acct); err != nil {
		return OAuthAccount{}, nil, err
	}
	return acct, raw, nil
}

// extractPrimaryAPIKey extracts the top-level "primaryApiKey" string from a global config document.
func extractPrimaryAPIKey(cfgBytes []byte) (string, bool, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(cfgBytes, &top); err != nil {
		return "", false, err
	}
	raw, ok := top["primaryApiKey"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return "", false, nil
	}
	var key string
	if err := json.Unmarshal(raw, &key); err != nil {
		return "", true, err
	}
	return strings.TrimSpace(key), true, nil
}

// isEmptyJSONObject reports whether docBytes encodes an empty JSON object "{}".
func isEmptyJSONObject(docBytes []byte) bool {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(docBytes, &top); err != nil {
		return false
	}
	return len(top) == 0
}

// mergeCredentialsPayload replaces ONLY the "claudeAiOauth" key inside existingDoc,
// preserving "mcpOAuth" and all other top-level keys unconditionally.
func mergeCredentialsPayload(existingDoc []byte, newOAuth json.RawMessage) ([]byte, error) {
	top := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(existingDoc)) > 0 {
		if err := json.Unmarshal(existingDoc, &top); err != nil {
			return nil, fmt.Errorf("parse existing credentials document: %w", err)
		}
	}
	if len(bytes.TrimSpace(newOAuth)) == 0 || string(bytes.TrimSpace(newOAuth)) == "null" {
		delete(top, "claudeAiOauth")
	} else {
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, newOAuth); err != nil {
			return nil, fmt.Errorf("compact claudeAiOauth: %w", err)
		}
		top["claudeAiOauth"] = compacted.Bytes()
	}
	encoded, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode credentials document: %w", err)
	}
	return append(encoded, '\n'), nil
}

// parseGlobalConfigObject decodes existingDoc as a JSON object, returning an
// empty map when existingDoc is empty/whitespace and rejecting JSON null or
// non-object values so callers never panic on nil map writes.
func parseGlobalConfigObject(existingDoc []byte) (map[string]json.RawMessage, error) {
	top := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(existingDoc)) == 0 {
		return top, nil
	}
	if err := json.Unmarshal(existingDoc, &top); err != nil {
		return nil, fmt.Errorf("parse existing global config: %w", err)
	}
	if top == nil {
		return nil, fmt.Errorf("parse existing global config: expected JSON object, got null")
	}
	return top, nil
}

// setOAuthAccountInGlobalConfig updates or deletes top["oauthAccount"].
func setOAuthAccountInGlobalConfig(top map[string]json.RawMessage, newAccount json.RawMessage) error {
	trimmed := bytes.TrimSpace(newAccount)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		delete(top, "oauthAccount")
		return nil
	}
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, trimmed); err != nil {
		return fmt.Errorf("compact oauthAccount: %w", err)
	}
	top["oauthAccount"] = compacted.Bytes()
	return nil
}

// setPrimaryAPIKeyInGlobalConfig updates or deletes top["primaryApiKey"].
func setPrimaryAPIKeyInGlobalConfig(top map[string]json.RawMessage, primaryAPIKey string) error {
	key := strings.TrimSpace(primaryAPIKey)
	if key == "" {
		delete(top, "primaryApiKey")
		return nil
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		return fmt.Errorf("encode primaryApiKey: %w", err)
	}
	top["primaryApiKey"] = encoded
	return nil
}

// approvedAPIKeySuffix returns the last 20 characters of apiKey, matching
// Claude Code's normalizeApiKeyForConfig used in customApiKeyResponses.approved.
func approvedAPIKeySuffix(apiKey string) string {
	key := strings.TrimSpace(apiKey)
	if len(key) <= 20 {
		return key
	}
	return key[len(key)-20:]
}

// ensureCustomAPIKeyApprovedInGlobalConfig records approvedAPIKeySuffix(apiKey)
// in top["customApiKeyResponses"].approved while preserving all other fields.
func ensureCustomAPIKeyApprovedInGlobalConfig(top map[string]json.RawMessage, apiKey string) error {
	suffix := approvedAPIKeySuffix(apiKey)
	if suffix == "" {
		return nil
	}
	responses := make(map[string]any)
	if raw, ok := top["customApiKeyResponses"]; ok && len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		if err := json.Unmarshal(raw, &responses); err != nil || responses == nil {
			responses = make(map[string]any)
		}
	}
	var approved []string
	if rawList, ok := responses["approved"].([]any); ok {
		for _, item := range rawList {
			if s, ok := item.(string); ok {
				approved = append(approved, s)
			}
		}
	}
	if !slices.Contains(approved, suffix) {
		approved = append(approved, suffix)
	}
	responses["approved"] = approved
	if _, hasRejected := responses["rejected"]; !hasRejected {
		responses["rejected"] = []string{}
	}
	encoded, err := json.Marshal(responses)
	if err != nil {
		return fmt.Errorf("encode customApiKeyResponses: %w", err)
	}
	top["customApiKeyResponses"] = encoded
	return nil
}

// mergeGlobalConfigAuthPayload replaces ONLY "oauthAccount" and "primaryApiKey"
// inside existingDoc (and when approvedAPIKey != "", ensures its 20-char suffix
// is present in "customApiKeyResponses.approved"), preserving all other keys
// (projects, mcpServers, cachedFeatureFlags, tipsHistory, groveConfigCache,
// approvedAccountMoves, etc.).
func mergeGlobalConfigAuthPayload(existingDoc []byte, newAccount json.RawMessage, primaryAPIKey string) ([]byte, error) {
	return mergeGlobalConfigAuthPayloadWithApprovedAPIKey(existingDoc, newAccount, primaryAPIKey, primaryAPIKey)
}

func mergeGlobalConfigAuthPayloadWithApprovedAPIKey(existingDoc []byte, newAccount json.RawMessage, primaryAPIKey, approvedAPIKey string) ([]byte, error) {
	top, err := parseGlobalConfigObject(existingDoc)
	if err != nil {
		return nil, err
	}
	if err := setOAuthAccountInGlobalConfig(top, newAccount); err != nil {
		return nil, err
	}
	if err := setPrimaryAPIKeyInGlobalConfig(top, primaryAPIKey); err != nil {
		return nil, err
	}
	if strings.TrimSpace(approvedAPIKey) != "" {
		if err := ensureCustomAPIKeyApprovedInGlobalConfig(top, approvedAPIKey); err != nil {
			return nil, err
		}
	}
	encoded, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode global config: %w", err)
	}
	return append(encoded, '\n'), nil
}

// mergeGlobalConfigPayload replaces ONLY the "oauthAccount" key inside existingDoc,
// preserving all other keys (projects, mcpServers, cachedFeatureFlags, tipsHistory,
// groveConfigCache, etc.) unconditionally.
func mergeGlobalConfigPayload(existingDoc []byte, newAccount json.RawMessage) ([]byte, error) {
	return mergeGlobalConfigAuthPayload(existingDoc, newAccount, "")
}

// extractProfileFetchedAt reads the numeric profileFetchedAt field from raw
// oauthAccount JSON, returning 0 if missing or non-numeric.
func extractProfileFetchedAt(raw json.RawMessage) int64 {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return 0
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return 0
	}
	v, ok := m["profileFetchedAt"]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			return int64(f)
		}
	case float64:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

// bumpOAuthAccountProfileFetchedAt sets numeric profileFetchedAt to
// max(nowMs, prevLiveFetchedAt+1, targetFetchedAt+1) while preserving all other
// fields in targetRaw so Claude Code's sibling-login watcher always observes a
// fresh watch key (accountUuid|profileFetchedAt) on every real activation.
func bumpOAuthAccountProfileFetchedAt(targetRaw json.RawMessage, fallbackSnap *Snapshot, nowMs, prevLiveFetchedAt int64) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(targetRaw)
	targetFetchedAt := extractProfileFetchedAt(trimmed)
	nextTS := nowMs
	if prevLiveFetchedAt+1 > nextTS {
		nextTS = prevLiveFetchedAt + 1
	}
	if targetFetchedAt+1 > nextTS {
		nextTS = targetFetchedAt + 1
	}
	if nextTS <= 0 {
		nextTS = 1
	}

	m := make(map[string]any)
	if len(trimmed) > 0 && string(trimmed) != "null" {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("decode oauthAccount: %w", err)
		}
	} else if fallbackSnap == nil || (strings.TrimSpace(fallbackSnap.Subject) == "" && strings.TrimSpace(fallbackSnap.Email) == "" && strings.TrimSpace(fallbackSnap.OrgID) == "") {
		return targetRaw, nil
	}

	if fallbackSnap != nil {
		if _, ok := m["accountUuid"]; !ok && strings.TrimSpace(fallbackSnap.Subject) != "" {
			m["accountUuid"] = strings.TrimSpace(fallbackSnap.Subject)
		}
		if _, ok := m["emailAddress"]; !ok && strings.TrimSpace(fallbackSnap.Email) != "" {
			m["emailAddress"] = strings.TrimSpace(fallbackSnap.Email)
		}
		if _, ok := m["organizationUuid"]; !ok && strings.TrimSpace(fallbackSnap.OrgID) != "" {
			m["organizationUuid"] = strings.TrimSpace(fallbackSnap.OrgID)
		}
	}
	m["profileFetchedAt"] = nextTS

	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode oauthAccount: %w", err)
	}
	return encoded, nil
}

// oauthAccountsMatch reports whether live ~/.claude.json oauthAccount metadata
// agrees with targetSnap's identity fields (accountUuid, organizationUuid,
// emailAddress). Used to prevent the no-op fast path from skipping metadata
// repair when credentials match but ~/.claude.json drifted.
func oauthAccountsMatch(liveAcct OAuthAccount, liveRaw json.RawMessage, targetSnap *Snapshot) bool {
	if targetSnap == nil {
		return true
	}
	targetEmpty := len(bytes.TrimSpace(targetSnap.OAuthAccount)) == 0 || string(bytes.TrimSpace(targetSnap.OAuthAccount)) == "null"
	liveEmpty := len(bytes.TrimSpace(liveRaw)) == 0 || string(bytes.TrimSpace(liveRaw)) == "null"

	var wantSub, wantOrg, wantEmail string
	if !targetEmpty {
		targetAcct := targetSnap.ParseAccount()
		wantSub = strings.TrimSpace(targetAcct.AccountUUID)
		wantOrg = strings.TrimSpace(targetAcct.OrganizationUUID)
		wantEmail = strings.TrimSpace(targetAcct.EmailAddress)
	} else {
		wantSub = strings.TrimSpace(targetSnap.Subject)
		wantOrg = strings.TrimSpace(targetSnap.OrgID)
		wantEmail = strings.TrimSpace(targetSnap.Email)
	}

	if wantSub == "" && wantOrg == "" && wantEmail == "" {
		return true
	}
	if liveEmpty {
		return false
	}
	if wantSub != "" && strings.TrimSpace(liveAcct.AccountUUID) != wantSub {
		return false
	}
	if wantOrg != "" && strings.TrimSpace(liveAcct.OrganizationUUID) != wantOrg {
		return false
	}
	if wantEmail != "" && !strings.EqualFold(strings.TrimSpace(liveAcct.EmailAddress), wantEmail) {
		return false
	}
	return true
}

// object while preserving any unknown fields Claude Code may store there.
func patchOAuthJSON(existing json.RawMessage, update func(m map[string]any)) (json.RawMessage, error) {
	m := make(map[string]any)
	if len(bytes.TrimSpace(existing)) > 0 {
		if err := json.Unmarshal(existing, &m); err != nil {
			return nil, fmt.Errorf("decode claudeAiOauth map: %w", err)
		}
	}
	update(m)
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode claudeAiOauth map: %w", err)
	}
	return raw, nil
}

func collectOAuthSecrets(creds ...OAuthCredential) []string {
	secrets := make([]string, 0, len(creds)*2)
	for _, c := range creds {
		if s := strings.TrimSpace(c.AccessToken); s != "" {
			secrets = append(secrets, s)
		}
		if s := strings.TrimSpace(c.RefreshToken); s != "" {
			secrets = append(secrets, s)
		}
	}
	return secrets
}

func collectSnapshotSecrets(snap *Snapshot) []string {
	if snap == nil {
		return nil
	}
	var secrets []string
	if key := strings.TrimSpace(snap.PrimaryAPIKey); key != "" {
		secrets = append(secrets, key)
	}
	if oauth, err := snap.ParseOAuth(); err == nil {
		secrets = append(secrets, collectOAuthSecrets(oauth)...)
	}
	return secrets
}

func collectLiveSecrets(live *LiveCredentials) []string {
	if live == nil {
		return nil
	}
	secrets := collectOAuthSecrets(live.OAuth)
	for _, k := range []string{live.APIKey, live.RawAPIKeyConfig, string(live.RawAPIKeyKeychain)} {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			secrets = append(secrets, trimmed)
		}
	}
	return secrets
}

func redactSecretString(s string, secrets ...string) string {
	out := provider.RedactString(s, secrets...)
	return secretPatternRe.ReplaceAllString(out, "[REDACTED]")
}

func redactSecrets(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := redactSecretString(err.Error(), secrets...)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func readFileIfPresent(path string) ([]byte, bool, error) {
	data, err := store.ReadFileNoFollow(path, maxCredFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}
