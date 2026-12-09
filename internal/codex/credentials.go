package codex

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	currentSnapshotSchema = 1
	maxSpentAncestors     = 32

	AuthMethodChatGPT = "chatgpt"
	AuthMethodAPIKey  = "apikey"
)

// ParsedAuth is a structured metadata view extracted from a Codex auth.json blob.
// The authoritative bytes always remain in raw AuthJSON so unknown fields are preserved.
type ParsedAuth struct {
	AuthMode         string
	OpenAIAPIKey     string
	AccessToken      string
	RefreshToken     string
	IDToken          string
	ChatGPTAccountID string
	ChatGPTUserID    string
	Subject          string
	Email            string
	Name             string
	Plan             string
	OrgName          string
	OAuthClientID    string
	LastRefresh      string
	AccessExpiresAt  *time.Time
	HasTokensObject  bool
}

// IsAPIKeyMode reports whether this auth document represents OpenAI API-key mode
// without ChatGPT OAuth session tokens.
func (a ParsedAuth) IsAPIKeyMode() bool {
	if strings.TrimSpace(a.OpenAIAPIKey) == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(a.AuthMode), AuthMethodAPIKey) {
		return true
	}
	return strings.TrimSpace(a.AccessToken) == "" && strings.TrimSpace(a.RefreshToken) == ""
}

// IsWiped reports whether the auth document carries neither OAuth tokens nor an API key.
func (a ParsedAuth) IsWiped() bool {
	return strings.TrimSpace(a.AccessToken) == "" &&
		strings.TrimSpace(a.RefreshToken) == "" &&
		strings.TrimSpace(a.OpenAIAPIKey) == ""
}

// EffectiveAuthMethod returns "apikey" or "chatgpt".
func (a ParsedAuth) EffectiveAuthMethod() string {
	if a.IsAPIKeyMode() {
		return AuthMethodAPIKey
	}
	return AuthMethodChatGPT
}

// EffectivePlan returns the normalized plan label (e.g. "plus", "pro", "team", "api-key").
func (a ParsedAuth) EffectivePlan() string {
	if a.IsAPIKeyMode() {
		return "api-key"
	}
	return strings.ToLower(strings.TrimSpace(a.Plan))
}

// EffectiveSubject returns the canonical stable user subject (ChatGPT user ID or JWT sub).
func (a ParsedAuth) EffectiveSubject() string {
	if s := strings.TrimSpace(a.ChatGPTUserID); s != "" {
		return s
	}
	return strings.TrimSpace(a.Subject)
}

// Snapshot is the encrypted vault payload stored for each managed Codex account.
type Snapshot struct {
	SchemaVersion       int             `json:"schema_version"`
	AccountID           string          `json:"account_id"`
	Email               string          `json:"email,omitempty"`
	Subject             string          `json:"subject,omitempty"`
	ChatGPTAccountID    string          `json:"chatgpt_account_id,omitempty"`
	OrgName             string          `json:"org_name,omitempty"`
	Plan                string          `json:"plan,omitempty"`
	AuthMethod          string          `json:"auth_method,omitempty"`
	Generation          int64           `json:"generation"`
	LineageHashes       []string        `json:"lineage_hashes,omitempty"`
	SpentAncestorHashes []string        `json:"spent_ancestor_hashes,omitempty"`
	AuthJSON            json.RawMessage `json:"auth_json"`
	CapturedAt          time.Time       `json:"captured_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// ParseAuth extracts structured metadata and JWT claims from the snapshot's AuthJSON.
func (s *Snapshot) ParseAuth() (ParsedAuth, error) {
	if s == nil {
		return ParsedAuth{}, errors.New("nil codex snapshot")
	}
	return ParseAuthJSON(s.AuthJSON)
}

// Fingerprint computes the deterministic credential fingerprint for this snapshot.
func (s *Snapshot) Fingerprint() string {
	if s == nil {
		return ""
	}
	parsed, err := s.ParseAuth()
	if err != nil {
		return store.SHA256Hex(s.AuthJSON)
	}
	return CredentialFingerprint(parsed, s.AuthJSON)
}

// RecordSpentAncestor records a superseded credential fingerprint so stale
// tokens can never overwrite a newer vault successor.
func (s *Snapshot) RecordSpentAncestor(fp string) {
	fp = strings.TrimSpace(fp)
	if s == nil || fp == "" {
		return
	}
	for _, existing := range s.SpentAncestorHashes {
		if existing == fp {
			return
		}
	}
	s.SpentAncestorHashes = append(s.SpentAncestorHashes, fp)
	if len(s.SpentAncestorHashes) > maxSpentAncestors {
		s.SpentAncestorHashes = s.SpentAncestorHashes[len(s.SpentAncestorHashes)-maxSpentAncestors:]
	}
	for _, existing := range s.LineageHashes {
		if existing == fp {
			return
		}
	}
	s.LineageHashes = append(s.LineageHashes, fp)
	if len(s.LineageHashes) > maxSpentAncestors {
		s.LineageHashes = s.LineageHashes[len(s.LineageHashes)-maxSpentAncestors:]
	}
}

// IsSpentAncestor reports whether fp is a known superseded ancestor of this snapshot.
func (s *Snapshot) IsSpentAncestor(fp string) bool {
	fp = strings.TrimSpace(fp)
	if s == nil || fp == "" {
		return false
	}
	for _, h := range s.SpentAncestorHashes {
		if h == fp {
			return true
		}
	}
	return false
}

// LiveCredentials holds the inspected live Codex auth.json and optional OS keyring state.
type LiveCredentials struct {
	Found            bool
	Corrupt          bool
	Source           string // "file" | "keyring" | "both"
	FileExisted      bool
	KeyringExisted   bool
	KeyringFileDrift bool
	RawFileBytes     []byte
	RawKeyringBytes  []byte
	RawAuthBytes     []byte
	RawAuthHash      string
	Auth             ParsedAuth
	Fingerprint      string
}

// IsWiped reports whether the live credential has no usable OAuth tokens or API key.
func (l *LiveCredentials) IsWiped() bool {
	if l == nil || !l.Found || l.Corrupt {
		return false
	}
	return l.Auth.IsWiped()
}

// ParseAuthJSON parses a Codex auth.json payload, extracting both explicit JSON
// fields and OpenAI JWT claims (id_token and access_token) while tolerating
// unknown fields and schema evolution.
func ParseAuthJSON(raw []byte) (ParsedAuth, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ParsedAuth{}, errors.New("empty codex auth document")
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return ParsedAuth{}, fmt.Errorf("parse codex auth json: %w", err)
	}
	if root == nil {
		return ParsedAuth{}, errors.New("codex auth json is not an object")
	}

	var out ParsedAuth
	out.AuthMode = jsonString(root, "auth_mode")
	out.OpenAIAPIKey = jsonString(root, "OPENAI_API_KEY")
	out.LastRefresh = jsonString(root, "last_refresh")
	out.Email = jsonString(root, "email")
	out.Name = jsonString(root, "account_name")
	out.Plan = jsonString(root, "plan")
	out.ChatGPTAccountID = jsonString(root, "chatgpt_account_id")
	out.ChatGPTUserID = jsonString(root, "chatgpt_user_id")

	if tokObj, ok := root["tokens"].(map[string]any); ok && tokObj != nil {
		out.HasTokensObject = true
		out.AccessToken = jsonString(tokObj, "access_token")
		out.RefreshToken = jsonString(tokObj, "refresh_token")
		out.IDToken = jsonString(tokObj, "id_token")
		if acctID := jsonString(tokObj, "account_id"); acctID != "" {
			out.ChatGPTAccountID = acctID
		}
		if provObj, ok := tokObj["oauth_provenance"].(map[string]any); ok && provObj != nil {
			out.OAuthClientID = jsonString(provObj, "client_id")
		}
	} else {
		// Flat legacy schema fallback.
		out.AccessToken = jsonString(root, "access_token")
		out.RefreshToken = jsonString(root, "refresh_token")
		out.IDToken = jsonString(root, "id_token")
		if out.ChatGPTAccountID == "" {
			out.ChatGPTAccountID = jsonString(root, "account_id")
		}
	}

	// Enrich from id_token JWT claims first (authoritative for email/account/plan).
	if out.IDToken != "" {
		if claims, err := decodeJWTPayload(out.IDToken); err == nil {
			applyJWTClaims(&out, claims, false)
		}
	}
	// Enrich missing fields and extract access token exp from access_token JWT.
	if out.AccessToken != "" {
		if claims, err := decodeJWTPayload(out.AccessToken); err == nil {
			applyJWTClaims(&out, claims, true)
		}
	}

	return out, nil
}

func applyJWTClaims(out *ParsedAuth, claims map[string]any, isAccessToken bool) {
	if claims == nil {
		return
	}
	if out.Email == "" {
		out.Email = jsonString(claims, "email")
	}
	if out.Name == "" {
		out.Name = jsonString(claims, "name")
	}
	if out.Subject == "" {
		out.Subject = jsonString(claims, "sub")
	}
	if isAccessToken {
		if exp, ok := jsonInt64(claims, "exp"); ok && exp > 0 {
			t := time.Unix(exp, 0).UTC()
			out.AccessExpiresAt = &t
		}
		if out.OAuthClientID == "" {
			out.OAuthClientID = jsonString(claims, "client_id")
		}
	}

	if prof, ok := claims["https://api.openai.com/profile"].(map[string]any); ok && prof != nil {
		if out.Email == "" {
			out.Email = jsonString(prof, "email")
		}
		if out.Name == "" {
			out.Name = jsonString(prof, "name")
		}
	}

	if authObj, ok := claims["https://api.openai.com/auth"].(map[string]any); ok && authObj != nil {
		if out.ChatGPTAccountID == "" {
			out.ChatGPTAccountID = jsonString(authObj, "chatgpt_account_id")
		}
		if out.ChatGPTUserID == "" {
			out.ChatGPTUserID = jsonString(authObj, "chatgpt_user_id")
			if out.ChatGPTUserID == "" {
				out.ChatGPTUserID = jsonString(authObj, "user_id")
			}
		}
		if out.Plan == "" {
			out.Plan = jsonString(authObj, "chatgpt_plan_type")
		}
		if out.OrgName == "" {
			if orgs, ok := authObj["organizations"].([]any); ok {
				for _, item := range orgs {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					title := jsonString(m, "title")
					if title == "" {
						continue
					}
					if isDef, _ := m["is_default"].(bool); isDef {
						out.OrgName = title
						break
					}
					if out.OrgName == "" {
						out.OrgName = title
					}
				}
			}
		}
	}
}

func decodeJWTPayload(token string) (map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 || parts[1] == "" {
		return nil, errors.New("not a JWT")
	}
	payload := strings.TrimRight(parts[1], "=")
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func jsonString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func jsonInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

// CredentialFingerprint returns a non-secret SHA-256 fingerprint for a Codex auth blob.
// Never returns raw token or API key bytes.
func CredentialFingerprint(doc ParsedAuth, raw []byte) string {
	if rt := strings.TrimSpace(doc.RefreshToken); rt != "" {
		return store.SHA256Hex([]byte("codex-rt:" + rt))
	}
	if at := strings.TrimSpace(doc.AccessToken); at != "" {
		return store.SHA256Hex([]byte("codex-at:" + at))
	}
	if key := strings.TrimSpace(doc.OpenAIAPIKey); key != "" {
		return store.SHA256Hex([]byte("codex-key:" + key))
	}
	return store.SHA256Hex(bytes.TrimSpace(raw))
}

// CollectSecrets returns all raw secret values contained in doc for redaction.
func CollectSecrets(doc ParsedAuth) []string {
	var out []string
	for _, s := range []string{doc.AccessToken, doc.RefreshToken, doc.IDToken, doc.OpenAIAPIKey} {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func redactSecrets(err error, secrets ...string) error {
	return provider.RedactError(err, secrets...)
}

var nonSlugRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// DeriveAccountID derives a deterministic, filesystem-safe account ID from identity fields.
func DeriveAccountID(subject, chatgptAccountID, email, fingerprint string, isAPIKey bool) string {
	if isAPIKey {
		h := fingerprint
		if len(h) < 12 {
			h = store.SHA256Hex([]byte("apikey:" + fingerprint))
		}
		return "codex-apikey-" + h[:8]
	}
	seed := strings.ToLower(strings.TrimSpace(chatgptAccountID)) + "|" +
		strings.ToLower(strings.TrimSpace(subject)) + "|" +
		strings.ToLower(strings.TrimSpace(email))
	if seed == "||" {
		seed = fingerprint
	}
	hash := store.SHA256Hex([]byte(seed))

	prefix := "codex"
	if local, _, ok := strings.Cut(strings.TrimSpace(email), "@"); ok && local != "" {
		slug := strings.Trim(nonSlugRe.ReplaceAllString(strings.ToLower(local), "-"), "-_")
		if len(slug) > 24 {
			slug = slug[:24]
		}
		if slug != "" {
			prefix = slug
		}
	}
	return fmt.Sprintf("%s-%s", prefix, hash[:8])
}

// authOwnedTopKeys are top-level auth.json keys owned by the active credential mode.
// Unknown non-auth keys on disk are preserved across switches; auth-owned keys are
// always replaced from the target snapshot so OAuth tokens and API keys never mix.
var authOwnedTopKeys = map[string]bool{
	"auth_mode":      true,
	"OPENAI_API_KEY": true,
	"tokens":         true,
	"last_refresh":   true,
	"access_token":   true,
	"refresh_token":  true,
	"id_token":       true,
	"account_id":     true,
}

// MergeAuthPayload merges targetAuthJSON with any unknown non-auth top-level keys
// from existingLiveBytes, while ensuring auth-owned keys (auth_mode, OPENAI_API_KEY,
// tokens, last_refresh) come strictly from targetAuthJSON so OAuth and API-key modes
// never contaminate each other.
func MergeAuthPayload(existingLiveBytes, targetAuthJSON []byte) ([]byte, error) {
	var targetMap map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(targetAuthJSON), &targetMap); err != nil || targetMap == nil {
		return nil, fmt.Errorf("decode target codex auth json: %w", err)
	}

	out := make(map[string]json.RawMessage, len(targetMap)+2)
	if len(bytes.TrimSpace(existingLiveBytes)) > 0 {
		var existingMap map[string]json.RawMessage
		if err := json.Unmarshal(existingLiveBytes, &existingMap); err == nil && existingMap != nil {
			for k, v := range existingMap {
				if authOwnedTopKeys[k] {
					continue
				}
				out[k] = v
			}
		}
	}
	for k, v := range targetMap {
		out[k] = v
	}

	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode merged codex auth json: %w", err)
	}
	return append(encoded, '\n'), nil
}

// ApplyRefreshedTokens merges refreshed OAuth tokens into an existing auth.json blob,
// preserving all unknown fields at both top-level and inside `tokens`.
func ApplyRefreshedTokens(rawAuthJSON []byte, accessToken, refreshToken, idToken string, now time.Time) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(rawAuthJSON), &root); err != nil || root == nil {
		return nil, fmt.Errorf("decode codex auth json for refresh: %w", err)
	}
	if tokObj, ok := root["tokens"].(map[string]any); ok && tokObj != nil {
		tokObj["access_token"] = accessToken
		if strings.TrimSpace(refreshToken) != "" {
			tokObj["refresh_token"] = refreshToken
		}
		if strings.TrimSpace(idToken) != "" {
			tokObj["id_token"] = idToken
		}
		root["tokens"] = tokObj
	} else {
		root["access_token"] = accessToken
		if strings.TrimSpace(refreshToken) != "" {
			root["refresh_token"] = refreshToken
		}
		if strings.TrimSpace(idToken) != "" {
			root["id_token"] = idToken
		}
	}
	root["last_refresh"] = now.UTC().Format(time.RFC3339Nano)

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode refreshed codex auth json: %w", err)
	}
	return append(encoded, '\n'), nil
}

// OutgoingClass classifies live credentials before switching away from an outgoing slot.
type OutgoingClass string

const (
	ClassEmpty         OutgoingClass = "empty"
	ClassWiped         OutgoingClass = "wiped"
	ClassCorrupt       OutgoingClass = "corrupt"
	ClassOwnBytes      OutgoingClass = "own_bytes"
	ClassOwnRotated    OutgoingClass = "own_rotated"
	ClassStaleAncestor OutgoingClass = "stale_ancestor"
	ClassForeign       OutgoingClass = "foreign"
	ClassUnverified    OutgoingClass = "unverified"
)

// OutgoingClassification carries the classification and human-readable reason.
type OutgoingClassification struct {
	Class  OutgoingClass
	Reason string
}

// SafeToCapture reports whether live credentials are proven to belong to the
// outgoing account and safe to persist back into its vault snapshot.
func (c OutgoingClassification) SafeToCapture() bool {
	return c.Class == ClassOwnBytes || c.Class == ClassOwnRotated
}

// ClassifyOutgoing classifies live Codex credentials relative to the expected outgoing
// account record and snapshot, preventing wiped, corrupt, spent-ancestor, or foreign
// credentials from overwriting a healthy vault snapshot.
func ClassifyOutgoing(live *LiveCredentials, outgoing *store.AccountRecord, outgoingSnap *Snapshot, allAccounts []store.AccountRecord) OutgoingClassification {
	if live == nil || !live.Found {
		return OutgoingClassification{Class: ClassEmpty, Reason: "no live credentials present"}
	}
	if live.Corrupt {
		return OutgoingClassification{Class: ClassCorrupt, Reason: "live auth.json is corrupt"}
	}
	if live.IsWiped() {
		return OutgoingClassification{Class: ClassWiped, Reason: "live auth.json has empty tokens"}
	}
	if outgoing == nil {
		return OutgoingClassification{Class: ClassForeign, Reason: "no managed outgoing account"}
	}
	if outgoingSnap != nil && outgoingSnap.IsSpentAncestor(live.Fingerprint) {
		return OutgoingClassification{Class: ClassStaleAncestor, Reason: "live token matches a known spent ancestor"}
	}
	if live.Fingerprint != "" && (live.Fingerprint == outgoing.Fingerprint || (outgoingSnap != nil && live.Fingerprint == outgoingSnap.Fingerprint())) {
		return OutgoingClassification{Class: ClassOwnBytes, Reason: "live credentials match outgoing snapshot"}
	}

	// Check if live credentials clearly belong to a different saved account.
	for _, other := range allAccounts {
		if other.ID == outgoing.ID {
			continue
		}
		if live.Fingerprint != "" && other.Fingerprint == live.Fingerprint {
			return OutgoingClassification{Class: ClassForeign, Reason: "live credentials match another saved account"}
		}
		if live.Auth.ChatGPTAccountID != "" && other.OrgID != "" && live.Auth.ChatGPTAccountID == other.OrgID &&
			(live.Auth.EffectiveSubject() == "" || other.Subject == "" || live.Auth.EffectiveSubject() == other.Subject) {
			return OutgoingClassification{Class: ClassForeign, Reason: "live account ID matches another saved account"}
		}
	}

	// Verify ownership by stable ChatGPT account ID / subject / email.
	liveAcctID := strings.TrimSpace(live.Auth.ChatGPTAccountID)
	liveSub := live.Auth.EffectiveSubject()
	liveEmail := strings.TrimSpace(live.Auth.Email)

	expectedAcctID := strings.TrimSpace(outgoing.OrgID)
	if expectedAcctID == "" && outgoingSnap != nil {
		expectedAcctID = strings.TrimSpace(outgoingSnap.ChatGPTAccountID)
	}
	expectedSub := strings.TrimSpace(outgoing.Subject)
	if expectedSub == "" && outgoingSnap != nil {
		expectedSub = strings.TrimSpace(outgoingSnap.Subject)
	}
	expectedEmail := strings.TrimSpace(outgoing.Email)
	if expectedEmail == "" && outgoingSnap != nil {
		expectedEmail = strings.TrimSpace(outgoingSnap.Email)
	}

	// Reject explicit identity conflict.
	if liveAcctID != "" && expectedAcctID != "" && liveAcctID != expectedAcctID {
		return OutgoingClassification{Class: ClassForeign, Reason: "live chatgpt_account_id disagrees with outgoing account"}
	}
	if liveSub != "" && expectedSub != "" && liveSub != expectedSub {
		return OutgoingClassification{Class: ClassForeign, Reason: "live subject disagrees with outgoing account"}
	}
	if liveEmail != "" && expectedEmail != "" && !strings.EqualFold(liveEmail, expectedEmail) {
		return OutgoingClassification{Class: ClassForeign, Reason: "live email disagrees with outgoing account"}
	}

	// Positive proof of rotated token for the outgoing account.
	if (liveAcctID != "" && expectedAcctID != "" && liveAcctID == expectedAcctID) ||
		(liveSub != "" && expectedSub != "" && liveSub == expectedSub) ||
		(liveEmail != "" && expectedEmail != "" && strings.EqualFold(liveEmail, expectedEmail)) {
		return OutgoingClassification{Class: ClassOwnRotated, Reason: "live credentials carry rotated tokens for outgoing account"}
	}

	return OutgoingClassification{Class: ClassUnverified, Reason: "could not verify ownership of live credentials"}
}
