package grok

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	currentSnapshotSchema = 1
	maxSpentAncestors     = 32

	AuthMethodSubscription = "subscription"
	AuthMethodAPIKey       = "apikey"

	DefaultCursorAPIOrigin = "https://api2.cursor.sh"
	DefaultXAIOIDCIssuer   = "https://auth.x.ai"
	cursorSessionScopeKey  = "cursor::session"
	cursorAPIKeyScopeKey   = "cursor::api_key"
	cursorXAIAPIKeyScope   = "cursor::xai_api_key"
)

// ParsedAuth is a structured metadata view extracted from a Grok auth.json map.
// Raw authoritative bytes remain in Snapshot.AuthJSON so all scopes and unknown
// fields are preserved intact across account switches.
type ParsedAuth struct {
	XAIKey          string
	XAIAccessToken  string
	XAIRefreshToken string
	XAIEmail        string
	XAIUserID       string
	XAIPrincipalID  string
	XAITeamID       string
	XAIFirstName    string
	OIDCIssuer      string
	OIDCClientID    string
	XAITier         string
	XAIExpiresAt    *time.Time

	HasCursorSession   bool
	CursorAccessToken  string
	CursorRefreshToken string
	CursorUserID       string
	CursorEmail        string
	CursorAPIOrigin    string
	CursorExpiresAt    *time.Time

	APIKey    string
	AuthMode  string
	Plan      string
	Email     string
	FirstName string
}

// IsAPIKeyMode reports whether this auth document represents API-key auth
// without interactive subscription/OIDC session tokens.
func (a ParsedAuth) IsAPIKeyMode() bool {
	if strings.TrimSpace(a.APIKey) == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(a.AuthMode), AuthMethodAPIKey) ||
		strings.EqualFold(strings.TrimSpace(a.AuthMode), "api_key") {
		return true
	}
	return strings.TrimSpace(a.XAIAccessToken) == "" &&
		strings.TrimSpace(a.XAIRefreshToken) == "" &&
		strings.TrimSpace(a.CursorAccessToken) == "" &&
		strings.TrimSpace(a.CursorRefreshToken) == ""
}

// IsWiped reports whether the auth document carries no usable tokens or API key.
func (a ParsedAuth) IsWiped() bool {
	return strings.TrimSpace(a.XAIAccessToken) == "" &&
		strings.TrimSpace(a.XAIRefreshToken) == "" &&
		strings.TrimSpace(a.CursorAccessToken) == "" &&
		strings.TrimSpace(a.CursorRefreshToken) == "" &&
		strings.TrimSpace(a.APIKey) == ""
}

// EffectiveAuthMethod returns "apikey" or "subscription".
func (a ParsedAuth) EffectiveAuthMethod() string {
	if a.IsAPIKeyMode() {
		return AuthMethodAPIKey
	}
	return AuthMethodSubscription
}

// EffectiveEmail returns the best available email address across xAI and Cursor scopes.
func (a ParsedAuth) EffectiveEmail() string {
	if s := strings.TrimSpace(a.XAIEmail); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.CursorEmail); s != "" {
		return s
	}
	return strings.TrimSpace(a.Email)
}

// EffectiveSubject returns the canonical stable user subject.
func (a ParsedAuth) EffectiveSubject() string {
	if s := strings.TrimSpace(a.XAIUserID); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.XAIPrincipalID); s != "" {
		return s
	}
	return strings.TrimSpace(a.CursorUserID)
}

// EffectiveOrgID returns the team ID if present.
func (a ParsedAuth) EffectiveOrgID() string {
	return strings.TrimSpace(a.XAITeamID)
}

// EffectivePlan returns the normalized plan label (e.g. "free", "pro", "api-key").
func (a ParsedAuth) EffectivePlan() string {
	if a.IsAPIKeyMode() {
		return "api-key"
	}
	return strings.ToLower(strings.TrimSpace(a.Plan))
}

// EffectiveAPIOrigin returns the Cursor/Grok API origin for usage & identity endpoints.
func (a ParsedAuth) EffectiveAPIOrigin() string {
	if s := strings.TrimRight(strings.TrimSpace(a.CursorAPIOrigin), "/"); s != "" {
		return s
	}
	return DefaultCursorAPIOrigin
}

// EffectiveOIDCIssuer returns the xAI OIDC issuer base URL.
func (a ParsedAuth) EffectiveOIDCIssuer() string {
	if s := strings.TrimRight(strings.TrimSpace(a.OIDCIssuer), "/"); s != "" {
		return s
	}
	return DefaultXAIOIDCIssuer
}

// Snapshot is the encrypted vault payload stored for each managed Grok account.
type Snapshot struct {
	SchemaVersion       int             `json:"schema_version"`
	AccountID           string          `json:"account_id"`
	Email               string          `json:"email,omitempty"`
	Subject             string          `json:"subject,omitempty"`
	TeamID              string          `json:"team_id,omitempty"`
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
		return ParsedAuth{}, errors.New("nil grok snapshot")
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

// LiveCredentials holds the inspected live Grok auth.json state.
type LiveCredentials struct {
	Found        bool
	Corrupt      bool
	Source       string // "file"
	FileExisted  bool
	RawFileBytes []byte
	RawAuthBytes []byte
	RawAuthHash  string
	Auth         ParsedAuth
	Fingerprint  string
}

// IsWiped reports whether the live credential has no usable OAuth/session tokens or API key.
func (l *LiveCredentials) IsWiped() bool {
	if l == nil || !l.Found || l.Corrupt {
		return false
	}
	return l.Auth.IsWiped()
}

// ParseAuthJSON parses a Grok ~/.grok/auth.json map, extracting both xAI OIDC
// and unified Cursor session scopes plus optional API-key entries.
func ParseAuthJSON(raw []byte) (ParsedAuth, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ParsedAuth{}, errors.New("empty grok auth document")
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return ParsedAuth{}, fmt.Errorf("parse grok auth json: %w", err)
	}
	if root == nil {
		return ParsedAuth{}, errors.New("grok auth json is not an object")
	}

	var out ParsedAuth
	out.AuthMode = jsonString(root, "auth_mode")
	out.Email = jsonString(root, "email")
	out.Plan = jsonString(root, "plan")
	if k := jsonString(root, "XAI_API_KEY"); k != "" {
		out.APIKey = k
	}
	if out.APIKey == "" {
		if k := jsonString(root, "xai_api_key"); k != "" {
			out.APIKey = k
		}
	}

	// Deterministic key order for reproducible parsing when multiple entries exist.
	keys := make([]string, 0, len(root))
	for k := range root {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	bestXAIScore := -1
	for _, scopeKey := range keys {
		entry, ok := root[scopeKey].(map[string]any)
		if !ok || entry == nil {
			continue
		}
		keyLow := strings.ToLower(strings.TrimSpace(scopeKey))
		issuer := strings.ToLower(jsonString(entry, "oidc_issuer"))
		mode := strings.ToLower(jsonString(entry, "auth_mode"))

		switch {
		case keyLow == cursorSessionScopeKey:
			out.HasCursorSession = true
			out.CursorAccessToken = jsonString(entry, "key")
			out.CursorRefreshToken = jsonString(entry, "refresh_token")
			out.CursorUserID = jsonString(entry, "user_id")
			out.CursorEmail = jsonString(entry, "email")
			out.CursorAPIOrigin = jsonString(entry, "api_origin")
			if exp := parseTimestamp(jsonString(entry, "expires_at")); exp != nil {
				out.CursorExpiresAt = exp
			}
			if out.CursorAccessToken != "" {
				if claims, err := decodeJWTPayload(out.CursorAccessToken); err == nil {
					if out.CursorUserID == "" {
						out.CursorUserID = jsonString(claims, "sub")
					}
					if out.CursorEmail == "" {
						out.CursorEmail = jsonString(claims, "email")
					}
					if out.CursorExpiresAt == nil {
						if expSec, ok := jsonInt64(claims, "exp"); ok && expSec > 0 {
							t := time.Unix(expSec, 0).UTC()
							out.CursorExpiresAt = &t
						}
					}
				}
			}

		case keyLow == cursorXAIAPIKeyScope || keyLow == cursorAPIKeyScopeKey || mode == "api_key" || mode == "apikey":
			if k := jsonString(entry, "key"); k != "" && out.APIKey == "" {
				out.APIKey = k
			}
			if e := jsonString(entry, "email"); e != "" && out.Email == "" {
				out.Email = e
			}

		case strings.Contains(keyLow, "x.ai") || strings.Contains(issuer, "x.ai"):
			tok := jsonString(entry, "key")
			rt := jsonString(entry, "refresh_token")
			score := 0
			switch {
			case tok != "" && rt != "":
				score = 3
			case rt != "":
				score = 2
			case tok != "":
				score = 1
			}
			if score <= bestXAIScore {
				continue
			}
			bestXAIScore = score
			out.XAIKey = scopeKey
			out.XAIAccessToken = tok
			out.XAIRefreshToken = rt
			out.XAIEmail = jsonString(entry, "email")
			out.XAIUserID = jsonString(entry, "user_id")
			out.XAIPrincipalID = jsonString(entry, "principal_id")
			out.XAITeamID = jsonString(entry, "team_id")
			out.XAIFirstName = jsonString(entry, "first_name")
			out.OIDCIssuer = jsonString(entry, "oidc_issuer")
			out.OIDCClientID = jsonString(entry, "oidc_client_id")
			out.XAITier = ""
			out.XAIExpiresAt = parseTimestamp(jsonString(entry, "expires_at"))
			if out.XAIAccessToken != "" {
				if claims, err := decodeJWTPayload(out.XAIAccessToken); err == nil {
					if out.XAIUserID == "" {
						out.XAIUserID = jsonString(claims, "sub")
					}
					if out.XAIPrincipalID == "" {
						out.XAIPrincipalID = jsonString(claims, "principal_id")
					}
					if out.XAIEmail == "" {
						out.XAIEmail = jsonString(claims, "email")
					}
					if out.XAITeamID == "" {
						out.XAITeamID = jsonString(claims, "team_id")
					}
					if out.OIDCClientID == "" {
						out.OIDCClientID = jsonString(claims, "client_id")
					}
					if out.OIDCIssuer == "" {
						out.OIDCIssuer = jsonString(claims, "iss")
					}
					if out.XAIExpiresAt == nil {
						if expSec, ok := jsonInt64(claims, "exp"); ok && expSec > 0 {
							t := time.Unix(expSec, 0).UTC()
							out.XAIExpiresAt = &t
						}
					}
					if tier, ok := jsonInt64(claims, "tier"); ok && tier >= 0 {
						out.XAITier = strconv.FormatInt(tier, 10)
					} else if tierStr := jsonString(claims, "tier"); tierStr != "" {
						out.XAITier = tierStr
					}
				}
			}
		}
	}

	if out.Email == "" {
		out.Email = out.EffectiveEmail()
	}
	if out.FirstName == "" {
		out.FirstName = out.XAIFirstName
	}

	return out, nil
}

// BuildAPIKeyAuthJSON constructs a clean Grok API-key auth document for vault storage.
func BuildAPIKeyAuthJSON(apiKey string, now time.Time) ([]byte, error) {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return nil, errors.New("grok API key is empty")
	}
	doc := map[string]any{
		"auth_mode": AuthMethodAPIKey,
		cursorXAIAPIKeyScope: map[string]any{
			"key":         key,
			"auth_mode":   "api_key",
			"create_time": now.UTC().Format(time.RFC3339Nano),
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode grok api-key auth: %w", err)
	}
	return append(raw, '\n'), nil
}

// ApplyRefreshedXAITokens updates the xAI OIDC scope inside rawAuthJSON while
// preserving cursor::session and all other keys/fields untouched.
func ApplyRefreshedXAITokens(rawAuthJSON []byte, xaiScopeKey, newAccess, newRefresh string, expiresIn int64, now time.Time) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(rawAuthJSON), &root); err != nil {
		return nil, fmt.Errorf("parse grok auth.json for refresh update: %w", err)
	}
	if root == nil {
		return nil, errors.New("grok auth.json is not a JSON object")
	}
	scopeKey := strings.TrimSpace(xaiScopeKey)
	if scopeKey == "" {
		for k := range root {
			if strings.Contains(strings.ToLower(k), "x.ai") {
				scopeKey = k
				break
			}
		}
	}
	if scopeKey == "" {
		return nil, errors.New("no xAI OIDC entry found in grok auth.json")
	}
	entry, ok := root[scopeKey].(map[string]any)
	if !ok || entry == nil {
		return nil, fmt.Errorf("grok auth.json entry %q is not an object", scopeKey)
	}
	if strings.TrimSpace(newAccess) != "" {
		entry["key"] = strings.TrimSpace(newAccess)
	}
	if strings.TrimSpace(newRefresh) != "" {
		entry["refresh_token"] = strings.TrimSpace(newRefresh)
	}
	if expiresIn > 0 {
		entry["expires_at"] = now.UTC().Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339Nano)
	} else if strings.TrimSpace(newAccess) != "" {
		if claims, err := decodeJWTPayload(newAccess); err == nil {
			if expSec, ok := jsonInt64(claims, "exp"); ok && expSec > 0 {
				entry["expires_at"] = time.Unix(expSec, 0).UTC().Format(time.RFC3339Nano)
			}
		}
	}
	root[scopeKey] = entry
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode updated grok auth.json: %w", err)
	}
	return append(encoded, '\n'), nil
}

// CredentialFingerprint computes a deterministic hash of the credential material
// so token rotations produce distinct fingerprints for lineage tracking.
func CredentialFingerprint(parsed ParsedAuth, raw []byte) string {
	var parts []string
	if parsed.IsAPIKeyMode() {
		parts = append(parts, "apikey:"+strings.TrimSpace(parsed.APIKey))
	} else {
		if rt := strings.TrimSpace(parsed.XAIRefreshToken); rt != "" {
			parts = append(parts, "xai_rt:"+rt)
		}
		if at := strings.TrimSpace(parsed.XAIAccessToken); at != "" {
			parts = append(parts, "xai_at:"+at)
		}
		if rt := strings.TrimSpace(parsed.CursorRefreshToken); rt != "" {
			parts = append(parts, "cur_rt:"+rt)
		}
		if at := strings.TrimSpace(parsed.CursorAccessToken); at != "" {
			parts = append(parts, "cur_at:"+at)
		}
	}
	if len(parts) == 0 {
		return store.SHA256Hex(bytes.TrimSpace(raw))
	}
	return store.SHA256Hex([]byte(strings.Join(parts, "|")))
}

// DeriveAccountID computes a deterministic, URL-safe account ID ("gk_<12hex>").
func DeriveAccountID(subject, orgID, email, fp string, isAPIKey bool) string {
	var seed string
	switch {
	case isAPIKey && fp != "":
		seed = "grok:apikey:" + fp
	case subject != "" && orgID != "":
		seed = "grok:sub:" + strings.TrimSpace(subject) + "|org:" + strings.TrimSpace(orgID)
	case subject != "":
		seed = "grok:sub:" + strings.TrimSpace(subject)
	case email != "":
		seed = "grok:email:" + strings.ToLower(strings.TrimSpace(email))
	default:
		seed = "grok:fp:" + fp
	}
	sum := store.SHA256Hex([]byte(seed))
	return "gk_" + sum[:12]
}

// CollectSecrets returns all raw secret strings contained in parsed for redaction.
func CollectSecrets(parsed ParsedAuth) []string {
	var out []string
	for _, s := range []string{
		parsed.XAIAccessToken,
		parsed.XAIRefreshToken,
		parsed.CursorAccessToken,
		parsed.CursorRefreshToken,
		parsed.APIKey,
	} {
		s = strings.TrimSpace(s)
		if len(s) >= 6 {
			out = append(out, s)
		}
	}
	return out
}

func redactSecrets(err error, secrets ...string) error {
	return provider.RedactError(err, secrets...)
}

// OutgoingClass classifies the currently live credentials relative to the
// outgoing account before a switch or reconciliation.
type OutgoingClass string

const (
	ClassAbsent        OutgoingClass = "absent"
	ClassOwnBytes      OutgoingClass = "own_bytes"
	ClassOwnRotated    OutgoingClass = "own_rotated"
	ClassStaleAncestor OutgoingClass = "stale_ancestor"
	ClassWiped         OutgoingClass = "wiped"
	ClassCorrupt       OutgoingClass = "corrupt"
	ClassForeign       OutgoingClass = "foreign"
	ClassUnverified    OutgoingClass = "unverified"
)

// OutgoingClassification describes the safety decision for live credentials.
type OutgoingClassification struct {
	Class  OutgoingClass
	Reason string
}

// SafeToCapture reports whether live bytes belong to the outgoing account and
// can be safely persisted into its vault snapshot.
func (c OutgoingClassification) SafeToCapture() bool {
	return c.Class == ClassOwnBytes || c.Class == ClassOwnRotated
}

// ClassifyOutgoing classifies live Grok credentials against outgoingRec/outgoingSnap.
func ClassifyOutgoing(
	live *LiveCredentials,
	outgoingRec *store.AccountRecord,
	outgoingSnap *Snapshot,
	allAccounts []store.AccountRecord,
) OutgoingClassification {
	if live == nil || !live.Found {
		return OutgoingClassification{Class: ClassAbsent, Reason: "no live credentials"}
	}
	if live.Corrupt {
		return OutgoingClassification{Class: ClassCorrupt, Reason: "live auth.json is corrupt"}
	}
	if live.IsWiped() {
		return OutgoingClassification{Class: ClassWiped, Reason: "live credentials are empty/wiped"}
	}
	if outgoingRec == nil || outgoingSnap == nil {
		return OutgoingClassification{Class: ClassForeign, Reason: "no matching outgoing vault account"}
	}

	outFP := outgoingSnap.Fingerprint()
	if live.Fingerprint != "" && outFP != "" && live.Fingerprint == outFP {
		return OutgoingClassification{Class: ClassOwnBytes, Reason: "exact fingerprint match"}
	}
	if outgoingSnap.IsSpentAncestor(live.Fingerprint) {
		return OutgoingClassification{Class: ClassStaleAncestor, Reason: "live matches known spent ancestor"}
	}

	outMethod := strings.TrimSpace(outgoingRec.AuthMethod)
	if outMethod == "" {
		outMethod = strings.TrimSpace(outgoingSnap.AuthMethod)
	}
	liveMethod := live.Auth.EffectiveAuthMethod()
	if outMethod != "" && liveMethod != "" && !strings.EqualFold(outMethod, liveMethod) {
		return OutgoingClassification{Class: ClassForeign, Reason: "different auth method (" + liveMethod + " vs " + outMethod + ")"}
	}
	if live.Auth.IsAPIKeyMode() || strings.EqualFold(outMethod, AuthMethodAPIKey) {
		return OutgoingClassification{Class: ClassForeign, Reason: "different API key"}
	}

	liveSub := live.Auth.EffectiveSubject()
	liveOrg := live.Auth.EffectiveOrgID()
	liveEmail := live.Auth.EffectiveEmail()

	// Ensure live does not unambiguously belong to a DIFFERENT managed account.
	for _, other := range allAccounts {
		if other.ID == outgoingRec.ID {
			continue
		}
		if live.Fingerprint != "" && other.Fingerprint == live.Fingerprint {
			return OutgoingClassification{Class: ClassForeign, Reason: "matches different managed account " + other.ID}
		}
		if liveSub != "" && other.Subject != "" && liveSub == other.Subject && strings.TrimSpace(other.OrgID) == liveOrg {
			return OutgoingClassification{Class: ClassForeign, Reason: "matches different managed account " + other.ID}
		}
	}

	// Compare stable identity fields (subject / team / email).
	outSub := strings.TrimSpace(outgoingRec.Subject)
	if outSub == "" {
		outSub = strings.TrimSpace(outgoingSnap.Subject)
	}
	outOrg := strings.TrimSpace(outgoingRec.OrgID)
	if outOrg == "" {
		outOrg = strings.TrimSpace(outgoingSnap.TeamID)
	}
	outEmail := strings.TrimSpace(outgoingRec.Email)
	if outEmail == "" {
		outEmail = strings.TrimSpace(outgoingSnap.Email)
	}

	if (liveOrg != "" || outOrg != "") && liveOrg != outOrg {
		return OutgoingClassification{Class: ClassForeign, Reason: "different team/org ID"}
	}
	if liveSub != "" && outSub != "" {
		if liveSub == outSub {
			return OutgoingClassification{Class: ClassOwnRotated, Reason: "same subject with rotated token"}
		}
		return OutgoingClassification{Class: ClassForeign, Reason: "different subject"}
	}
	if liveEmail != "" && outEmail != "" {
		if strings.EqualFold(liveEmail, outEmail) {
			return OutgoingClassification{Class: ClassOwnRotated, Reason: "same email with rotated token"}
		}
		return OutgoingClassification{Class: ClassForeign, Reason: "different email"}
	}
	return OutgoingClassification{Class: ClassUnverified, Reason: "cannot verify identity match"}
}

func decodeJWTPayload(tok string) (map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Fall back to standard padded decoding if needed.
		padded := parts[1]
		if m := len(padded) % 4; m != 0 {
			padded += strings.Repeat("=", 4-m)
		}
		raw, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return nil, err
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func parseTimestamp(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	return nil
}

func jsonString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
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
	if m == nil {
		return 0, false
	}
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
		iv, err := n.Int64()
		return iv, err == nil
	case string:
		iv, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return iv, err == nil
	default:
		return 0, false
	}
}
