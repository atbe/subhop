package agy

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/store"
)

const (
	AuthMethodConsumer = "consumer"
	AuthMethodGCP      = "gcp"
	PlanPayGo          = "paygo"

	KeyringBase64Prefix = "go-keyring-base64:"
	WinCredMaxBytes     = 2560
)

var (
	// ErrWinCredTooLarge is returned when even the compact token exceeds Windows CredMan's 2560B cap.
	ErrWinCredTooLarge = errors.New("credential exceeds Windows Credential Manager 2560-byte limit")
)

// OAuthToken mirrors the nested "token" object in antigravity-oauth-token.
type OAuthToken struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Expiry       string `json:"expiry,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
}

// TokenFile mirrors Antigravity's stored OAuth JSON document.
type TokenFile struct {
	Token            OAuthToken `json:"token"`
	AuthMethod       string     `json:"auth_method,omitempty"`
	Unified          bool       `json:"unified,omitempty"`
	IDToken          string     `json:"id_token,omitempty"`
	IDTokenEmail     string     `json:"id_token_email,omitempty"`
	ProjectID        string     `json:"project_id,omitempty"`
	Region           string     `json:"region,omitempty"`
	UserTier         string     `json:"user_tier,omitempty"`
	TierDisplayName  string     `json:"tier_display_name,omitempty"`
	WIFProvider      string     `json:"wif_provider,omitempty"`
	SavedWIFProvider string     `json:"saved_wif_provider,omitempty"`
	WriterID         string     `json:"writer_id,omitempty"`
}

// SnapshotEnvelope wraps TokenFile inside the subhop vault so stable SlotID
// and monotonic Generation survive refresh-token rotations without leaking extra
// fields into agy's live credential file.
type SnapshotEnvelope struct {
	SchemaVersion int       `json:"schema_version"`
	SlotID        string    `json:"slot_id"`
	Generation    int64     `json:"generation"`
	CapturedAt    time.Time `json:"captured_at"`
	Credential    TokenFile `json:"credential"`
}

// ParseTokenFile decodes raw bytes (plain JSON or go-keyring-base64 prefixed) into TokenFile.
func ParseTokenFile(raw []byte) (TokenFile, error) {
	cleaned := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(cleaned) == 0 {
		return TokenFile{}, errors.New("empty agy token payload")
	}
	if bytes.HasPrefix(cleaned, []byte(KeyringBase64Prefix)) {
		b64 := strings.TrimSpace(string(bytes.TrimPrefix(cleaned, []byte(KeyringBase64Prefix))))
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return TokenFile{}, fmt.Errorf("decode go-keyring-base64 token: %w", err)
		}
		cleaned = bytes.TrimSpace(decoded)
	}
	var tf TokenFile
	if err := json.Unmarshal(cleaned, &tf); err != nil {
		return TokenFile{}, fmt.Errorf("parse agy token JSON: %w", err)
	}
	if tf.AuthMethod == "" {
		tf.AuthMethod = AuthMethodConsumer
	}
	return tf, nil
}

// ParseSnapshot parses either a SnapshotEnvelope or a raw TokenFile snapshot.
func ParseSnapshot(raw []byte) (SnapshotEnvelope, error) {
	var env SnapshotEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.SchemaVersion > 0 && (env.Credential.Token.AccessToken != "" || env.Credential.Token.RefreshToken != "") {
		if env.Credential.AuthMethod == "" {
			env.Credential.AuthMethod = AuthMethodConsumer
		}
		return env, nil
	}
	tf, err := ParseTokenFile(raw)
	if err != nil {
		return SnapshotEnvelope{}, err
	}
	return SnapshotEnvelope{
		SchemaVersion: 1,
		SlotID:        DeriveSlotID(tf),
		Generation:    1,
		Credential:    tf,
	}, nil
}

// MarshalTokenFile serializes TokenFile in agy's canonical JSON shape.
func MarshalTokenFile(tf TokenFile) ([]byte, error) {
	if tf.AuthMethod == "" {
		tf.AuthMethod = AuthMethodConsumer
	}
	if tf.Token.TokenType == "" {
		tf.Token.TokenType = "Bearer"
	}
	if tf.IDTokenEmail == "" {
		if em := tf.Email(); em != "" {
			tf.IDTokenEmail = em
		}
	}
	return json.Marshal(tf)
}

// CompactForWinCred strips bulky id_token (retaining id_token_email) and verifies
// the serialized payload fits within Windows Credential Manager's 2560-byte cap.
func CompactForWinCred(tf TokenFile) ([]byte, error) {
	compact := tf
	if compact.IDTokenEmail == "" {
		compact.IDTokenEmail = tf.Email()
	}
	compact.IDToken = ""
	raw, err := MarshalTokenFile(compact)
	if err != nil {
		return nil, err
	}
	if len(raw) > WinCredMaxBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrWinCredTooLarge, len(raw), WinCredMaxBytes)
	}
	return raw, nil
}

// MatchesCompact compares the core fields preserved in compact WinCred storage so
// intentional id_token stripping never triggers false keyring/file drift alerts.
func MatchesCompact(a, b TokenFile) bool {
	return a.Token.AccessToken == b.Token.AccessToken &&
		a.Token.RefreshToken == b.Token.RefreshToken &&
		a.CanonicalAuthMethod() == b.CanonicalAuthMethod() &&
		a.Unified == b.Unified &&
		strings.EqualFold(a.Email(), b.Email()) &&
		strings.TrimSpace(a.ProjectID) == strings.TrimSpace(b.ProjectID) &&
		strings.TrimSpace(a.Region) == strings.TrimSpace(b.Region)
}

// DecodeJWTClaims extracts sub and email from an OIDC JWT payload without signature check.
func DecodeJWTClaims(idToken string) (sub, email string) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) < 2 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", ""
	}
	return strings.TrimSpace(claims.Sub), strings.ToLower(strings.TrimSpace(claims.Email))
}

// Subject returns the OIDC subject claim from id_token if available.
func (t TokenFile) Subject() string {
	sub, _ := DecodeJWTClaims(t.IDToken)
	return sub
}

// Email returns the normalized email from id_token_email or JWT claims.
func (t TokenFile) Email() string {
	if em := strings.ToLower(strings.TrimSpace(t.IDTokenEmail)); em != "" {
		return em
	}
	_, em := DecodeJWTClaims(t.IDToken)
	return em
}

// CanonicalAuthMethod returns "gcp" or "consumer".
func (t TokenFile) CanonicalAuthMethod() string {
	if strings.EqualFold(strings.TrimSpace(t.AuthMethod), AuthMethodGCP) {
		return AuthMethodGCP
	}
	return AuthMethodConsumer
}

// UsesUnifiedOAuthClient reports whether token refresh should use Antigravity's
// GCP/unified OAuth client (used by both GCP auth_method and agy v1.5.31+ unified sign-in).
func (t TokenFile) UsesUnifiedOAuthClient() bool {
	return t.Unified || t.CanonicalAuthMethod() == AuthMethodGCP
}

// IsWiped returns true when neither access_token nor refresh_token is populated.
func (t TokenFile) IsWiped() bool {
	return strings.TrimSpace(t.Token.AccessToken) == "" && strings.TrimSpace(t.Token.RefreshToken) == ""
}

// ExpiryTime parses RFC3339/RFC3339Nano token expiry.
func (t TokenFile) ExpiryTime() (time.Time, bool) {
	s := strings.TrimSpace(t.Token.Expiry)
	if s == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), true
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

// IsExpired reports whether the access token is expired (with 60s skew buffer).
func (t TokenFile) IsExpired(now time.Time) bool {
	exp, ok := t.ExpiryTime()
	if !ok {
		return false
	}
	return !now.Add(60 * time.Second).Before(exp)
}

// Fingerprint returns a mutable SHA-256 fingerprint of the refresh token (or access token).
func (t TokenFile) Fingerprint() string {
	if rt := strings.TrimSpace(t.Token.RefreshToken); rt != "" {
		return "sha256:" + store.SHA256Hex([]byte(rt))
	}
	if at := strings.TrimSpace(t.Token.AccessToken); at != "" {
		return "sha256-at:" + store.SHA256Hex([]byte(at))
	}
	return ""
}

// Secrets returns all sensitive token strings in this TokenFile for redaction.
func (t TokenFile) Secrets() []string {
	var out []string
	for _, s := range []string{t.Token.AccessToken, t.Token.RefreshToken, t.IDToken} {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// DeriveSlotID derives a stable slot ID decoupled from mutable refresh tokens.
// Uses Google JWT sub first, then normalized email, scoped by :gcp:<project_id>
// for GCP PayGo profiles. Falls back to a random stable ID when identity is absent.
func DeriveSlotID(tf TokenFile) string {
	base := tf.Subject()
	if base == "" {
		if em := tf.Email(); em != "" {
			base = "email:" + em
		}
	}
	if base == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		return "acct_" + hex.EncodeToString(b[:])
	}
	if tf.CanonicalAuthMethod() == AuthMethodGCP && strings.TrimSpace(tf.ProjectID) != "" {
		base += ":gcp:" + strings.TrimSpace(tf.ProjectID)
	}
	return "acct_" + store.SHA256Hex([]byte(base))[:10]
}
