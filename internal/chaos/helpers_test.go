package chaos

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/store"
)

type chaosClock struct {
	mu  sync.RWMutex
	cur time.Time
}

func newChaosClock(start time.Time) *chaosClock {
	return &chaosClock{cur: start.UTC()}
}

func (c *chaosClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur
}

func (c *chaosClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.cur = c.cur.Add(d)
	c.mu.Unlock()
}

type noopDesktopDetector struct{}

func (noopDesktopDetector) Detect(context.Context) agy.DesktopStatus {
	return agy.DesktopStatus{}
}

type claudeChaosEnv struct {
	home  string
	paths config.Paths
	cp    claude.ClaudePaths
	vault *store.Vault
	prov  *claude.Provider
	clock *chaosClock
}

func newClaudeChaosEnv(t *testing.T) *claudeChaosEnv {
	t.Helper()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	t.Setenv("SUBHOP_CLAUDE_HEADER_PROBE", "")

	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatalf("mkdir .claude: %v", err)
	}
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	clk := newChaosClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	prov := claude.New(paths, vault, settings)
	prov.SetClock(clk.Now)
	prov.SetKeychain(unavailableClaudeKeychain{})
	prov.SetClaudeBin(filepath.Join(root, "nonexistent-claude"))

	cp := claude.ResolveClaudePaths(home, func(k string) (string, bool) {
		switch k {
		case "CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR":
			return "", false
		default:
			return os.LookupEnv(k)
		}
	})
	return &claudeChaosEnv{
		home:  home,
		paths: paths,
		cp:    cp,
		vault: vault,
		prov:  prov,
		clock: clk,
	}
}

type unavailableClaudeKeychain struct{}

func (unavailableClaudeKeychain) Available() bool { return false }
func (unavailableClaudeKeychain) Read(context.Context, string, string) ([]byte, bool, error) {
	return nil, false, claude.ErrKeychainUnavailable
}
func (unavailableClaudeKeychain) Write(context.Context, string, string, []byte) error {
	return claude.ErrKeychainUnavailable
}
func (unavailableClaudeKeychain) Delete(context.Context, string, string) error {
	return claude.ErrKeychainUnavailable
}

func (e *claudeChaosEnv) writeLive(t *testing.T, oauth claude.OAuthCredential, acct claude.OAuthAccount, extraCreds, extraCfg map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.cp.CredentialsFile), 0o700); err != nil {
		t.Fatalf("mkdir creds dir: %v", err)
	}
	credDoc := map[string]any{
		"claudeAiOauth": oauth,
	}
	for k, v := range extraCreds {
		credDoc[k] = v
	}
	credRaw, err := json.MarshalIndent(credDoc, "", "  ")
	if err != nil {
		t.Fatalf("marshal live creds: %v", err)
	}
	if err := os.WriteFile(e.cp.CredentialsFile, credRaw, 0o600); err != nil {
		t.Fatalf("write live creds: %v", err)
	}

	cfgDoc := map[string]any{
		"oauthAccount": acct,
	}
	for k, v := range extraCfg {
		cfgDoc[k] = v
	}
	cfgRaw, err := json.MarshalIndent(cfgDoc, "", "  ")
	if err != nil {
		t.Fatalf("marshal live cfg: %v", err)
	}
	if err := os.WriteFile(e.cp.GlobalConfig, cfgRaw, 0o600); err != nil {
		t.Fatalf("write live cfg: %v", err)
	}
}

func (e *claudeChaosEnv) readLiveTokens(t *testing.T) (claude.OAuthCredential, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(e.cp.CredentialsFile)
	if err != nil {
		t.Fatalf("read live creds: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse live creds: %v", err)
	}
	var wrapped struct {
		OAuth claude.OAuthCredential `json:"claudeAiOauth"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		t.Fatalf("parse claudeAiOauth: %v", err)
	}
	return wrapped.OAuth, doc
}

func (e *claudeChaosEnv) readLiveGlobalConfig(t *testing.T) (claude.OAuthAccount, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(e.cp.GlobalConfig)
	if err != nil {
		t.Fatalf("read live global config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse live global config: %v", err)
	}
	var wrapped struct {
		Account claude.OAuthAccount `json:"oauthAccount"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		t.Fatalf("parse oauthAccount: %v", err)
	}
	return wrapped.Account, doc
}

func makeTestJWT(sub, email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, _ := json.Marshal(map[string]any{
		"sub":   sub,
		"email": email,
	})
	payload := base64.RawURLEncoding.EncodeToString(body)
	return hdr + "." + payload + ".sig"
}

func makeAgyTokenFile(sub, email, access, refresh string, exp time.Time) agy.TokenFile {
	return agy.TokenFile{
		Token: agy.OAuthToken{
			AccessToken:  access,
			TokenType:    "Bearer",
			RefreshToken: refresh,
			Expiry:       exp.UTC().Format(time.RFC3339),
		},
		AuthMethod:   agy.AuthMethodConsumer,
		IDToken:      makeTestJWT(sub, email),
		IDTokenEmail: email,
	}
}
