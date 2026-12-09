package agy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

type mockKeyring struct {
	available   bool
	compact     bool
	val         []byte
	failSet     bool
	corruptRead bool
}

func (m *mockKeyring) Available() bool { return m.available }
func (m *mockKeyring) IsCompact() bool { return m.compact }
func (m *mockKeyring) Get(_ context.Context) ([]byte, error) {
	if !m.available {
		return nil, ErrKeyringUnavailable
	}
	if len(m.val) == 0 {
		return nil, ErrKeyringNotFound
	}
	if m.corruptRead {
		return []byte(`{"token":{"access_token":"wrong","refresh_token":"wrong"},"auth_method":"consumer","id_token_email":"wrong@example.com"}`), nil
	}
	out := make([]byte, len(m.val))
	copy(out, m.val)
	return out, nil
}
func (m *mockKeyring) Set(_ context.Context, payload []byte) error {
	if !m.available {
		return ErrKeyringUnavailable
	}
	if m.failSet {
		return errors.New("injected keyring write failure")
	}
	if m.compact && len(payload) > WinCredMaxBytes {
		return ErrWinCredTooLarge
	}
	m.val = append([]byte(nil), payload...)
	return nil
}
func (m *mockKeyring) Delete(_ context.Context) error {
	m.val = nil
	return nil
}

type fakeDesktop struct{ st DesktopStatus }

func (f fakeDesktop) Detect(_ context.Context) DesktopStatus { return f.st }

func makeJWT(sub, email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, _ := json.Marshal(map[string]string{"sub": sub, "email": email})
	return hdr + "." + base64.RawURLEncoding.EncodeToString(body) + ".sig"
}

func newTestProvider(t *testing.T, kr Keyring) (*Provider, string) {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "subhop")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUBHOP_AGY_TOKEN_FILE", "")
	t.Setenv("SUBHOP_AGY_STORAGE", "")
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	p := New(paths, vault, settings)
	p.keyring = kr
	p.desktop = fakeDesktop{}
	p.agyBin = ""
	return p, home
}

func TestAdoptAndSwitchConsumerToGCPPreservingSettingsAndInstallIDs(t *testing.T) {
	kr := &mockKeyring{available: true}
	p, home := newTestProvider(t, kr)
	ctx := context.Background()

	// Seed generic gemini-cli files that MUST NEVER be touched.
	genericCred := filepath.Join(home, ".gemini", "oauth_creds.json")
	if err := os.WriteFile(genericCred, []byte("generic-untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed settings.json with unrelated trustedWorkspaces.
	if err := os.WriteFile(p.agyPaths.SettingsFile, []byte(`{"trustedWorkspaces":["/repo/a"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed initial installation_id.
	origInstallID := "11111111-2222-4333-8444-555555555555"
	if err := os.WriteFile(p.agyPaths.InstallIDFile, []byte(origInstallID), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Adopt live consumer account.
	consumerTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.consumer-access", RefreshToken: "1//consumer-refresh", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-user-1", "alice@example.com"),
		IDTokenEmail: "alice@example.com",
	}
	rawConsumer, _ := MarshalTokenFile(consumerTF)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, rawConsumer, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := kr.Set(ctx, rawConsumer); err != nil {
		t.Fatal(err)
	}

	recA, err := p.CaptureLive(ctx, "personal")
	if err != nil {
		t.Fatalf("CaptureLive consumer: %v", err)
	}
	if recA.Email != "alice@example.com" || recA.AuthMethod != AuthMethodConsumer {
		t.Fatalf("unexpected consumer record: %+v", recA)
	}

	// 2. Capture GCP PayGo profile for the SAME Google subject (must get distinct slot ID!).
	gcpTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.gcp-access", RefreshToken: "1//gcp-refresh", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodGCP,
		IDToken:      makeJWT("sub-user-1", "alice@example.com"),
		IDTokenEmail: "alice@example.com",
		ProjectID:    "my-paygo-proj",
		Region:       "us",
	}
	rawGCP, _ := MarshalTokenFile(gcpTF)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, rawGCP, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := kr.Set(ctx, rawGCP); err != nil {
		t.Fatal(err)
	}

	recB, err := p.CaptureLive(ctx, "work-gcp")
	if err != nil {
		t.Fatalf("CaptureLive gcp: %v", err)
	}
	if recB.ID == recA.ID {
		t.Fatalf("GCP PayGo profile collided with consumer slot ID %s", recA.ID)
	}

	// Verify distinct installation IDs were assigned (A claimed original, B minted a new one).
	iidA, _ := p.vault.ReadSidecar("agy", recA.ID, installIDSidecar)
	iidB, _ := p.vault.ReadSidecar("agy", recB.ID, installIDSidecar)
	if string(iidA) != origInstallID || string(iidB) == "" || string(iidB) == origInstallID {
		t.Fatalf("installation IDs not isolated: A=%q B=%q", iidA, iidB)
	}

	// 3. Switch from B (gcp) -> A (consumer): verify settings.json drops gcp while keeping trustedWorkspaces.
	if err := SyncSettingsJSON(p.agyPaths.SettingsFile, AuthMethodGCP, "my-paygo-proj", "us"); err != nil {
		t.Fatal(err)
	}
	res, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !res.Switched || res.ToID != recA.ID {
		t.Fatalf("Switch B->A failed: res=%+v err=%v", res, err)
	}
	settingsRaw, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if strings.Contains(string(settingsRaw), `"gcp"`) || !strings.Contains(string(settingsRaw), "/repo/a") {
		t.Fatalf("settings.json consumer sync mismatch: %s", settingsRaw)
	}
	liveIID, _ := ReadInstallID(p.agyPaths.InstallIDFile)
	if liveIID != origInstallID {
		t.Fatalf("live installation_id = %q, want %q", liveIID, origInstallID)
	}

	// 4. Switch A -> B (gcp): verify gcp block written and trustedWorkspaces preserved.
	res2, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || !res2.Switched {
		t.Fatalf("Switch A->B failed: res=%+v err=%v", res2, err)
	}
	settingsRaw2, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if !strings.Contains(string(settingsRaw2), "my-paygo-proj") || !strings.Contains(string(settingsRaw2), "/repo/a") {
		t.Fatalf("settings.json gcp sync mismatch: %s", settingsRaw2)
	}

	// 5. Idempotent switch B -> B returns Switched=false, err=nil.
	resNoop, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || resNoop.Switched {
		t.Fatalf("expected benign no-op on already active account: res=%+v err=%v", resNoop, err)
	}

	// 6. Generic gemini-cli file untouched byte-for-byte.
	genAfter, _ := os.ReadFile(genericCred)
	if string(genAfter) != "generic-untouched" {
		t.Fatalf("generic gemini-cli file was mutated: %q", genAfter)
	}
}

func TestWinCred2560BTrippingAndReadbackRollback(t *testing.T) {
	kr := &mockKeyring{available: true, compact: true}
	p, _ := newTestProvider(t, kr)
	ctx := context.Background()

	bigIDToken := makeJWT("sub-win", "win@example.com") + strings.Repeat("A", 3000)
	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.win-a", RefreshToken: "1//win-a", TokenType: "Bearer"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      bigIDToken,
		IDTokenEmail: "win@example.com",
	}
	compact, err := CompactForWinCred(tfA)
	if err != nil {
		t.Fatalf("CompactForWinCred should strip bulky id_token: %v", err)
	}
	if len(compact) > WinCredMaxBytes || strings.Contains(string(compact), "AAAA") {
		t.Fatalf("compact payload not trimmed properly: len=%d", len(compact))
	}

	// Oversized access token (>2560B even without id_token) must fail preflight.
	hugeTF := tfA
	hugeTF.Token.AccessToken = strings.Repeat("X", 3000)
	if _, err := CompactForWinCred(hugeTF); !errors.Is(err, ErrWinCredTooLarge) {
		t.Fatalf("expected ErrWinCredTooLarge, got %v", err)
	}

	// Seed A live, store B, then inject corrupt keyring readback -> switch MUST fail & roll back to A.
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	_ = kr.Set(ctx, compact)
	recA, err := p.CaptureLive(ctx, "win-a")
	if err != nil {
		t.Fatal(err)
	}

	// InspectLive on compact keyring vs full file MUST NOT report false drift!
	reg, _ := p.vault.LoadRegistry()
	liveID, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || liveID.KeyringFileDrift {
		t.Fatalf("compact WinCred triggered false drift: %+v err=%v", liveID, err)
	}

	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.win-b-SECRET-CANARY", RefreshToken: "1//win-b-SECRET", TokenType: "Bearer"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-win-b", "winb@example.com"),
		IDTokenEmail: "winb@example.com",
	}
	recB, err := p.storeTokenLocked(reg, tfB, "win-b", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	kr.corruptRead = true
	_, switchErr := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if switchErr == nil {
		t.Fatal("expected error when keyring readback mismatches target")
	}
	if strings.Contains(switchErr.Error(), "SECRET-CANARY") {
		t.Fatalf("secret leaked in switch error: %v", switchErr)
	}

	// Verify rollback restored A to live file and keyring.
	kr.corruptRead = false
	afterFile, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	afterTF, _ := ParseTokenFile(afterFile)
	if afterTF.Email() != recA.Email {
		t.Fatalf("rollback failed: live file email = %q, want %q", afterTF.Email(), recA.Email)
	}
}

func TestAgyUsageCLIAndRemoteQuotaIsolatedTransport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake agy binary is unix-only")
	}
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	ctx := context.Background()

	// 1. Fake `agy` binary emitting realistic `agy usage --json`.
	fakeBin := filepath.Join(t.TempDir(), "agy")
	script := `#!/bin/sh
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  printf '%s' '{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.11,"reset_time":"2026-12-14T05:25:14Z"},{"id":"gemini-5h","window":"5h","remaining_fraction":0.80,"reset_time":"2026-12-09T03:01:24Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","window":"weekly","remaining_fraction":0.99,"reset_time":"2026-12-15T06:35:40Z"},{"id":"3p-5h","window":"5h","remaining_fraction":1.0,"reset_time":"1970-01-01T00:00:00Z"}]}]}}}'
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p.agyBin = fakeBin

	activeRec := store.AccountRecord{ID: "acct_active", Provider: "agy", Email: "a@example.com", Plan: "Pro"}
	snap, err := p.FetchQuota(ctx, activeRec, true)
	if err != nil {
		t.Fatalf("FetchQuota active CLI fast path: %v", err)
	}
	if snap.Source != "cli" || snap.BindingRemPct == nil || *snap.BindingRemPct != 11 || snap.LimitingGroup != "Gemini Models" || len(snap.Buckets) != 4 {
		t.Fatalf("unexpected CLI quota snapshot: %+v", snap)
	}
	// Verify epoch reset time (1970-01-01) was normalized to nil.
	if snap.Buckets[3].ResetsAt != nil {
		t.Fatalf("expected epoch reset time to be nil, got %v", snap.Buckets[3].ResetsAt)
	}

	// 2. Inactive account remote API with User-Agent verification + Date clock skew + no onboardUser.
	var seenUA string
	var seenOnboard bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUA = r.Header.Get("User-Agent")
		w.Header().Set("Date", time.Now().UTC().Add(30*time.Second).Format(http.TimeFormat))
		switch {
		case strings.Contains(r.URL.Path, "onboardUser"):
			seenOnboard = true
			w.WriteHeader(http.StatusInternalServerError)
		case strings.Contains(r.URL.Path, "loadCodeAssist"):
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-123","paidTier":{"id":"g1-ultra-tier"}}`))
		case strings.Contains(r.URL.Path, "retrieveUserQuotaSummary"):
			_, _ = w.Write([]byte(`{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remainingFraction":0.65,"resetTime":"2026-12-09T04:00:00Z"}]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.baseClient = srv.Client()

	reg, _ := p.vault.LoadRegistry()
	inactiveTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.remote-tok", RefreshToken: "1//remote-ref", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-remote", "remote@example.com"),
		IDTokenEmail: "remote@example.com",
	}
	recRemote, err := p.storeTokenLocked(reg, inactiveTF, "remote", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	remoteSnap, err := p.FetchQuota(ctx, recRemote, false)
	if err != nil {
		t.Fatalf("FetchQuota remote: %v", err)
	}
	if seenOnboard {
		t.Fatal("passive quota fetch MUST NEVER call onboardUser")
	}
	if !strings.HasPrefix(seenUA, "antigravity/cli/") {
		t.Fatalf("expected antigravity/cli/* User-Agent, got %q", seenUA)
	}
	if remoteSnap.Plan != "Ultra" || remoteSnap.BindingRemPct == nil || *remoteSnap.BindingRemPct != 65 {
		t.Fatalf("unexpected remote snapshot: %+v", remoteSnap)
	}
	if p.quota.ClockSkew() < 10*time.Second {
		t.Fatalf("expected Date clock skew > 10s, got %v", p.quota.ClockSkew())
	}
}

func TestDoctorAndDesktopGuardAndJournalRecoveryReconcile(t *testing.T) {
	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	ctx := context.Background()

	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.gen1", RefreshToken: "1//gen1", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-doc", "doc@example.com"),
		IDTokenEmail: "doc@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	_ = kr.Set(ctx, rawA)
	recA, err := p.CaptureLive(ctx, "doc-a")
	if err != nil {
		t.Fatal(err)
	}

	// Doctor checks pass on healthy state.
	reg, _ := p.vault.LoadRegistry()
	checks := p.Doctor(ctx, reg)
	if len(checks) < 5 {
		t.Fatalf("expected >=5 doctor checks, got %d", len(checks))
	}
	for _, c := range checks {
		if c.Status == "fail" {
			t.Fatalf("unexpected doctor failure on healthy state: %+v", c)
		}
	}

	// Desktop guard blocks desktop sync when Desktop is running without --close-desktop.
	p.desktop = fakeDesktop{st: DesktopStatus{DesktopRunning: true, PIDs: []int{999}}}
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{Target: "all"}); err == nil {
		t.Fatal("expected Desktop guard to refuse switch while Desktop is running")
	}
	p.desktop = fakeDesktop{}

	// Journal recovery generation reconciliation: vault advanced to gen 2 after crash at gen 1!
	bakPath, _ := p.vault.SaveBackup("active", "agy", rawA)
	tfA2 := tfA
	tfA2.Token.AccessToken = "ya29.gen2"
	tfA2.Token.RefreshToken = "1//gen2"
	if _, err := p.storeTokenLocked(reg, tfA2, "doc-a", false); err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	entry := store.JournalEntry{
		Provider:   "agy",
		TargetID:   "acct_other",
		OutgoingID: recA.ID,
		BackupGen:  1,
		JournalGen: 1,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_file", Path: p.agyPaths.CLITokenFile, Existed: true, BackupPath: bakPath},
			{Surface: "agy_keyring", Existed: true, BackupPath: bakPath},
		},
	}
	_ = p.vault.BeginJournal(entry)
	if err := p.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("RecoverJournal: %v", err)
	}
	liveRaw, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	liveTF, _ := ParseTokenFile(liveRaw)
	if liveTF.Token.RefreshToken != "1//gen2" {
		t.Fatalf("RecoverJournal restored spent gen1 instead of reconciling gen2: got %q", liveTF.Token.RefreshToken)
	}

	// RebuildAccountFromSnapshot round-trip.
	snapBytes, _ := p.vault.ReadSnapshot("agy", recA.ID)
	rebuilt, err := p.RebuildAccountFromSnapshot(recA.ID, snapBytes)
	if err != nil || rebuilt.Email != "doc@example.com" {
		t.Fatalf("RebuildAccountFromSnapshot = %+v err=%v", rebuilt, err)
	}

	// SupportsRun returns true now that agy supports isolated anti-clobber sessions.
	if !p.SupportsRun() {
		t.Fatal("agy should report SupportsRun() == true")
	}
	// Missing agy binary fails cleanly with actionable error.
	p.agyBin = filepath.Join(t.TempDir(), "nonexistent-agy-bin")
	if _, err := p.RunIsolated(ctx, recA, nil, false); err == nil {
		t.Fatal("expected error from agy RunIsolated when agy binary is absent")
	}
}

func TestOAuthDiscoveryRefreshAndIsolatedLogin(t *testing.T) {
	ctx := context.Background()

	// 1. Env override discovery for consumer and GCP.
	t.Setenv("SUBHOP_AGY_CLIENT_ID", "env-consumer-id")
	t.Setenv("SUBHOP_AGY_CLIENT_SECRET", "env-consumer-sec")
	oc, err := DiscoverOAuthClient("", AuthMethodConsumer)
	if err != nil || oc.ClientID != "env-consumer-id" {
		t.Fatalf("DiscoverOAuthClient env consumer: %+v err=%v", oc, err)
	}
	t.Setenv("SUBHOP_AGY_GCP_CLIENT_ID", "env-gcp-id")
	t.Setenv("SUBHOP_AGY_GCP_CLIENT_SECRET", "env-gcp-sec")
	ocG, err := DiscoverOAuthClient("", AuthMethodGCP)
	if err != nil || ocG.ClientID != "env-gcp-id" {
		t.Fatalf("DiscoverOAuthClient env gcp: %+v err=%v", ocG, err)
	}

	// 2. Binary scan + wrapper script unwrapping using synthetic fingerprint.
	t.Setenv("SUBHOP_AGY_CLIENT_ID", "")
	t.Setenv("SUBHOP_AGY_CLIENT_SECRET", "")
	tmp := t.TempDir()
	fakeID := "123456789012-synclient1234567890.apps.google" + "usercontent.com"
	fakeSec := "GOCSPX" + "-SyntheticTestSecret12345"
	consumerClientIDHashes[sha256String([]byte(fakeID))] = true
	consumerClientSecretHashes[sha256String([]byte(fakeSec))] = true
	t.Cleanup(func() {
		delete(consumerClientIDHashes, sha256String([]byte(fakeID)))
		delete(consumerClientSecretHashes, sha256String([]byte(fakeSec)))
	})
	realBin := filepath.Join(tmp, "agy.real")
	_ = os.WriteFile(realBin, []byte("prefix "+fakeID+" middle "+fakeSec+" suffix"), 0o700)
	wrapper := filepath.Join(tmp, "agy")
	_ = os.WriteFile(wrapper, []byte("#!/bin/sh\nexec \""+realBin+"\" \"$@\"\n"), 0o700)
	found, err := DiscoverOAuthClient(wrapper, AuthMethodConsumer)
	if err != nil || found.ClientID != fakeID || found.ClientSecret != fakeSec {
		t.Fatalf("DiscoverOAuthClient wrapper scan: %+v err=%v", found, err)
	}

	// 3. RefreshAccessToken preserves refresh_token when omitted and scrubs secrets on error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte(`{"access_token":"ya29.new-access","expires_in":3600,"token_type":"Bearer"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	defer srv.Close()

	origTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.old", RefreshToken: "1//keep-me-SECRET"},
		IDTokenEmail: "ref@example.com",
	}
	updated, err := RefreshAccessToken(ctx, srv.Client(), srv.URL+"/ok", origTF, found)
	if err != nil || updated.Token.AccessToken != "ya29.new-access" || updated.Token.RefreshToken != "1//keep-me-SECRET" {
		t.Fatalf("RefreshAccessToken ok: %+v err=%v", updated, err)
	}
	_, rfErr := RefreshAccessToken(ctx, srv.Client(), srv.URL+"/fail", origTF, found)
	if rfErr == nil || !strings.Contains(rfErr.Error(), "invalid_grant") || strings.Contains(rfErr.Error(), "keep-me-SECRET") {
		t.Fatalf("RefreshAccessToken fail: %v", rfErr)
	}

	// 4. IsolatedNativeLogin via fake agy script (verifies temp HOME + bypass markers + D-Bus stripped).
	if runtime.GOOS != "windows" {
		loginBin := filepath.Join(tmp, "fake-agy-login")
		loginScript := `#!/bin/sh
if [ -n "$DBUS_SESSION_BUS_ADDRESS" ]; then exit 2; fi
mkdir -p "$HOME/.gemini/antigravity-cli"
printf '%s' '{"token":{"access_token":"ya29.iso","refresh_token":"1//iso","token_type":"Bearer"},"auth_method":"consumer","id_token_email":"iso@example.com"}' > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
`
		_ = os.WriteFile(loginBin, []byte(loginScript), 0o700)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/should-be-cleared")
		kr := &mockKeyring{available: false}
		p, _ := newTestProvider(t, kr)
		p.agyBin = loginBin
		rec, err := p.Login(ctx, provider.LoginOptions{Alias: "iso", Activate: true})
		if err != nil || rec.Email != "iso@example.com" || rec.Alias != "iso" {
			t.Fatalf("Login isolated: rec=%+v err=%v", rec, err)
		}
	}
}

func TestEdgeCasesBypassMarkersForeignAndWipedOutgoingAnd429RetryAfter(t *testing.T) {
	kr := &mockKeyring{available: true}
	p, home := newTestProvider(t, kr)
	ctx := context.Background()

	// Seed bypass marker -> useKeyring() must switch to file mode automatically.
	marker := p.agyPaths.BypassMarkers[0]
	_ = os.MkdirAll(filepath.Dir(marker), 0o700)
	_ = os.WriteFile(marker, []byte("bypass"), 0o600)
	if p.useKeyring() {
		t.Fatal("expected bypass marker to disable keyring in auto mode")
	}
	// Seed existing mirror file so ExistingMirrorFiles is exercised.
	_ = os.MkdirAll(filepath.Dir(p.agyPaths.IDETokenFile), 0o700)
	_ = os.WriteFile(p.agyPaths.IDETokenFile, []byte(`{"token":{"access_token":"old","refresh_token":"old"}}`), 0o600)

	// Store target A in vault.
	reg, _ := p.vault.LoadRegistry()
	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.a", RefreshToken: "1//a"},
		AuthMethod:   AuthMethodConsumer,
		IDTokenEmail: "a@example.com",
	}
	recA, err := p.storeTokenLocked(reg, tfA, "a", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// Place an unmanaged foreign credential in live file -> switching to A must quarantine it!
	foreignRaw, _ := MarshalTokenFile(TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.foreign", RefreshToken: "1//foreign"},
		AuthMethod:   AuthMethodConsumer,
		IDTokenEmail: "stranger@example.com",
	})
	_ = os.WriteFile(p.agyPaths.CLITokenFile, foreignRaw, 0o600)

	// DryRun does not mutate live file.
	dryRes, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{DryRun: true})
	if err != nil || !dryRes.Switched {
		t.Fatalf("DryRun switch: %+v err=%v", dryRes, err)
	}
	stillForeign, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	if !strings.Contains(string(stillForeign), "stranger@example.com") {
		t.Fatal("DryRun mutated live file")
	}

	// Real switch quarantines foreign and updates mirror file too.
	realRes, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !realRes.Switched {
		t.Fatalf("Switch over foreign: %+v err=%v", realRes, err)
	}
	baks, _ := p.vault.ListBackups("agy")
	hasForeign := false
	for _, b := range baks {
		if strings.Contains(b, "foreign-agy-") {
			hasForeign = true
		}
	}
	if !hasForeign {
		t.Fatalf("expected foreign backup in %v", baks)
	}
	mirrorRaw, _ := os.ReadFile(p.agyPaths.IDETokenFile)
	if !strings.Contains(string(mirrorRaw), "a@example.com") {
		t.Fatalf("IDE mirror file not updated: %s", mirrorRaw)
	}

	// Base64-prefixed go-keyring parsing + Retry-After parsing + process classification.
	b64Token := KeyringBase64Prefix + base64.StdEncoding.EncodeToString(foreignRaw)
	if parsed, err := ParseTokenFile([]byte(b64Token)); err != nil || parsed.Email() != "stranger@example.com" {
		t.Fatalf("ParseTokenFile go-keyring-base64: %+v err=%v", parsed, err)
	}
	if d := parseRetryAfterHeader("99999", time.Now()); d != maxRetryAfter {
		t.Fatalf("Retry-After clamp = %v, want %v", d, maxRetryAfter)
	}
	if d := parseRetryAfterHeader(time.Now().UTC().Add(2*time.Minute).Format(http.TimeFormat), time.Now().UTC()); d < time.Minute {
		t.Fatalf("Retry-After HTTP-date = %v", d)
	}
	var st DesktopStatus
	classifyProcessLine("/usr/local/bin/agy --hub --app_data_dir antigravity", 42, &st)
	classifyProcessLine("/Applications/Antigravity.app/Contents/MacOS/Antigravity", 43, &st)
	if !st.HubRunning || !st.DesktopRunning || len(st.PIDs) != 2 {
		t.Fatalf("classifyProcessLine failed: %+v", st)
	}

	// Doctor catches bypass markers, symlink token file, stale GCP settings, and Desktop running.
	_ = os.WriteFile(p.agyPaths.SettingsFile, []byte(`{"gcp":{"project":"stale"}}`), 0o600)
	p.desktop = fakeDesktop{st: st}
	checks := p.Doctor(ctx, reg)
	warnCount := 0
	for _, c := range checks {
		if c.Status == "warn" {
			warnCount++
		}
	}
	if warnCount < 3 {
		t.Fatalf("expected >=3 doctor warnings (bypass, gcp drift, desktop), got %d: %+v", warnCount, checks)
	}

	// Test remote 429 handling through FetchQuota.
	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv429.Close()
	p.quota.dailyBase = srv429.URL + "/v1internal"
	p.quota.baseClient = srv429.Client()
	if _, err := p.FetchQuota(ctx, recA, false); err == nil {
		t.Fatal("expected error on 429")
	}
	_ = home
}

func TestKeyringHelpersDesktopAndQuotaHelpers(t *testing.T) {
	ctx := context.Background()
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	if p.Name() != "agy" {
		t.Fatalf("Name = %q", p.Name())
	}
	if d := describeAccount(store.AccountRecord{ID: "id1"}); d != "id1" {
		t.Fatalf("describeAccount id = %q", d)
	}
	if d := describeAccount(store.AccountRecord{ID: "id1", Email: "e@example.com"}); d != "e@example.com" {
		t.Fatalf("describeAccount email = %q", d)
	}

	// Token helpers: JWT email fallback, random slot ID fallback, access-only fingerprint.
	jwtOnly := TokenFile{
		Token:   OAuthToken{AccessToken: "ya29.only-at"},
		IDToken: makeJWT("sub-only", "jwt@example.com"),
	}
	if jwtOnly.Email() != "jwt@example.com" || !strings.HasPrefix(jwtOnly.Fingerprint(), "sha256-at:") {
		t.Fatalf("jwtOnly email=%q fp=%q", jwtOnly.Email(), jwtOnly.Fingerprint())
	}
	anon := TokenFile{Token: OAuthToken{AccessToken: "ya29.anon"}}
	if id := DeriveSlotID(anon); !strings.HasPrefix(id, "acct_") {
		t.Fatalf("anon DeriveSlotID = %q", id)
	}

	// CheckSettingsGCPConsistency branches (GCP missing file, missing block, project mismatch, match).
	settingsPath := filepath.Join(t.TempDir(), "settings.json")
	gcpTF := TokenFile{AuthMethod: AuthMethodGCP, ProjectID: "proj-1", Region: "us"}
	if ok, _ := CheckSettingsGCPConsistency(settingsPath, gcpTF); ok {
		t.Fatal("expected mismatch when settings.json missing for GCP")
	}
	_ = os.WriteFile(settingsPath, []byte(`{"trustedWorkspaces":[]}`), 0o600)
	if ok, _ := CheckSettingsGCPConsistency(settingsPath, gcpTF); ok {
		t.Fatal("expected mismatch when gcp block missing")
	}
	_ = os.WriteFile(settingsPath, []byte(`{"gcp":{"project":"other"}}`), 0o600)
	if ok, _ := CheckSettingsGCPConsistency(settingsPath, gcpTF); ok {
		t.Fatal("expected mismatch when project differs")
	}
	if err := SyncSettingsJSON(settingsPath, AuthMethodGCP, "proj-1", "us"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := CheckSettingsGCPConsistency(settingsPath, gcpTF); !ok {
		t.Fatal("expected consistent GCP settings")
	}

	// Quota helper branches: map project ID, quotaGroups payload, isolated HTTP client creation.
	if got := extractProjectID(map[string]any{"id": "map-proj"}); got != "map-proj" {
		t.Fatalf("extractProjectID map = %q", got)
	}
	qgRaw := []byte(`{"quotaGroups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","remainingFraction":0.42,"resetTime":"2026-12-14T00:00:00Z"}]}]}`)
	if b, err := parseQuotaSummaryGroups(qgRaw); err != nil || len(b) != 1 || b[0].RemainingPct != 42 {
		t.Fatalf("parseQuotaSummaryGroups quotaGroups: %+v err=%v", b, err)
	}
	qc := newQuotaHTTPClient()
	isoClient, closeFn := qc.newIsolatedClient()
	if isoClient == nil {
		t.Fatal("newIsolatedClient returned nil")
	}
	closeFn()

	// Real OS desktop detector (read-only /proc scan on Linux).
	_ = (osDesktopDetector{}).Detect(ctx)

	// Linux keyring wrapper via fake secret-tool script verifying stdin-only secret transfer.
	if runtime.GOOS == "linux" {
		tmp := t.TempDir()
		storeFile := filepath.Join(tmp, "secret.dat")
		fakeTool := filepath.Join(tmp, "secret-tool")
		script := "#!/bin/sh\n" +
			"cmd=$1\n" +
			"if [ \"$cmd\" = \"store\" ]; then cat > \"" + storeFile + "\"; exit 0; fi\n" +
			"if [ \"$cmd\" = \"lookup\" ]; then if [ -f \"" + storeFile + "\" ]; then cat \"" + storeFile + "\"; exit 0; fi; exit 1; fi\n" +
			"if [ \"$cmd\" = \"clear\" ]; then rm -f \"" + storeFile + "\"; exit 0; fi\n" +
			"exit 1\n"
		_ = os.WriteFile(fakeTool, []byte(script), 0o700)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-dbus")
		lkr := &linuxKeyring{bin: fakeTool}
		if !lkr.Available() || lkr.IsCompact() {
			t.Fatalf("unexpected linuxKeyring flags: avail=%v compact=%v", lkr.Available(), lkr.IsCompact())
		}
		if _, err := lkr.Get(ctx); !errors.Is(err, ErrKeyringNotFound) {
			t.Fatalf("expected ErrKeyringNotFound before store, got %v", err)
		}
		payload := []byte(`{"token":{"access_token":"ya29.kr"}}`)
		if err := lkr.Set(ctx, payload); err != nil {
			t.Fatalf("linuxKeyring.Set: %v", err)
		}
		got, err := lkr.Get(ctx)
		if err != nil || string(got) != string(payload) {
			t.Fatalf("linuxKeyring.Get = %q err=%v", got, err)
		}
		if err := lkr.Delete(ctx); err != nil {
			t.Fatalf("linuxKeyring.Delete: %v", err)
		}
	}
}

func TestSwitchRollbackRestoresMirrorsSettingsInstallIDAndRetainsJournalOnRestoreError(t *testing.T) {
	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	ctx := context.Background()

	// Seed A live across primary file, keyring, IDE mirror, installation_id, and malformed settings.json!
	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.a-orig", RefreshToken: "1//a-orig"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-r1", "orig@example.com"),
		IDTokenEmail: "orig@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	origIID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	_ = kr.Set(ctx, rawA)
	_ = os.MkdirAll(filepath.Dir(p.agyPaths.IDETokenFile), 0o700)
	_ = os.WriteFile(p.agyPaths.IDETokenFile, rawA, 0o600)
	_ = os.WriteFile(p.agyPaths.InstallIDFile, []byte(origIID), 0o600)

	recA, err := p.CaptureLive(ctx, "orig")
	if err != nil {
		t.Fatal(err)
	}

	// Store GCP target B in vault.
	reg, _ := p.vault.LoadRegistry()
	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.b-new", RefreshToken: "1//b-new"},
		AuthMethod:   AuthMethodGCP,
		IDToken:      makeJWT("sub-r2", "target@example.com"),
		IDTokenEmail: "target@example.com",
		ProjectID:    "proj-b",
		Region:       "us",
	}
	recB, err := p.storeTokenLocked(reg, tfB, "target", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// Corrupt settings.json so SyncSettingsJSON fails AFTER keyring, primary file, mirror, and installation_id were mutated!
	badSettings := []byte("{malformed-json")
	_ = os.WriteFile(p.agyPaths.SettingsFile, badSettings, 0o600)

	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to fail on malformed settings.json")
	}

	// Verify ALL surfaces (primary file, keyring, IDE mirror, installation_id, settings.json) were restored cleanly.
	gotFile, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	gotMirror, _ := os.ReadFile(p.agyPaths.IDETokenFile)
	gotIID, _ := ReadInstallID(p.agyPaths.InstallIDFile)
	gotSettings, _ := os.ReadFile(p.agyPaths.SettingsFile)
	gotKR, _ := kr.Get(ctx)
	if !strings.Contains(string(gotFile), "orig@example.com") ||
		!strings.Contains(string(gotMirror), "orig@example.com") ||
		!strings.Contains(string(gotKR), "orig@example.com") ||
		gotIID != origIID ||
		string(gotSettings) != string(badSettings) {
		t.Fatalf("unified rollback left split surfaces: file=%s mirror=%s iid=%s settings=%s", gotFile, gotMirror, gotIID, gotSettings)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared after clean rollback, got %+v err=%v", pending, err)
	}
	_ = recA

	// Now inject a restore error during RecoverJournal: journal MUST be retained (not cleared)!
	bak, _ := p.vault.SaveBackup("journal", "agy", rawA)
	entry := store.JournalEntry{
		Provider:   "agy",
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_keyring", Existed: true, BackupPath: bak},
		},
	}
	_ = p.vault.BeginJournal(entry)
	kr.failSet = true
	if err := p.RecoverJournal(ctx, entry); err == nil {
		t.Fatal("expected RecoverJournal to return error when keyring restore fails")
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending == nil {
		t.Fatalf("journal was cleared despite failed restore! pending=%+v err=%v", pending, err)
	}
	kr.failSet = false
	if err := p.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("retry RecoverJournal after keyring recovered: %v", err)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared after successful retry, got %+v err=%v", pending, err)
	}
}

func TestParseQuotaSummaryGroupsDisplayNameAndBucketID(t *testing.T) {
	raw := []byte(`{
		"groups": [
			{
				"displayName": "Gemini Models",
				"buckets": [
					{"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.45, "resetTime": "2026-12-15T23:48:23Z"},
					{"bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.88, "resetTime": "2026-12-09T04:48:23Z"}
				]
			},
			{
				"displayName": "Claude and GPT models",
				"buckets": [
					{"bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 0.62},
					{"bucketId": "3p-5h", "window": "5h", "remainingFraction": 0.10}
				]
			}
		]
	}`)
	buckets, err := parseQuotaSummaryGroups(raw)
	if err != nil {
		t.Fatalf("parseQuotaSummaryGroups: %v", err)
	}
	if len(buckets) != 4 {
		t.Fatalf("expected 4 buckets, got %d", len(buckets))
	}
	if buckets[0].ID != "gemini-weekly" || buckets[0].Group != "Gemini Models" || buckets[0].RemainingPct != 45.0 {
		t.Fatalf("unexpected bucket[0]: %+v", buckets[0])
	}
	if buckets[2].ID != "3p-weekly" || buckets[2].Group != "Claude and GPT models" || buckets[2].RemainingPct != 62.0 {
		t.Fatalf("unexpected bucket[2]: %+v", buckets[2])
	}
}

func TestLinuxKeyringUnavailableFallsBackToFileInAutoMode(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only test")
	}
	tmp := t.TempDir()
	fakeTool := filepath.Join(tmp, "secret-tool")
	script := "#!/bin/sh\necho 'secret-tool: The name org.freedesktop.secrets was not provided by any .service files' >&2\nexit 1\n"
	if err := os.WriteFile(fakeTool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-headless-bus")
	lkr := &linuxKeyring{bin: fakeTool}
	ctx := context.Background()

	if _, err := lkr.Get(ctx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Get, got %v", err)
	}
	if err := lkr.Set(ctx, []byte(`{"token":{"access_token":"ya29.test"}}`)); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Set, got %v", err)
	}
	if err := lkr.Delete(ctx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Delete, got %v", err)
	}

	p, _ := newTestProvider(t, lkr)
	p.settings.AgyStorageMode = "auto"

	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.a1", RefreshToken: "1//a1"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-hl1", "first@example.com"),
		IDTokenEmail: "first@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	if _, err := p.CaptureLive(ctx, "first"); err != nil {
		t.Fatal(err)
	}

	reg, _ := p.vault.LoadRegistry()
	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.b1", RefreshToken: "1//b1"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-hl2", "second@example.com"),
		IDTokenEmail: "second@example.com",
	}
	recB, err := p.storeTokenLocked(reg, tfB, "second", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// In auto mode, headless D-Bus absence falls back to file-only mode cleanly.
	res, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch in auto mode should fall back to file-only: %v", err)
	}
	if !res.Switched {
		t.Fatalf("expected Switched=true, got %+v", res)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected clean journal after auto fallback, got %+v err=%v", pending, err)
	}

	// Explicit keyring mode MUST still fail loudly when keyring is unavailable.
	p.settings.AgyStorageMode = "keyring"
	reg2, _ := p.vault.LoadRegistry()
	recA, _ := reg2.FindAccount("agy", DeriveSlotID(tfA))
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected explicit keyring mode to fail when keyring is unavailable")
	}
}

func TestScanBinaryForClientHandlesConcatenatedRodata(t *testing.T) {
	fakeID := "123456789012-" + strings.Repeat("a", 32) + ".apps.google" + "usercontent.com"
	fakeSec := "GOCSPX" + "-" + strings.Repeat("X", 28)
	if len(fakeSec) != 35 {
		t.Fatalf("test setup error: fakeSec len=%d", len(fakeSec))
	}

	// Simulate non-NUL-terminated Go/Rust .rodata where adjacent strings touch both tokens.
	blob := []byte("prefix999" + fakeID + "suffix" + fakeSec + "NextRodataSymbol_123")
	binPath := filepath.Join(t.TempDir(), "fake-agy-bin")
	if err := os.WriteFile(binPath, blob, 0o700); err != nil {
		t.Fatal(err)
	}
	idHashes := map[string]bool{sha256String([]byte(fakeID)): true}
	secHashes := map[string]bool{sha256String([]byte(fakeSec)): true}

	oc, err := scanBinaryForClient(binPath, idHashes, secHashes)
	if err != nil {
		t.Fatalf("scanBinaryForClient concatenated rodata failed: %v", err)
	}
	if oc.ClientID != fakeID || oc.ClientSecret != fakeSec {
		t.Fatalf("unexpected discovered client: got (%q, %q)", oc.ClientID, oc.ClientSecret)
	}
}

func TestFetchQuotaAutoRefreshPersistsAndActiveCLIFallback(t *testing.T) {
	ctx := context.Background()
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)

	t.Setenv("SUBHOP_AGY_CLIENT_ID", "test-client-id.apps.google"+"usercontent.com")
	t.Setenv("SUBHOP_AGY_CLIENT_SECRET", "GOCSPX"+"-TestSecretValue01234567890123")

	refreshCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			refreshCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.fresh-access",
				"expires_in":   3600,
				"token_type":   "Bearer",
			})
		case strings.HasSuffix(r.URL.Path, ":loadCodeAssist"):
			if r.Header.Get("Authorization") != "Bearer ya29.fresh-access" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cloudaicompanionProject": "proj-1",
				"paidTier":                map[string]string{"id": "g1-ultra-tier"},
			})
		case strings.HasSuffix(r.URL.Path, ":retrieveUserQuotaSummary"):
			if r.Header.Get("Authorization") != "Bearer ya29.fresh-access" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []map[string]any{
					{
						"displayName": "Gemini Models",
						"buckets": []map[string]any{
							{"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.91},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.prodBase = srv.URL + "/v1internal"
	p.quota.tokenURL = srv.URL + "/token"
	p.quota.baseClient = srv.Client()

	// Seed an account with an expired access_token and valid refresh_token.
	reg, _ := p.vault.LoadRegistry()
	tfExp := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.stale-access",
			RefreshToken: "1//valid-refresh",
			Expiry:       time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339),
		},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-rf1", "refresh@example.com"),
		IDTokenEmail: "refresh@example.com",
	}
	rec, err := p.storeTokenLocked(reg, tfExp, "rf", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// 1. Inactive slot auto-refreshes expired token, persists to vault, and returns real quota.
	snap, err := p.FetchQuotaWithForce(ctx, rec, false, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce expired auto-refresh failed: %v", err)
	}
	if refreshCalls != 1 || len(snap.Buckets) != 1 || snap.Buckets[0].RemainingPct != 91.0 {
		t.Fatalf("unexpected refresh/snap: refreshCalls=%d snap=%+v", refreshCalls, snap)
	}
	// Verify refreshed access_token was persisted to encrypted vault snapshot.
	rawSnap, err := p.vault.ReadSnapshot("agy", rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	envAfter, err := ParseSnapshot(rawSnap)
	if err != nil || envAfter.Credential.Token.AccessToken != "ya29.fresh-access" {
		t.Fatalf("refreshed access_token was not persisted: got %q err=%v", envAfter.Credential.Token.AccessToken, err)
	}

	// 2. Active slot where `agy usage --json` fails (exit 2) falls back cleanly to remote API.
	fakeOldAgy := filepath.Join(t.TempDir(), "agy")
	if err := os.WriteFile(fakeOldAgy, []byte("#!/bin/sh\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	p.agyBin = fakeOldAgy
	snapActive, err := p.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("active slot CLI exit 2 should fall back to remote API: %v", err)
	}
	if snapActive.Source != "api" || len(snapActive.Buckets) != 1 || snapActive.Buckets[0].RemainingPct != 91.0 {
		t.Fatalf("unexpected active fallback snap: %+v", snapActive)
	}
}
