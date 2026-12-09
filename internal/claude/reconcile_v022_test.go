package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/store"
)

func TestClaudeReconcileLiveRotatedTokenPreventsFalseQuarantineAndHeals(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	var refreshPosts atomic.Int32
	var usageAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			refreshPosts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		case "/usage":
			usageAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"five_hour":{"utilization":20.0,"resets_at":"2026-06-01T12:00:00Z"}}`))
		case "/profile":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":{"uuid":"uuid-a","email":"active@example.com"},"organization":{"uuid":"org-a","name":"OrgA"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	te.prov.tokenURL = srv.URL + "/token"
	te.prov.usageURL = srv.URL + "/usage"
	te.prov.profileURL = srv.URL + "/profile"
	te.prov.httpClient = srv.Client()

	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	te.prov.now = func() time.Time { return now }

	// Seed and capture live account A with AT_1/RT_1 (expired access token).
	writeLiveCredsAndConfig(t, te,
		OAuthCredential{
			AccessToken:      "sk-ant-oat01-expired-at-1",
			RefreshToken:     "sk-ant-ort01-spent-rt-1",
			ExpiresAt:        now.Add(-10 * time.Minute).UnixMilli(),
			SubscriptionType: "max",
		},
		OAuthAccount{
			AccountUUID:      "uuid-a",
			EmailAddress:     "active@example.com",
			OrganizationUUID: "org-a",
			OrganizationName: "OrgA",
		},
	)
	rec, err := te.prov.CaptureLive(ctx, "active")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// Simulate native Claude Code silently rotating single-use RT_1 -> RT_2 on disk
	// (without accountUuid inside claudeAiOauth, matching real ~/.claude/.credentials.json).
	writeLiveCredsAndConfig(t, te,
		OAuthCredential{
			AccessToken:      "sk-ant-oat01-fresh-at-2",
			RefreshToken:     "sk-ant-ort01-fresh-rt-2",
			ExpiresAt:        now.Add(55 * time.Minute).UnixMilli(),
			SubscriptionType: "max",
		},
		OAuthAccount{
			AccountUUID:      "uuid-a",
			EmailAddress:     "active@example.com",
			OrganizationUUID: "org-a",
			OrganizationName: "OrgA",
		},
	)

	// FetchQuotaWithForce MUST reconcile AT_2/RT_2 from live instead of POSTing spent RT_1!
	qSnap, err := te.prov.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce failed: %v", err)
	}
	if refreshPosts.Load() != 0 {
		t.Fatalf("expected 0 refresh POSTs when live already rotated, got %d", refreshPosts.Load())
	}
	if usageAuth != "Bearer sk-ant-oat01-fresh-at-2" {
		t.Fatalf("expected usage API to use reconciled live access token, got %q", usageAuth)
	}
	if qSnap.BindingRemPct == nil || *qSnap.BindingRemPct != 80.0 {
		t.Fatalf("unexpected quota snapshot: %+v", qSnap)
	}

	// Now simulate an existing false quarantine (e.g. from pre-v0.2.2) while native Claude rotated again to RT_3.
	reg, _ := te.vault.LoadRegistry()
	rRec, _ := reg.FindAccount(ProviderName, rec.ID)
	rRec.Quarantined = true
	rRec.QuarantineMsg = "refresh token rejected (invalid_grant); re-login required"
	reg.UpsertAccount(rRec)
	_ = te.vault.SaveRegistry(reg)

	writeLiveCredsAndConfig(t, te,
		OAuthCredential{
			AccessToken:      "sk-ant-oat01-fresh-at-3",
			RefreshToken:     "sk-ant-ort01-fresh-rt-3",
			ExpiresAt:        now.Add(58 * time.Minute).UnixMilli(),
			SubscriptionType: "max",
		},
		OAuthAccount{
			AccountUUID:      "uuid-a",
			EmailAddress:     "active@example.com",
			OrganizationUUID: "org-a",
			OrganizationName: "OrgA",
		},
	)

	// Doctor MUST auto-heal the false quarantine and report clean refresh_intents!
	regBeforeDoctor, _ := te.vault.LoadRegistry()
	checks := te.prov.Doctor(ctx, regBeforeDoctor)
	for _, c := range checks {
		if c.Name == "claude.refresh_intents" && c.Status != "ok" {
			t.Fatalf("expected Doctor to auto-heal false quarantine, got %+v", c)
		}
	}
	regAfterDoctor, _ := te.vault.LoadRegistry()
	healedRec, _ := regAfterDoctor.FindAccount(ProviderName, rec.ID)
	if healedRec.Quarantined {
		t.Fatalf("expected account quarantine cleared after Doctor reconcile, got %+v", healedRec)
	}
}

func TestClaudeRefreshPreSendErrorDoesNotQuarantine(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	// Start and immediately close a local server so connections fail with ECONNREFUSED pre-send.
	closedSrv := httptest.NewServer(http.NewServeMux())
	closedURL := closedSrv.URL + "/token"
	closedSrv.Close()

	te.prov.tokenURL = closedURL
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	te.prov.now = func() time.Time { return now }

	writeLiveCredsAndConfig(t, te,
		OAuthCredential{
			AccessToken:  "sk-ant-oat01-exp",
			RefreshToken: "sk-ant-ort01-valid",
			ExpiresAt:    now.Add(-5 * time.Minute).UnixMilli(),
			AccountUUID:  "uuid-cancel",
		},
		OAuthAccount{AccountUUID: "uuid-cancel", EmailAddress: "cancel@example.com"},
	)
	rec, err := te.prov.CaptureLive(ctx, "cancel")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	if _, err := te.prov.RefreshAccount(ctx, rec.ID, false); err == nil {
		t.Fatal("expected RefreshAccount to fail on closed server")
	}

	reg, _ := te.vault.LoadRegistry()
	after, _ := reg.FindAccount(ProviderName, rec.ID)
	if after.Quarantined {
		t.Fatalf("pre-send connection failure must NOT quarantine slot: %+v", after)
	}
	if intent, err := te.vault.ReadRefreshIntent(ProviderName, rec.ID); err != nil || intent != nil {
		t.Fatalf("pre-send connection failure must clear RefreshIntent, got %+v err=%v", intent, err)
	}

	// Pre-canceled context also must NOT quarantine or leave RefreshIntent.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := te.prov.RefreshAccount(canceledCtx, rec.ID, false); err == nil {
		t.Fatal("expected error on canceled context")
	}
	reg2, _ := te.vault.LoadRegistry()
	after2, _ := reg2.FindAccount(ProviderName, rec.ID)
	if after2.Quarantined {
		t.Fatalf("canceled context must NOT quarantine slot: %+v", after2)
	}
}

func TestClaudeRecoverJournalRollsForwardWhenRegistryCommitted(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)

	// Capture A and B.
	writeLiveCredsAndConfig(t, te,
		OAuthCredential{AccessToken: "sk-ant-oat01-a", RefreshToken: "sk-ant-ort01-a", AccountUUID: "u-a"},
		OAuthAccount{AccountUUID: "u-a", EmailAddress: "a@example.com"},
	)
	recA, err := te.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	writeLiveCredsAndConfig(t, te,
		OAuthCredential{AccessToken: "sk-ant-oat01-b", RefreshToken: "sk-ant-ort01-b", AccountUUID: "u-b"},
		OAuthAccount{AccountUUID: "u-b", EmailAddress: "b@example.com"},
	)
	recB, err := te.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate crash AFTER SaveRegistry committed ActiveID=B and live has B, BEFORE journal delete.
	cp := te.prov.claudePaths()
	bakA, _ := te.vault.SaveBackup("active", ProviderName, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-a","refreshToken":"sk-ant-ort01-a","accountUuid":"u-a"}}`))
	entry := store.JournalEntry{
		Provider:   ProviderName,
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{
				Surface:                  surfaceCreds,
				Path:                     cp.CredentialsFile,
				Existed:                  true,
				BackupPath:               bakA,
				ExpectedAfterFingerprint: recB.Fingerprint,
			},
		},
	}
	if err := te.vault.BeginJournal(entry); err != nil {
		t.Fatal(err)
	}

	if err := te.prov.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("RecoverJournal: %v", err)
	}
	// Journal must be cleared AND live credentials must remain B (rolled forward, NOT reverted to A!).
	if pending, err := te.vault.PendingJournalFor(ProviderName); err != nil || pending != nil {
		t.Fatalf("expected journal cleared, got %+v err=%v", pending, err)
	}
	live, err := te.prov.readLiveCredentials(ctx, cp)
	if err != nil || live.Fingerprint != recB.Fingerprint {
		t.Fatalf("expected live credentials to stay on committed target B, got fp=%q want=%q err=%v", live.Fingerprint, recB.Fingerprint, err)
	}
}

type lockedMockKeychain struct{}

func (lockedMockKeychain) Available() bool { return true }
func (lockedMockKeychain) Read(context.Context, string, string) ([]byte, bool, error) {
	return nil, false, ErrKeychainUnavailable
}
func (lockedMockKeychain) Write(context.Context, string, string, []byte) error {
	return ErrKeychainUnavailable
}
func (lockedMockKeychain) Delete(context.Context, string, string) error {
	return ErrKeychainUnavailable
}

func TestClaudeLockedKeychainFallsBackToFileAndDoesNotWedgeRecovery(t *testing.T) {
	ctx := context.Background()
	te := newTestEnv(t)
	te.prov.keychain = lockedMockKeychain{}

	writeLiveCredsAndConfig(t, te,
		OAuthCredential{AccessToken: "sk-ant-oat01-file", RefreshToken: "sk-ant-ort01-file", AccountUUID: "u-kc"},
		OAuthAccount{AccountUUID: "u-kc", EmailAddress: "kc@example.com"},
	)

	live, err := te.prov.InspectLive(ctx, nil)
	if err != nil {
		t.Fatalf("InspectLive should fall back to .credentials.json when keychain is locked: %v", err)
	}
	if !live.Found || live.Source != "file" || live.Email != "kc@example.com" {
		t.Fatalf("unexpected live identity: %+v", live)
	}

	// Pending journal with keychain surface MUST recover cleanly without wedging when keychain is locked.
	entry := store.JournalEntry{
		Provider: ProviderName,
		TargetID: "acct_target",
		Phase:    "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: surfaceKeychain, Path: "Claude Code-credentials", Existed: false},
		},
	}
	if err := te.vault.BeginJournal(entry); err != nil {
		t.Fatal(err)
	}
	if err := te.prov.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("RecoverJournal wedged on locked keychain: %v", err)
	}
	if pending, err := te.vault.PendingJournalFor(ProviderName); err != nil || pending != nil {
		t.Fatalf("expected journal cleared, got %+v err=%v", pending, err)
	}
	_ = errors.New
}

func writeLiveCredsAndConfig(t *testing.T, te *testEnv, oauth OAuthCredential, acct OAuthAccount) {
	t.Helper()
	cp := te.prov.claudePaths()
	if err := os.MkdirAll(filepath.Dir(cp.CredentialsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	credRaw, err := json.Marshal(map[string]any{"claudeAiOauth": oauth})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp.CredentialsFile, credRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgRaw, err := json.Marshal(map[string]any{"oauthAccount": acct})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp.GlobalConfig, cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
}
