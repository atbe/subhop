package agy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestAgyV040SecurityRegressions(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "vault")
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	settings.AgyStorageMode = "file"
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()

	p := New(paths, vault, settings)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	// Seed an expired token and capture it.
	expiredTF := TokenFile{
		AuthMethod: AuthMethodConsumer,
		Token: OAuthToken{
			AccessToken:  "ya29.expired",
			RefreshToken: "1//revoked-rt",
			Expiry:       now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
		IDTokenEmail: "user@example.com",
	}
	raw, err := MarshalTokenFile(expiredTF)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := p.CaptureLive(ctx, "main")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}

	// 1) Genuine quarantine with unchanged expired access token MUST NOT be cleared.
	reg, _ := vault.LoadRegistry()
	r, _ := reg.FindAccount("agy", rec.ID)
	r.Quarantined = true
	r.QuarantineMsg = "refresh token revoked"
	reg.UpsertAccount(r)
	_ = vault.SaveRegistry(reg)

	healed, err := p.ReconcileQuarantinedLive(ctx, rec.ID)
	if err != nil {
		t.Fatalf("ReconcileQuarantinedLive: %v", err)
	}
	if healed {
		t.Fatal("expected ReconcileQuarantinedLive to refuse clearing quarantine on unchanged expired access token")
	}
	regAfter, _ := vault.LoadRegistry()
	if cur, _ := regAfter.FindAccount("agy", rec.ID); !cur.Quarantined {
		t.Fatal("genuine quarantine was erroneously cleared")
	}

	// 2) Healthy unexpired live token clears false quarantine.
	freshTF := expiredTF
	freshTF.Token.AccessToken = "ya29.fresh"
	freshTF.Token.Expiry = now.Add(1 * time.Hour).Format(time.RFC3339)
	rawFresh, _ := MarshalTokenFile(freshTF)
	if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, rawFresh, 0o600); err != nil {
		t.Fatal(err)
	}
	healed, err = p.ReconcileQuarantinedLive(ctx, rec.ID)
	if err != nil || !healed {
		t.Fatalf("expected healthy live token to clear quarantine, healed=%v err=%v", healed, err)
	}

	// 3) RecoverJournal MUST refuse tampered paths outside p.agyPaths.
	victim := filepath.Join(tmp, "do-not-delete.txt")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	badJournal := store.JournalEntry{
		Provider: "agy",
		TargetID: rec.ID,
		Phase:    "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_file", Path: victim, Existed: false},
		},
	}
	if err := vault.BeginJournal(badJournal); err != nil {
		t.Fatal(err)
	}
	if err := p.RecoverJournal(ctx, badJournal); err == nil {
		t.Fatal("expected RecoverJournal to reject unexpected path outside agyPaths")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim file was deleted by tampered journal: %v", err)
	}
	_ = vault.CommitJournalFor("agy")

	// 4) Switch with SkipDisabled=true rejects disabled account under lock.
	reg, _ = vault.LoadRegistry()
	r, _ = reg.FindAccount("agy", rec.ID)
	r.Disabled = true
	reg.UpsertAccount(r)
	_ = vault.SaveRegistry(reg)

	if _, err := p.Switch(ctx, rec.ID, provider.SwitchOptions{Target: "cli", SkipDisabled: true}); err == nil {
		t.Fatal("expected Switch with SkipDisabled=true to reject disabled account")
	}
}
