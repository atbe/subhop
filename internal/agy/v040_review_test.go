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

func TestAgySwitchCASGuardsAndKeyringFileDriftHeal(t *testing.T) {
	ctx := context.Background()
	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	seedAccount := func(sub, email, access, refresh, alias string) store.AccountRecord {
		t.Helper()
		tf := TokenFile{
			AuthMethod: AuthMethodConsumer,
			Token: OAuthToken{
				AccessToken:  access,
				RefreshToken: refresh,
				Expiry:       now.Add(2 * time.Hour).Format(time.RFC3339),
			},
			IDToken:      makeJWT(sub, email),
			IDTokenEmail: email,
		}
		raw, err := MarshalTokenFile(tf)
		if err != nil {
			t.Fatalf("MarshalTokenFile: %v", err)
		}
		if err := kr.Set(ctx, raw); err != nil {
			t.Fatalf("kr.Set: %v", err)
		}
		if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, raw, 0o600); err != nil {
			t.Fatalf("WriteFileAtomic: %v", err)
		}
		rec, err := p.CaptureLive(ctx, alias)
		if err != nil {
			t.Fatalf("CaptureLive(%s): %v", alias, err)
		}
		return rec
	}

	acct1 := seedAccount("sub-1", "one@example.com", "ya29.acct1", "1//rt-1", "one")
	acct2 := seedAccount("sub-2", "two@example.com", "ya29.acct2", "1//rt-2", "two")
	raw1, err := MarshalTokenFile(TokenFile{
		AuthMethod: AuthMethodConsumer,
		Token: OAuthToken{
			AccessToken:  "ya29.acct1-stale-refresh",
			RefreshToken: "1//rt-1",
			Expiry:       now.Add(1 * time.Hour).Format(time.RFC3339),
		},
		IDToken:      makeJWT("sub-1", "one@example.com"),
		IDTokenEmail: "one@example.com",
	})
	if err != nil {
		t.Fatalf("MarshalTokenFile stale: %v", err)
	}

	// Simulate file-only clobber: keyring still has acct2, token file overwritten with acct1.
	if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, raw1, 0o600); err != nil {
		t.Fatalf("clobber token file: %v", err)
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	live, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if live.MatchedID != acct2.ID || !live.KeyringFileDrift {
		t.Fatalf("expected keyring=%s with KeyringFileDrift=true, got %+v", acct2.ID, live)
	}

	// 1) ExpectVaultActiveID mismatch aborts cleanly without mutating file or registry.
	res, err := p.Switch(ctx, acct2.ID, provider.SwitchOptions{
		Target:              "cli",
		ExpectVaultActiveID: acct1.ID,
		ExpectLiveID:        acct2.ID,
	})
	if err != nil {
		t.Fatalf("Switch ExpectVaultActiveID mismatch: %v", err)
	}
	if res.Switched {
		t.Fatalf("expected CAS abort on ExpectVaultActiveID mismatch, got %+v", res)
	}
	liveAfterVaultCAS, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || !liveAfterVaultCAS.KeyringFileDrift {
		t.Fatalf("expected drift untouched on ExpectVaultActiveID mismatch, got %+v err=%v", liveAfterVaultCAS, err)
	}

	// 2) ExpectLiveID mismatch aborts cleanly without mutating file or registry.
	res, err = p.Switch(ctx, acct2.ID, provider.SwitchOptions{
		Target:              "cli",
		ExpectVaultActiveID: acct2.ID,
		ExpectLiveID:        acct1.ID,
	})
	if err != nil {
		t.Fatalf("Switch ExpectLiveID mismatch: %v", err)
	}
	if res.Switched {
		t.Fatalf("expected CAS abort on ExpectLiveID mismatch, got %+v", res)
	}
	liveAfterLiveCAS, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || !liveAfterLiveCAS.KeyringFileDrift {
		t.Fatalf("expected drift untouched on ExpectLiveID mismatch, got %+v err=%v", liveAfterLiveCAS, err)
	}

	// 3) Matching CAS guards repair file-only keyring drift back into sync.
	res, err = p.Switch(ctx, acct2.ID, provider.SwitchOptions{
		Target:              "cli",
		ExpectVaultActiveID: acct2.ID,
		ExpectLiveID:        acct2.ID,
	})
	if err != nil {
		t.Fatalf("Switch matching CAS: %v", err)
	}
	if !res.Switched {
		t.Fatalf("expected file-only keyring drift heal to report Switched=true, got %+v", res)
	}
	liveHealed, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil {
		t.Fatalf("InspectLive healed: %v", err)
	}
	if liveHealed.MatchedID != acct2.ID || liveHealed.KeyringFileDrift {
		t.Fatalf("expected healed live=%s with KeyringFileDrift=false, got %+v", acct2.ID, liveHealed)
	}
	diskRaw, err := os.ReadFile(p.agyPaths.CLITokenFile)
	if err != nil {
		t.Fatalf("ReadFile CLITokenFile: %v", err)
	}
	diskTF, err := ParseTokenFile(diskRaw)
	if err != nil {
		t.Fatalf("ParseTokenFile disk: %v", err)
	}
	if diskTF.Email() != "two@example.com" {
		t.Fatalf("expected disk token file restored to two@example.com, got %q", diskTF.Email())
	}
}
