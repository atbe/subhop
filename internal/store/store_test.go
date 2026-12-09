package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
)

func openTestVault(t *testing.T, encrypt bool) *Vault {
	t.Helper()
	tmp := t.TempDir()
	paths := config.ResolvePathsFor(tmp, filepath.Join(tmp, "vault"))
	settings := config.DefaultSettings()
	settings.EncryptSnapshots = encrypt
	v, err := OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func TestWriteFileAtomicAndSymlinkRejection(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "cred.json")
	if err := WriteFileAtomic(p, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	got, err := ReadFileNoFollow(p, 1024)
	if err != nil {
		t.Fatalf("ReadFileNoFollow: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("got %q", got)
	}

	if runtime.GOOS != "windows" {
		link := filepath.Join(tmp, "link.json")
		if err := os.Symlink(p, link); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomic(link, []byte("evil"), 0o600); err == nil {
			t.Fatal("expected WriteFileAtomic to reject symlink")
		}
		if _, err := ReadFileNoFollow(link, 1024); err == nil {
			t.Fatal("expected ReadFileNoFollow to reject symlink")
		}
	}
}

func TestVaultEncryptedSnapshotsAndMissingKeyFailClosed(t *testing.T) {
	tmp := t.TempDir()
	paths := config.ResolvePathsFor(tmp, filepath.Join(tmp, "vault"))
	settings := config.DefaultSettings()
	settings.EncryptSnapshots = true

	v, err := OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	secret := []byte(`{"token":"synthetic-canary-secret-1234"}`)
	if err := v.WriteSnapshot("claude", "acct_1", secret); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}

	// Verify ciphertext on disk does not contain plaintext secret.
	rawOnDisk, err := os.ReadFile(filepath.Join(paths.AccountsDir, "claude", "acct_1.enc"))
	if err != nil {
		t.Fatalf("ReadFile .enc: %v", err)
	}
	if bytes.Contains(rawOnDisk, []byte("synthetic-canary-secret-1234")) {
		t.Fatal("plaintext secret leaked to encrypted snapshot on disk")
	}

	got, err := v.ReadSnapshot("claude", "acct_1")
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("ReadSnapshot mismatch")
	}
	_ = v.Close()

	// Remove encryption.key: reopening MUST fail closed with ErrMissingEncryptionKey.
	if err := os.Remove(paths.EncryptionKey); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVault(paths, settings); !errors.Is(err, ErrMissingEncryptionKey) {
		t.Fatalf("expected ErrMissingEncryptionKey, got %v", err)
	}
}

func TestJournalAndRefreshIntentAndGenerationReconcile(t *testing.T) {
	v := openTestVault(t, true)

	if ReconcileGeneration(2, 1) != 2 || ReconcileGeneration(1, 3) != 3 {
		t.Fatal("ReconcileGeneration did not pick max generation")
	}

	entry := JournalEntry{
		Provider:   "claude",
		TargetID:   "acct_b",
		OutgoingID: "acct_a",
		BackupGen:  1,
		JournalGen: 1,
		Phase:      "mutating",
		Surfaces: []SurfaceJournal{
			{Surface: "claude_creds", Path: "/tmp/c", Existed: true, BeforeFingerprint: "fp1"},
		},
	}
	if err := v.BeginJournal(entry); err != nil {
		t.Fatalf("BeginJournal: %v", err)
	}
	pending, err := v.PendingJournal()
	if err != nil || pending == nil || pending.TargetID != "acct_b" || len(pending.Surfaces) != 1 {
		t.Fatalf("PendingJournal = %+v, err=%v", pending, err)
	}
	if err := v.CommitJournal(); err != nil {
		t.Fatalf("CommitJournal: %v", err)
	}
	if p2, err := v.PendingJournal(); err != nil || p2 != nil {
		t.Fatalf("expected nil pending journal after commit, got %+v err=%v", p2, err)
	}

	intent := RefreshIntent{Provider: "claude", AccountID: "acct_a", BeforeFingerprint: "fp_old"}
	if err := v.WriteRefreshIntent(intent); err != nil {
		t.Fatalf("WriteRefreshIntent: %v", err)
	}
	gotIntent, err := v.ReadRefreshIntent("claude", "acct_a")
	if err != nil || gotIntent == nil || gotIntent.BeforeFingerprint != "fp_old" {
		t.Fatalf("ReadRefreshIntent = %+v err=%v", gotIntent, err)
	}
	if err := v.ClearRefreshIntent("claude", "acct_a"); err != nil {
		t.Fatalf("ClearRefreshIntent: %v", err)
	}
	if gone, err := v.ReadRefreshIntent("claude", "acct_a"); err != nil || gone != nil {
		t.Fatalf("expected nil intent after clear, got %+v err=%v", gone, err)
	}
}

func TestRegistryRebuildAndExportImportRoundTrip(t *testing.T) {
	v := openTestVault(t, true)
	now := time.Now().UTC().Truncate(time.Second)

	rec := AccountRecord{
		ID:          "acct_work",
		Provider:    "agy",
		Email:       "work@example.com",
		Alias:       "work",
		Fingerprint: "sha256:abc",
		Priority:    1,
		AddedAt:     now,
		LastUsedAt:  now,
	}
	if err := v.WriteSnapshot("agy", rec.ID, []byte(`{"email":"work@example.com"}`)); err != nil {
		t.Fatal(err)
	}
	if err := v.WriteSidecar("agy", rec.ID, "installation_id", []byte("uuid-1234")); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	reg.UpsertAccount(rec)
	reg.SetActive("agy", rec.ID)
	if err := v.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	// Delete registry.json and rebuild from authoritative snapshots.
	if err := os.Remove(v.Paths().RegistryFile); err != nil {
		t.Fatal(err)
	}
	rebuilt, warnings, err := v.RebuildRegistry([]string{"agy"}, func(prov, id string, _ []byte) (AccountRecord, error) {
		return AccountRecord{ID: id, Provider: prov, Email: "work@example.com", Fingerprint: "rebuilt"}, nil
	})
	if err != nil || len(warnings) != 0 || len(rebuilt.Accounts) != 1 {
		t.Fatalf("RebuildRegistry err=%v warnings=%v accts=%d", err, warnings, len(rebuilt.Accounts))
	}

	// Export encrypted bundle and import into a brand-new vault.
	bundlePath := filepath.Join(t.TempDir(), "export.subhop")
	pass := []byte("correct-horse-battery-staple")
	if err := ExportBundle(v, pass, bundlePath); err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	v2 := openTestVault(t, true)
	if _, err := ImportBundle(v2, []byte("wrong-pass"), bundlePath, false); err == nil {
		t.Fatal("expected import with wrong passphrase to fail")
	}
	n, err := ImportBundle(v2, pass, bundlePath, true)
	if err != nil || n != 1 {
		t.Fatalf("ImportBundle n=%d err=%v", n, err)
	}
	iid, err := v2.ReadSidecar("agy", "acct_work", "installation_id")
	if err != nil || string(iid) != "uuid-1234" {
		t.Fatalf("imported sidecar = %q err=%v", iid, err)
	}
}

func TestVaultBackupRetentionAndIDValidation(t *testing.T) {
	v := openTestVault(t, true)
	if err := v.ValidateID("../escape"); err == nil {
		t.Fatal("expected path traversal ID rejection")
	}
	if err := v.ValidateProvider("bad/prov"); err == nil {
		t.Fatal("expected invalid provider rejection")
	}
	for range 7 {
		rel, err := v.SaveBackup("active", "claude", []byte(`{"tok":"x"}`))
		if err != nil {
			t.Fatalf("SaveBackup: %v", err)
		}
		got, err := v.ReadBackup(rel)
		if err != nil || string(got) != `{"tok":"x"}` {
			t.Fatalf("ReadBackup %s: %q err=%v", rel, got, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	list, err := v.ListBackups("claude")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 5 {
		t.Fatalf("expected 5 retained backups, got %d", len(list))
	}
}

func TestPlaintextVaultMigrationAndRegistryOps(t *testing.T) {
	v := openTestVault(t, false)
	if err := v.WriteSnapshot("claude", "acct_plain", []byte(`{"a":1}`)); err != nil {
		t.Fatalf("WriteSnapshot plaintext: %v", err)
	}
	raw, err := v.ReadSnapshot("claude", "acct_plain")
	if err != nil || string(raw) != `{"a":1}` {
		t.Fatalf("ReadSnapshot plaintext = %q err=%v", raw, err)
	}
	ids, err := v.ListSnapshotIDs("claude")
	if err != nil || len(ids) != 1 || ids[0] != "acct_plain" {
		t.Fatalf("ListSnapshotIDs = %v err=%v", ids, err)
	}

	// Registry Upsert, SetActive (previous tracking), AccountsForProvider, RemoveAccount.
	reg := NewRegistry()
	reg.UpsertAccount(AccountRecord{ID: "acct_1", Provider: "claude", Email: "a@example.com"})
	reg.UpsertAccount(AccountRecord{ID: "acct_2", Provider: "claude", Email: "b@example.com"})
	reg.UpsertAccount(AccountRecord{ID: "acct_1", Provider: "claude", Email: "a@example.com", Alias: "main"})
	reg.SetActive("claude", "acct_1")
	reg.SetActive("claude", "acct_2")
	if reg.Providers["claude"].ActiveID != "acct_2" || reg.Providers["claude"].PreviousID != "acct_1" {
		t.Fatalf("unexpected provider state: %+v", reg.Providers["claude"])
	}
	if len(reg.AccountsForProvider("claude")) != 2 {
		t.Fatalf("expected 2 claude accounts")
	}
	if !reg.RemoveAccount("claude", "acct_1") || reg.Providers["claude"].PreviousID != "" {
		t.Fatalf("RemoveAccount did not clear previous ref: %+v", reg.Providers["claude"])
	}
	if err := v.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	// Reopen with encryption enabled: plaintext snapshot rejected unless allowPlaintext enabled.
	vEnc, err := OpenVault(v.Paths(), config.DefaultSettings())
	if err != nil {
		t.Fatalf("OpenVault encrypted over plaintext dir: %v", err)
	}
	defer func() { _ = vEnc.Close() }()
	if _, err := vEnc.ReadSnapshot("claude", "acct_plain"); !errors.Is(err, ErrPlaintextRejected) {
		t.Fatalf("expected ErrPlaintextRejected, got %v", err)
	}
	vEnc.SetAllowPlaintext(true)
	if got, err := vEnc.ReadSnapshot("claude", "acct_plain"); err != nil || string(got) != `{"a":1}` {
		t.Fatalf("ReadSnapshot with allowPlaintext = %q err=%v", got, err)
	}
	if err := vEnc.DeleteSnapshot("claude", "acct_plain"); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if err := vEnc.DeleteSidecar("claude", "acct_plain", "installation_id"); err != nil {
		t.Fatalf("DeleteSidecar missing: %v", err)
	}
}

func TestPerProviderNamespacedJournalsCoexist(t *testing.T) {
	v := openTestVault(t, true)
	jClaude := JournalEntry{Provider: "claude", TargetID: "c2", OutgoingID: "c1", Phase: "mutating"}
	jAgy := JournalEntry{Provider: "agy", TargetID: "a2", OutgoingID: "a1", Phase: "mutating"}
	if err := v.BeginJournal(jClaude); err != nil {
		t.Fatalf("BeginJournal claude: %v", err)
	}
	if err := v.BeginJournal(jAgy); err != nil {
		t.Fatalf("BeginJournal agy: %v", err)
	}

	all, err := v.PendingJournals()
	if err != nil || len(all) != 2 {
		t.Fatalf("PendingJournals = %+v err=%v", all, err)
	}
	pc, err := v.PendingJournalFor("claude")
	if err != nil || pc == nil || pc.TargetID != "c2" {
		t.Fatalf("PendingJournalFor claude = %+v err=%v", pc, err)
	}
	pa, err := v.PendingJournalFor("agy")
	if err != nil || pa == nil || pa.TargetID != "a2" {
		t.Fatalf("PendingJournalFor agy = %+v err=%v", pa, err)
	}

	// Committing claude's journal MUST NOT erase agy's journal!
	if err := v.CommitJournalFor("claude"); err != nil {
		t.Fatalf("CommitJournalFor claude: %v", err)
	}
	if pc2, err := v.PendingJournalFor("claude"); err != nil || pc2 != nil {
		t.Fatalf("expected claude journal cleared, got %+v err=%v", pc2, err)
	}
	if pa2, err := v.PendingJournalFor("agy"); err != nil || pa2 == nil || pa2.TargetID != "a2" {
		t.Fatalf("agy journal was clobbered by claude commit: %+v err=%v", pa2, err)
	}
	if err := v.CommitJournalFor("agy"); err != nil {
		t.Fatalf("CommitJournalFor agy: %v", err)
	}
}

func TestImportPurgeFailurePreservesExistingVault(t *testing.T) {
	// Create a valid 2-account export bundle.
	vSrc := openTestVault(t, true)
	regSrc := NewRegistry()
	for _, id := range []string{"acct_new1", "acct_new2"} {
		_ = vSrc.WriteSnapshot("agy", id, []byte(`{"id":"`+id+`"}`))
		regSrc.UpsertAccount(AccountRecord{ID: id, Provider: "agy", Email: id + "@example.com"})
	}
	_ = vSrc.SaveRegistry(regSrc)
	bundlePath := filepath.Join(t.TempDir(), "bundle.subhop")
	pass := []byte("strong-test-passphrase")
	if err := ExportBundle(vSrc, pass, bundlePath); err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	// Seed destination vault with an existing account.
	vDst := openTestVault(t, true)
	_ = vDst.WriteSnapshot("agy", "acct_keep", []byte(`{"keep":"precious"}`))
	regDst := NewRegistry()
	regDst.UpsertAccount(AccountRecord{ID: "acct_keep", Provider: "agy", Email: "keep@example.com"})
	_ = vDst.SaveRegistry(regDst)

	// Inject a write failure on the 2nd imported account by placing a directory at its target path.
	obstruct := filepath.Join(vDst.Paths().AccountsDir, "agy", "acct_new2.enc")
	if err := os.MkdirAll(obstruct, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := ImportBundle(vDst, pass, bundlePath, true); err == nil {
		t.Fatal("expected ImportBundle --purge to fail on obstructed snapshot path")
	}

	// Existing account and registry MUST still be 100% intact, and partial acct_new1 rolled back!
	keepSnap, err := vDst.ReadSnapshot("agy", "acct_keep")
	if err != nil || string(keepSnap) != `{"keep":"precious"}` {
		t.Fatalf("existing snapshot lost after failed purge import: %q err=%v", keepSnap, err)
	}
	afterReg, err := vDst.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry after failed purge import: %v", err)
	}
	if _, ok := afterReg.FindAccount("agy", "acct_keep"); !ok {
		t.Fatal("existing registry entry lost after failed purge import")
	}
	if _, err := vDst.ReadSnapshot("agy", "acct_new1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial acct_new1 snapshot was not rolled back: %v", err)
	}
}

func TestAccountRecordPriorityAndDisabledCompat(t *testing.T) {
	v := openTestVault(t, false)
	// Legacy registry JSON without priority or disabled fields loads cleanly with zero defaults.
	legacy := []byte(`{
  "schema_version": 1,
  "providers": {"agy": {"active_id": "a1"}},
  "accounts": [{"id": "a1", "provider": "agy", "email": "a1@example.com", "fingerprint": "fp1"}]
}`)
	if err := WriteFileAtomic(v.Paths().RegistryFile, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := v.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry legacy: %v", err)
	}
	rec, ok := reg.FindAccount("agy", "a1")
	if !ok || rec.Priority != 0 || rec.Disabled {
		t.Fatalf("unexpected legacy defaults: %+v ok=%v", rec, ok)
	}

	// Updating priority & disabled persists cleanly and round-trips.
	rec.Priority = 250
	rec.Disabled = true
	reg.UpsertAccount(rec)
	if err := v.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	reloaded, err := v.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry reloaded: %v", err)
	}
	got, ok := reloaded.FindAccount("agy", "a1")
	if !ok || got.Priority != 250 || !got.Disabled {
		t.Fatalf("expected priority=250 disabled=true, got %+v ok=%v", got, ok)
	}
}
