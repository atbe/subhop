package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteFileAtomicAdvanceMtimeRapidWrites(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")

	prevMs, err := WriteFileAtomicAdvanceMtime(target, []byte(`{"step":0}`), 0o600, 0)
	if err != nil {
		t.Fatalf("initial write: %v", err)
	}
	if prevMs <= 0 {
		t.Fatalf("expected positive mtime, got %d", prevMs)
	}

	for i := 1; i <= 8; i++ {
		nextMs, err := WriteFileAtomicAdvanceMtime(target, []byte(`{"step":1}`), 0o600, prevMs)
		if err != nil {
			t.Fatalf("iteration %d failed: %v", i, err)
		}
		if nextMs <= prevMs {
			t.Fatalf("iteration %d: mtime did not advance (%d <= %d)", i, nextMs, prevMs)
		}
		// Never push file timestamps far into the future on normal clocks.
		if drift := nextMs - time.Now().UnixMilli(); drift > 250 {
			t.Fatalf("iteration %d: mtime pushed into future by %dms", i, drift)
		}
		if statMs := FileMtimeMilli(target); statMs != nextMs {
			t.Fatalf("iteration %d: stat mtime %d != returned %d", i, statMs, nextMs)
		}
		prevMs = nextMs
	}
}

func TestWriteFileAtomicAdvanceMtimeFarFutureFallback(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "future.json")

	farFuture := time.Now().Add(2 * time.Hour).UnixMilli()
	start := time.Now()
	nextMs, err := WriteFileAtomicAdvanceMtime(target, []byte(`{"ok":true}`), 0o600, farFuture)
	if err != nil {
		t.Fatalf("far-future write failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("far-future write blocked too long: %v", elapsed)
	}
	if nextMs <= farFuture {
		t.Fatalf("expected mtime > %d, got %d", farFuture, nextMs)
	}
}

func TestWriteFileAtomicAdvanceMtimeRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := WriteFileAtomicAdvanceMtime(linkPath, []byte("y"), 0o600, 0); err == nil {
		t.Fatal("expected symlink refusal")
	}
}

func TestRegistryActivationGenAndRebuild(t *testing.T) {
	v := openTestVault(t, true)

	reg := NewRegistry()
	recA := AccountRecord{ID: "acct_a", Provider: "agy", Email: "a@example.com", Fingerprint: "fp_a"}
	recB := AccountRecord{ID: "acct_b", Provider: "agy", Email: "b@example.com", Fingerprint: "fp_b"}
	reg.UpsertAccount(recA)
	reg.UpsertAccount(recB)

	// SetActive does NOT bump ActivationGen (benign no-op hint sync).
	reg.SetActive("agy", "acct_a")
	if got := reg.ActiveGen("agy"); got != 0 {
		t.Fatalf("SetActive unexpectedly bumped ActivationGen to %d", got)
	}

	// Activate bumps ActivationGen atomically with ActiveID/PreviousID.
	g1 := reg.Activate("agy", "acct_a")
	if g1 != 1 || reg.ActiveGen("agy") != 1 {
		t.Fatalf("Activate #1 gen = %d, want 1", g1)
	}
	g2 := reg.Activate("agy", "acct_b")
	if g2 != 2 || reg.Providers["agy"].ActiveID != "acct_b" || reg.Providers["agy"].PreviousID != "acct_a" {
		t.Fatalf("Activate #2 state = %+v gen=%d", reg.Providers["agy"], g2)
	}
	// Same-account re-activation still bumps ActivationGen.
	g3 := reg.Activate("agy", "acct_b")
	if g3 != 3 {
		t.Fatalf("same-account Activate gen = %d, want 3", g3)
	}

	if err := v.WriteSnapshot("agy", "acct_a", []byte(`{"id":"acct_a"}`)); err != nil {
		t.Fatal(err)
	}
	if err := v.WriteSnapshot("agy", "acct_b", []byte(`{"id":"acct_b"}`)); err != nil {
		t.Fatal(err)
	}
	if err := v.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	loaded, err := v.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if loaded.ActiveGen("agy") != 3 {
		t.Fatalf("loaded ActivationGen = %d, want 3", loaded.ActiveGen("agy"))
	}

	rebuilt, _, err := v.RebuildRegistry([]string{"agy"}, func(prov, id string, _ []byte) (AccountRecord, error) {
		return AccountRecord{ID: id, Provider: prov, Email: id + "@example.com", Fingerprint: "fp_" + id}, nil
	})
	if err != nil {
		t.Fatalf("RebuildRegistry: %v", err)
	}
	if rebuilt.ActiveGen("agy") != 3 {
		t.Fatalf("rebuilt ActivationGen = %d, want 3", rebuilt.ActiveGen("agy"))
	}
}
