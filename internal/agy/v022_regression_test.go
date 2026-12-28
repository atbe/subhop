package agy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

type unavailableToggleKeyring struct {
	available   bool
	data        []byte
	getErr      error
	setErr      error
	delErr      error
	setCalls    int
	deleteCalls int
}

func (u *unavailableToggleKeyring) Available() bool { return u.available }
func (u *unavailableToggleKeyring) IsCompact() bool { return false }
func (u *unavailableToggleKeyring) Get(context.Context) ([]byte, error) {
	if u.getErr != nil {
		return nil, u.getErr
	}
	if len(u.data) == 0 {
		return nil, ErrKeyringNotFound
	}
	return append([]byte(nil), u.data...), nil
}
func (u *unavailableToggleKeyring) Set(_ context.Context, payload []byte) error {
	u.setCalls++
	if u.setErr != nil {
		return u.setErr
	}
	u.data = append([]byte(nil), payload...)
	return nil
}
func (u *unavailableToggleKeyring) Delete(context.Context) error {
	u.deleteCalls++
	if u.delErr != nil {
		return u.delErr
	}
	u.data = nil
	return nil
}

func TestAgyRecoverJournalDoesNotWedgeOnUnavailableKeyringAndPreventsSplitBrain(t *testing.T) {
	ctx := context.Background()
	kr := &unavailableToggleKeyring{available: true}
	p, _ := newTestProvider(t, kr)

	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.a-sb", RefreshToken: "1//a-sb"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-sb1", "a@example.com"),
		IDTokenEmail: "a@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	_ = kr.Set(ctx, rawA)
	recA, err := p.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatal(err)
	}

	reg, _ := p.vault.LoadRegistry()
	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.b-sb", RefreshToken: "1//b-sb"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-sb2", "b@example.com"),
		IDTokenEmail: "b@example.com",
	}
	recB, err := p.storeTokenLocked(reg, tfB, "acct-b", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// 1. Keyring holds A (Get succeeds), but Set(B) fails with ErrKeyringUnavailable:
	//    Switch MUST abort & rollback cleanly (no keyring=A / file=B split-brain, no wedged journal).
	kr.setErr = ErrKeyringUnavailable
	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to abort instead of creating keyring=A / file=B split-brain")
	}
	gotFile, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	if !strings.Contains(string(gotFile), "a@example.com") {
		t.Fatalf("expected file rolled back to A, got %s", gotFile)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared (not wedged) on unavailable keyring rollback, got %+v err=%v", pending, err)
	}

	// 2. Crash recovery when keyring became completely unavailable (Existed=true and Existed=false):
	//    RecoverJournal MUST restore file and clear .journal-agy.json without wedging.
	bakA, _ := p.vault.SaveBackup("journal", "agy", rawA)
	kr.getErr = ErrKeyringUnavailable
	kr.setErr = ErrKeyringUnavailable
	kr.delErr = ErrKeyringUnavailable
	entry := store.JournalEntry{
		Provider:   "agy",
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_file", Path: p.agyPaths.CLITokenFile, Existed: true, BackupPath: bakA},
			{Surface: "agy_keyring", Existed: true, BackupPath: bakA},
		},
	}
	_ = p.vault.BeginJournal(entry)
	if err := p.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("RecoverJournal wedged on ErrKeyringUnavailable (Existed=true): %v", err)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared, got %+v err=%v", pending, err)
	}
}

func TestAgyRecoverJournalRollsForwardWhenRegistryCommitted(t *testing.T) {
	ctx := context.Background()
	kr := &unavailableToggleKeyring{available: false}
	p, _ := newTestProvider(t, kr)

	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.rf-a", RefreshToken: "1//rf-a"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-rf1", "rfa@example.com"),
		IDTokenEmail: "rfa@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	recA, err := p.CaptureLive(ctx, "rfa")
	if err != nil {
		t.Fatal(err)
	}

	reg, _ := p.vault.LoadRegistry()
	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.rf-b", RefreshToken: "1//rf-b"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-rf2", "rfb@example.com"),
		IDTokenEmail: "rfb@example.com",
	}
	rawB, _ := MarshalTokenFile(tfB)
	recB, err := p.storeTokenLocked(reg, tfB, "rfb", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawB, 0o600)

	bakA, _ := p.vault.SaveBackup("active", "agy", rawA)
	entry := store.JournalEntry{
		Provider:   "agy",
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{
				Surface:                  "agy_file",
				Path:                     p.agyPaths.CLITokenFile,
				Existed:                  true,
				BackupPath:               bakA,
				ExpectedAfterFingerprint: store.SHA256Hex(rawB),
			},
		},
	}
	_ = p.vault.BeginJournal(entry)
	if err := p.RecoverJournal(ctx, entry); err != nil {
		t.Fatalf("RecoverJournal roll-forward: %v", err)
	}
	gotFile, _ := os.ReadFile(p.agyPaths.CLITokenFile)
	if !strings.Contains(string(gotFile), "rfb@example.com") {
		t.Fatalf("expected RecoverJournal to roll forward on committed B, got %s", gotFile)
	}
}

func TestAgyFetchQuotaSurfacesRemote429WhenOlderCLIFailsAndReconcilesLive(t *testing.T) {
	ctx := context.Background()
	kr := &unavailableToggleKeyring{available: false}
	p, _ := newTestProvider(t, kr)

	// Fake older agy CLI (e.g. 1.5.20) exiting 2 on `usage --json`.
	fakeAgy := filepath.Join(t.TempDir(), "agy")
	if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	p.agyBin = fakeAgy

	now := time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }

	var seenAuth string
	var return429 bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		if return429 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, ":loadCodeAssist") {
			_, _ = w.Write([]byte(`{"cloudaicompanionProject":"proj-1","currentTier":{"id":"g1-pro-tier"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"groups":[{"name":"Gemini","buckets":[{"id":"gemini-5h","window":"5h","remainingFraction":0.75}]}]}`))
	}))
	defer srv.Close()
	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.prodBase = srv.URL + "/v1internal"
	p.quota.baseClient = srv.Client()

	tfOld := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.old-tok", RefreshToken: "1//rt-1", Expiry: now.Add(30 * time.Minute).Format(time.RFC3339)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-q1", "q@example.com"),
		IDTokenEmail: "q@example.com",
	}
	rawOld, _ := MarshalTokenFile(tfOld)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawOld, 0o600)
	rec, err := p.CaptureLive(ctx, "qacct")
	if err != nil {
		t.Fatal(err)
	}

	// Native agy updates live token to ya29.live-fresh.
	tfLive := tfOld
	tfLive.Token.AccessToken = "ya29.live-fresh"
	rawLive, _ := MarshalTokenFile(tfLive)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawLive, 0o600)

	// 1. Reconciles live token and fetches remote quota cleanly despite older CLI failing.
	snap, err := p.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce: %v", err)
	}
	if seenAuth != "Bearer ya29.live-fresh" {
		t.Fatalf("expected reconciled live access_token, got %q", seenAuth)
	}
	if snap.BindingRemPct == nil || *snap.BindingRemPct != 75.0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// 2. When fallback remote API returns 429, MUST surface HTTP 429 and record backoff (not mask with CLI exit 2!).
	return429 = true
	_, err = p.FetchQuotaWithForce(ctx, rec, true, true)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected HTTP 429 error to surface instead of CLI exit 2, got %v", err)
	}
	entry, ok, _ := p.cache.Peek(ctx, provider.CacheKey("agy", rec.ID))
	if !ok || entry.BackoffUntil == nil || !entry.BackoffUntil.After(now) {
		t.Fatalf("expected 429 Retry-After backoff recorded in UsageCache, got %+v", entry)
	}
}

func TestAgyFilteredIsolatedEnvSetsForceFileStorage(t *testing.T) {
	env := filteredIsolatedEnv([]string{"HOME=/real", "DBUS_SESSION_BUS_ADDRESS=unix:path=/bus", "PATH=/usr/bin"}, "/tmp/iso")
	hasForce := false
	hasGeminiHome := false
	for _, kv := range env {
		if kv == "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1" {
			hasForce = true
		}
		if kv == "GEMINI_HOME=/tmp/iso/.gemini" {
			hasGeminiHome = true
		}
		if strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS=") {
			t.Fatalf("DBUS_SESSION_BUS_ADDRESS must be stripped: %s", kv)
		}
	}
	if !hasForce || !hasGeminiHome {
		t.Fatalf("expected AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 and GEMINI_HOME in %v", env)
	}
	_ = errors.New
	_ = json.Marshal
}

func TestExtractExecTargetAndUnwrapHomebrewEnvPrefixWrapper(t *testing.T) {
	dir := t.TempDir()
	realBin := filepath.Join(dir, "cellar", "bin with spaces", "antigravity")
	if err := os.MkdirAll(filepath.Dir(realBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(realBin, []byte("\x7fELFfake-binary-payload"), 0o700); err != nil {
		t.Fatal(err)
	}

	wrapper := filepath.Join(dir, "agy")
	script := "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" FOO=bar exec -a agy \"" + realBin + "\" \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	wantRealBin, err := filepath.EvalSymlinks(realBin)
	if err != nil {
		wantRealBin = realBin
	}

	got, err := unwrapExecutable(wrapper)
	if err != nil {
		t.Fatalf("unwrapExecutable: %v", err)
	}
	if got != wantRealBin {
		t.Fatalf("expected unwrapped Homebrew target %q, got %q", wantRealBin, got)
	}

	// Relative path with leading env assignment also resolves cleanly.
	relWrapper := filepath.Join(dir, "agy-rel")
	relScript := "#!/bin/sh\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"./cellar/bin with spaces/antigravity\" \"$@\"\n"
	if err := os.WriteFile(relWrapper, []byte(relScript), 0o700); err != nil {
		t.Fatal(err)
	}
	gotRel, err := unwrapExecutable(relWrapper)
	if err != nil {
		t.Fatalf("unwrapExecutable relative: %v", err)
	}
	if gotRel != wantRealBin {
		t.Fatalf("expected relative target %q, got %q", wantRealBin, gotRel)
	}
}
