package codex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestClassifyOutgoingAllBranches(t *testing.T) {
	now := time.Now().UTC()
	aliceRaw := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-a1", now.Add(time.Hour))
	aliceAuth, _ := ParseAuthJSON(aliceRaw)
	aliceFP := CredentialFingerprint(aliceAuth, aliceRaw)
	aliceRec := store.AccountRecord{
		ID:          "alice-1",
		Provider:    ProviderName,
		Email:       "alice@example.com",
		Subject:     "user-alice",
		OrgID:       "acct-alice",
		Fingerprint: aliceFP,
	}
	aliceSnap := &Snapshot{
		AccountID:        aliceRec.ID,
		Email:            aliceRec.Email,
		Subject:          aliceRec.Subject,
		ChatGPTAccountID: aliceRec.OrgID,
		AuthJSON:         aliceRaw,
	}
	aliceSnap.RecordSpentAncestor("spent-fp-123")

	bobRec := store.AccountRecord{
		ID:          "bob-1",
		Provider:    ProviderName,
		Email:       "bob@example.com",
		Subject:     "user-bob",
		OrgID:       "acct-bob",
		Fingerprint: "bob-fp",
	}
	all := []store.AccountRecord{aliceRec, bobRec}

	if c := ClassifyOutgoing(nil, &aliceRec, aliceSnap, all); c.Class != ClassEmpty {
		t.Fatalf("nil live = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Corrupt: true}, &aliceRec, aliceSnap, all); c.Class != ClassCorrupt {
		t.Fatalf("corrupt = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: ParsedAuth{}}, &aliceRec, aliceSnap, all); c.Class != ClassWiped {
		t.Fatalf("wiped = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: aliceAuth, Fingerprint: aliceFP}, nil, nil, all); c.Class != ClassForeign {
		t.Fatalf("nil outgoing = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: aliceAuth, Fingerprint: "spent-fp-123"}, &aliceRec, aliceSnap, all); c.Class != ClassStaleAncestor {
		t.Fatalf("stale ancestor = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: aliceAuth, Fingerprint: aliceFP}, &aliceRec, aliceSnap, all); c.Class != ClassOwnBytes || !c.SafeToCapture() {
		t.Fatalf("own bytes = %+v", c)
	}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: aliceAuth, Fingerprint: "bob-fp"}, &aliceRec, aliceSnap, all); c.Class != ClassForeign {
		t.Fatalf("matches other account fp = %+v", c)
	}

	// Conflicting account ID -> ClassForeign.
	otherAuth := aliceAuth
	otherAuth.ChatGPTAccountID = "acct-stranger"
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: otherAuth, Fingerprint: "new-fp"}, &aliceRec, aliceSnap, all); c.Class != ClassForeign {
		t.Fatalf("conflicting acct id = %+v", c)
	}

	// Rotated token for Alice -> ClassOwnRotated.
	rotAuth := aliceAuth
	rotAuth.RefreshToken = "rt-a2"
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: rotAuth, Fingerprint: "new-alice-fp"}, &aliceRec, aliceSnap, all); c.Class != ClassOwnRotated || !c.SafeToCapture() {
		t.Fatalf("own rotated = %+v", c)
	}

	// Unverified (no overlapping identity claims).
	unverifiedAuth := ParsedAuth{AccessToken: "opaque-at"}
	if c := ClassifyOutgoing(&LiveCredentials{Found: true, Auth: unverifiedAuth, Fingerprint: "mystery-fp"}, &aliceRec, aliceSnap, all); c.Class != ClassUnverified {
		t.Fatalf("unverified = %+v", c)
	}
}

func TestWhamUsageParsingVariantsAndRetryAfter(t *testing.T) {
	// Top-level primary/secondary + window_minutes + millis reset timestamp.
	raw1 := map[string]any{
		"primary": map[string]any{
			"used_percent":   float64(15),
			"window_minutes": float64(300),
			"resets_at":      float64(1780000000000),
		},
		"secondary": map[string]any{
			"used_percent":   float64(40),
			"window_minutes": float64(10080),
			"resets_at":      "2026-07-01T00:00:00Z",
		},
	}
	b1 := parseWhamUsageBuckets(raw1)
	if len(b1) != 2 || b1[0].ID != "5h" || b1[0].RemainingPct != 85 || b1[1].ID != "7d" || b1[1].RemainingPct != 60 {
		t.Fatalf("unexpected primary/secondary buckets: %+v", b1)
	}

	// Flat usage fallback with used/limit and custom duration.
	raw2 := map[string]any{
		"usage": map[string]any{
			"used":                 float64(25),
			"limit":                float64(100),
			"limit_window_seconds": float64(3600),
			"reset_at":             "1780000000",
		},
	}
	b2 := parseWhamUsageBuckets(raw2)
	if len(b2) != 1 || b2[0].ID != "1h" || b2[0].RemainingPct != 75 {
		t.Fatalf("unexpected flat usage buckets: %+v", b2)
	}

	// parseRetryAfter seconds and HTTP-date.
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	if d := parseRetryAfter("90", now); d != 90*time.Second {
		t.Fatalf("parseRetryAfter seconds = %v", d)
	}
	httpDate := now.Add(3 * time.Minute).Format(http.TimeFormat)
	if d := parseRetryAfter(httpDate, now); d != 3*time.Minute {
		t.Fatalf("parseRetryAfter http-date = %v", d)
	}
	if d := parseRetryAfter("", now); d != 0 {
		t.Fatalf("parseRetryAfter empty = %v", d)
	}
}

func TestSwitchGuardsCorruptWipedForeignAndQuarantineSelfHeal(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC()
	p.now = func() time.Time { return now }

	authFile := filepath.Join(codexHome, "auth.json")
	aliceAuth := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-a1", now.Add(time.Hour))
	bobAuth := makeCodexAuthJSON("bob@example.com", "acct-bob", "user-bob", "plus", "", "rt-b1", now.Add(time.Hour))

	_ = os.WriteFile(authFile, aliceAuth, 0o600)
	aliceRec, err := p.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(authFile, bobAuth, 0o600)
	bobRec, err := p.CaptureLive(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt live auth.json blocks switch without --force, succeeds with --force + warning.
	_ = os.WriteFile(authFile, []byte("{corrupt"), 0o600)
	if _, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected corrupt auth.json to block switch without --force")
	}
	res, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{Force: true})
	if err != nil || !res.Switched || len(res.Warnings) == 0 {
		t.Fatalf("expected --force switch over corrupt auth.json with warning: res=%+v err=%v", res, err)
	}

	// Wiped live auth.json switches cleanly with warning and preserves Alice's snapshot.
	_ = os.WriteFile(authFile, []byte(`{"auth_mode":"chatgpt","tokens":{}}`), 0o600)
	resWiped, err := p.Switch(ctx, bobRec.ID, provider.SwitchOptions{})
	if err != nil || !resWiped.Switched || len(resWiped.Warnings) == 0 {
		t.Fatalf("expected switch over wiped live with warning: res=%+v err=%v", resWiped, err)
	}

	// Foreign live auth.json is quarantined to backup and switches cleanly.
	foreignAuth := makeCodexAuthJSON("stranger@example.com", "acct-stranger", "user-stranger", "free", "", "rt-stranger", now.Add(time.Hour))
	_ = os.WriteFile(authFile, foreignAuth, 0o600)
	resForeign, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{})
	if err != nil || !resForeign.Switched || len(resForeign.Warnings) == 0 {
		t.Fatalf("expected switch over foreign live with warning: res=%+v err=%v", resForeign, err)
	}

	// Quarantined account self-heals when live holds a newer verified rotated token for it.
	p.quarantineSlot(ctx, aliceRec.ID, "transient")
	aliceRot := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-a2-healed", now.Add(2*time.Hour))
	_ = os.WriteFile(authFile, aliceRot, 0o600)
	healedRes, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{})
	if err != nil || healedRes.Switched {
		t.Fatalf("expected quarantined account to self-heal and no-op: res=%+v err=%v", healedRes, err)
	}
	reg, _ := vault.LoadRegistry()
	aliceAfter, _ := reg.FindAccount(ProviderName, aliceRec.ID)
	if aliceAfter.Quarantined {
		t.Fatalf("expected alice quarantine cleared after self-heal")
	}

	// Disabled account remains manually switchable via explicit Switch with a warning (skipped by best/rotate).
	aliceAfter.Disabled = true
	reg.UpsertAccount(aliceAfter)
	_ = vault.SaveRegistry(reg)
	disRes, err := p.Switch(ctx, aliceRec.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("expected explicit Switch to disabled account to succeed, got %v", err)
	}
	if len(disRes.Warnings) == 0 || !strings.Contains(disRes.Warnings[0], "is disabled") {
		t.Fatalf("expected disabled warning on explicit Switch, got %+v", disRes.Warnings)
	}

	// Pending journal for another provider blocks codex switch.
	_ = vault.BeginJournal(store.JournalEntry{Provider: "claude", TargetID: "c1", Phase: "mutating"})
	if _, err := p.Switch(ctx, bobRec.ID, provider.SwitchOptions{}); err == nil || !strings.Contains(err.Error(), "unrecovered switch journal") {
		t.Fatalf("expected other-provider journal to block switch, got %v", err)
	}
	_ = vault.CommitJournalFor("claude")

	// Prepared journal is cleaned up automatically on RecoverJournal.
	prep := store.JournalEntry{Provider: ProviderName, TargetID: bobRec.ID, Phase: "prepared"}
	_ = vault.BeginJournal(prep)
	if err := p.RecoverJournal(ctx, prep); err != nil {
		t.Fatalf("RecoverJournal prepared: %v", err)
	}
}

func TestRefreshHTTPStatusesAnd401UsageRetry(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	p.now = func() time.Time { return now }

	var usageCount atomic.Int32
	var tokenMode atomic.Int32 // 0=ok, 1=429, 2=500, 3=empty-at

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/usage":
			if usageCount.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"rate_limit":{"primary_window":{"used_percent":10,"limit_window_seconds":18000}}}`))
		case "/token":
			switch tokenMode.Load() {
			case 1:
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
			case 2:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"server_error"}`))
			case 3:
				_, _ = w.Write([]byte(`{"access_token":""}`))
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  makeTestJWT(map[string]any{"exp": now.Add(time.Hour).Unix()}),
					"refresh_token": "rt-retried",
				})
			}
		}
	}))
	defer srv.Close()
	p.usageURL = srv.URL + "/usage"
	p.tokenURL = srv.URL + "/token"

	// 1. Valid access token gets 401 on usage -> refreshes once -> retries usage -> succeeds!
	authFile := filepath.Join(codexHome, "auth.json")
	raw1 := makeCodexAuthJSON("retry@example.com", "acct-retry", "user-retry", "pro", "", "rt-retry-0", now.Add(time.Hour))
	_ = os.WriteFile(authFile, raw1, 0o600)
	rec1, err := p.CaptureLive(ctx, "retry")
	if err != nil {
		t.Fatal(err)
	}
	qSnap, err := p.FetchQuota(ctx, rec1, true)
	if err != nil || usageCount.Load() != 2 || len(qSnap.Buckets) != 1 || qSnap.Buckets[0].RemainingPct != 90 {
		t.Fatalf("expected 401 refresh+retry success: snap=%+v hits=%d err=%v", qSnap, usageCount.Load(), err)
	}

	// 2. Refresh 429 returns RateLimitError and does NOT quarantine.
	tokenMode.Store(1)
	raw2 := makeCodexAuthJSON("rl@example.com", "acct-rl", "user-rl", "plus", "", "rt-rl-0", now.Add(-time.Hour))
	_ = os.WriteFile(authFile, raw2, 0o600)
	rec2, err := p.CaptureLive(ctx, "rl")
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.RefreshAccount(ctx, rec2.ID, false)
	var rle *RateLimitError
	if !errors.As(err, &rle) || rle.RetryAfter != 60*time.Second {
		t.Fatalf("expected RateLimitError(60s), got %v", err)
	}
	reg, _ := vault.LoadRegistry()
	if after2, _ := reg.FindAccount(ProviderName, rec2.ID); after2.Quarantined {
		t.Fatalf("429 must not quarantine slot")
	}

	// 3. Refresh 500 quarantines as uncertain.
	tokenMode.Store(2)
	if _, err := p.RefreshAccount(ctx, rec2.ID, false); err == nil {
		t.Fatalf("expected 500 error")
	}
	reg, _ = vault.LoadRegistry()
	if after2, _ := reg.FindAccount(ProviderName, rec2.ID); !after2.Quarantined {
		t.Fatalf("500 must quarantine slot")
	}
}

func TestRunIsolatedActiveDirectAndForeignSyncGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script fake codex binary")
	}
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC()
	p.now = func() time.Time { return now }

	authFile := filepath.Join(codexHome, "auth.json")
	aliceAuth := makeCodexAuthJSON("alice@example.com", "acct-alice", "user-alice", "pro", "", "rt-a1", now.Add(time.Hour))
	bobAuth := makeCodexAuthJSON("bob@example.com", "acct-bob", "user-bob", "plus", "", "rt-b1", now.Add(time.Hour))
	strangerAuth := makeCodexAuthJSON("stranger@example.com", "acct-stranger", "user-stranger", "free", "", "rt-stranger", now.Add(time.Hour))

	_ = os.WriteFile(authFile, aliceAuth, 0o600)
	aliceRec, err := p.CaptureLive(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(authFile, bobAuth, 0o600)
	bobRec, err := p.CaptureLive(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}

	// Create shared history dir to exercise shareHistory=true then shareHistory=false unlink.
	_ = os.MkdirAll(filepath.Join(codexHome, "sessions"), 0o700)

	fixtureDir := t.TempDir()
	strangerPath := filepath.Join(fixtureDir, "stranger.json")
	_ = os.WriteFile(strangerPath, strangerAuth, 0o600)

	fakeBin := filepath.Join(fixtureDir, "codex")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "write-stranger" ]; then
  cp %q "$CODEX_HOME/auth.json"
  exit 0
fi
if [ "$1" = "exit-42" ]; then
  exit 42
fi
echo "direct-codex-home:$CODEX_HOME"
exit 0
`, strangerPath)
	_ = os.WriteFile(fakeBin, []byte(script), 0o700)
	p.codexBin = fakeBin
	var outBuf bytes.Buffer
	p.stdout = &outBuf
	p.stderr = &outBuf

	// Active account (Bob) runs directly without isolated sessionDir.
	code, err := p.RunIsolated(ctx, bobRec, []string{"status"}, false)
	if err != nil || code != 0 {
		t.Fatalf("active direct RunIsolated: code=%d err=%v", code, err)
	}

	// Non-active account (Alice) with shareHistory=true links sessions, then foreign login inside session dir is rejected.
	code, err = p.RunIsolated(ctx, aliceRec, []string{"write-stranger"}, true)
	if err != nil || code != 0 {
		t.Fatalf("non-active RunIsolated: code=%d err=%v", code, err)
	}
	aliceSnap, _ := p.readSnapshot(aliceRec.ID)
	aliceAuthAfter, _ := aliceSnap.ParseAuth()
	if aliceAuthAfter.Email != "alice@example.com" {
		t.Fatalf("foreign login inside session dir overwrote alice snapshot!")
	}
	if _, err := os.Lstat(filepath.Join(p.sessionDirFor(aliceRec.ID), "sessions")); err != nil {
		t.Fatalf("expected sessions symlink when shareHistory=true: %v", err)
	}

	// Toggle shareHistory=false removes previously managed sessions symlink and propagates exit code 42.
	code, err = p.RunIsolated(ctx, aliceRec, []string{"exit-42"}, false)
	if err != nil || code != 42 {
		t.Fatalf("expected exit code 42, got code=%d err=%v", code, err)
	}
	if _, err := os.Lstat(filepath.Join(p.sessionDirFor(aliceRec.ID), "sessions")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected sessions symlink removed when shareHistory=false")
	}

	// Doctor checks with missing binary, expired token without refresh token, and OPENAI_API_KEY env warning.
	p.codexBin = "nonexistent-codex-bin-xyz"
	p.envLookup = func(k string) (string, bool) {
		switch k {
		case "CODEX_HOME":
			return codexHome, true
		case "OPENAI_API_KEY":
			return "sk-proj-envkey1234567890abcdef", true
		}
		return "", false
	}
	noRT := makeCodexAuthJSON("nort@example.com", "acct-nort", "user-nort", "plus", "", "", now.Add(-time.Hour))
	_ = os.WriteFile(authFile, noRT, 0o600)
	if _, err := p.CaptureLive(ctx, "nort"); err != nil {
		t.Fatal(err)
	}
	reg, _ := vault.LoadRegistry()
	checks := p.Doctor(ctx, reg)
	byName := make(map[string]provider.DoctorCheck, len(checks))
	for _, c := range checks {
		byName[c.Name] = c
	}
	if byName["codex.binary"].Status != "warn" {
		t.Fatalf("expected missing binary warn, got %+v", byName["codex.binary"])
	}
	if byName["codex.token_expiry"].Status != "warn" {
		t.Fatalf("expected expired access token without RT warn, got %+v", byName["codex.token_expiry"])
	}
	if byName["codex.duplicate_lineage"].Status != "warn" || !strings.Contains(byName["codex.duplicate_lineage"].Detail, "OPENAI_API_KEY") {
		t.Fatalf("expected OPENAI_API_KEY env warning, got %+v", byName["codex.duplicate_lineage"])
	}
}

func TestKeyringRollbackRecaptureAndIsolatedRefreshGuard(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC()
	p.now = func() time.Time { return now }

	if p.Name() != ProviderName || !p.SupportsRun() {
		t.Fatalf("unexpected Name=%q SupportsRun=%v", p.Name(), p.SupportsRun())
	}
	if (&RateLimitError{StatusCode: 429}).Error() == "" || (&RateLimitError{Message: "custom"}).Error() != "custom" {
		t.Fatalf("unexpected RateLimitError.Error()")
	}
	if accountDesc(store.AccountRecord{ID: "id1"}) != "id1" || accountDesc(store.AccountRecord{Email: "e@x.com", ID: "id1"}) != "e@x.com" {
		t.Fatalf("unexpected accountDesc")
	}

	// Exercise keyring mode writes + rollback of both keyring and file surfaces.
	_ = os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte("cli_auth_credentials_store = \"keyring\"\n"), 0o600)
	kr := newFakeKeyring(true)
	p.keyring = kr
	cp := p.codexPaths()

	a1 := makeCodexAuthJSON("a@example.com", "acct-a", "user-a", "pro", "", "rt-a1", now.Add(time.Hour))
	a2 := makeCodexAuthJSON("a@example.com", "acct-a", "user-a", "pro", "", "rt-a2", now.Add(2*time.Hour))
	b1 := makeCodexAuthJSON("b@example.com", "acct-b", "user-b", "plus", "", "rt-b1", now.Add(time.Hour))

	_ = kr.Set(ctx, cp.KeyringService, cp.KeyringAccount, a1)
	recA, err := p.CaptureLive(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	// Re-capture same account with rotated token -> bumps generation and records spent ancestor.
	_ = kr.Set(ctx, cp.KeyringService, cp.KeyringAccount, a2)
	recA2, err := p.CaptureLive(ctx, "")
	if err != nil || recA2.ID != recA.ID || recA2.Generation < 2 || recA2.Alias != "a" {
		t.Fatalf("re-capture same account: %+v err=%v", recA2, err)
	}

	_ = kr.Set(ctx, cp.KeyringService, cp.KeyringAccount, b1)
	recB, err := p.CaptureLive(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}

	// Switch B -> A in keyring mode succeeds and updates keyring.
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch in keyring mode: %v", err)
	}
	krAfter, err := kr.Get(ctx, cp.KeyringService, cp.KeyringAccount)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, _ := ParseAuthJSON(krAfter); parsed.Email != "a@example.com" {
		t.Fatalf("expected keyring updated to Alice, got %+v", parsed)
	}

	// Exercise rollbackSurfacesLocked for both existed=true (restore) and existed=false (delete).
	bakKR, _ := vault.SaveBackup("active", ProviderName, b1)
	tempFile := filepath.Join(codexHome, "temp-remove.json")
	_ = os.WriteFile(tempFile, a1, 0o600)
	if err := p.rollbackSurfacesLocked(ctx, cp, store.JournalEntry{
		Provider: ProviderName,
		Surfaces: []store.SurfaceJournal{
			{Surface: surfaceAuthFile, Path: tempFile, Existed: false},
			{Surface: surfaceKeyring, Path: cp.KeyringAccount, Existed: true, BackupPath: bakKR},
		},
	}); err != nil {
		t.Fatalf("rollbackSurfacesLocked: %v", err)
	}
	if _, err := os.Stat(tempFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected existed=false file removed during rollback")
	}
	if err := p.rollbackSurfacesLocked(ctx, cp, store.JournalEntry{
		Provider: ProviderName,
		Surfaces: []store.SurfaceJournal{
			{Surface: surfaceKeyring, Path: cp.KeyringAccount, Existed: false},
		},
	}); err != nil {
		t.Fatalf("rollbackSurfacesLocked keyring delete: %v", err)
	}
	if _, err := kr.Get(ctx, cp.KeyringService, cp.KeyringAccount); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("expected keyring entry deleted on existed=false rollback, got err=%v", err)
	}

	// Exercise flat-schema ApplyRefreshedTokens + id_token update.
	flat := []byte(`{"access_token":"old-at","refresh_token":"old-rt","extra_keep":true}`)
	flatRef, err := ApplyRefreshedTokens(flat, "new-at", "new-rt", "new-id", now)
	if err != nil {
		t.Fatalf("ApplyRefreshedTokens flat: %v", err)
	}
	if !strings.Contains(string(flatRef), `"id_token": "new-id"`) || !strings.Contains(string(flatRef), `"extra_keep": true`) {
		t.Fatalf("unexpected flat refreshed payload: %s", string(flatRef))
	}

	// Exercise isolated session lock blocking concurrent RefreshAccount.
	if err := os.MkdirAll(p.sessionDirFor(recB.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(p.sessionLockPath(recB.ID), nil, 0o600)
	if p.isIsolatedSessionRunning(recB.ID) {
		t.Fatalf("unlocked session lock file should not report running")
	}
}

func TestP1FixesRefreshIntentRecoveryForceSwitchAndJournalGenRollForward(t *testing.T) {
	p, _, vault, codexHome := newTestCodexProvider(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	p.now = func() time.Time { return now }

	authFile := filepath.Join(codexHome, "auth.json")
	a1 := makeCodexAuthJSON("p1@example.com", "acct-p1", "user-p1", "pro", "", "rt-p1-v1", now.Add(time.Hour))
	a2 := makeCodexAuthJSON("p1@example.com", "acct-p1", "user-p1", "pro", "", "rt-p1-v2", now.Add(2*time.Hour))
	a3 := makeCodexAuthJSON("p1@example.com", "acct-p1", "user-p1", "pro", "", "rt-p1-v3", now.Add(3*time.Hour))

	_ = os.WriteFile(authFile, a1, 0o600)
	rec, err := p.CaptureLive(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}

	// P1 #3: Surviving RefreshIntent whose BeforeFingerprint is older than the already-saved
	// vault successor must recover cleanly without quarantining!
	if err := vault.WriteRefreshIntent(store.RefreshIntent{
		Provider:          ProviderName,
		AccountID:         rec.ID,
		StartedAt:         now.Add(-time.Minute),
		BeforeFingerprint: "older-predecessor-fp",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RefreshAccount(ctx, rec.ID, true); err != nil {
		t.Fatalf("expected surviving intent with saved successor to recover cleanly, got %v", err)
	}
	if intent, _ := vault.ReadRefreshIntent(ProviderName, rec.ID); intent != nil {
		t.Fatalf("expected recovered RefreshIntent to be cleared")
	}
	reg, _ := vault.LoadRegistry()
	if after, _ := reg.FindAccount(ProviderName, rec.ID); after.Quarantined {
		t.Fatalf("recovered intent must not quarantine account")
	}

	// P1 #4a: Forced switch to the same account after native live rotation must capture
	// and preserve the rotated token (a2), NEVER overwriting live with stale a1!
	_ = os.WriteFile(authFile, a2, 0o600)
	if _, err := p.Switch(ctx, rec.ID, provider.SwitchOptions{Force: true}); err != nil {
		t.Fatalf("forced self-switch after rotation: %v", err)
	}
	liveAfterForce, _ := os.ReadFile(authFile)
	parsedForce, _ := ParseAuthJSON(liveAfterForce)
	if parsedForce.RefreshToken != "rt-p1-v2" {
		t.Fatalf("forced self-switch reinstalled spent token! got rt=%q want rt-p1-v2", parsedForce.RefreshToken)
	}

	// P1 #4b: RecoverJournal rolls forward via JournalGen even when native Codex rotated
	// the live token (a2 -> a3) after SaveRegistry committed!
	reg, _ = vault.LoadRegistry()
	commitGen := reg.Activate(ProviderName, rec.ID)
	_ = vault.SaveRegistry(reg)
	_ = os.WriteFile(authFile, a3, 0o600)
	bakOld, _ := vault.SaveBackup("active", ProviderName, a1)
	je := store.JournalEntry{
		Provider:   ProviderName,
		TargetID:   rec.ID,
		OutgoingID: rec.ID,
		JournalGen: int64(commitGen),
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{{
			Surface:                  surfaceAuthFile,
			Path:                     authFile,
			Existed:                  true,
			BackupPath:               bakOld,
			BeforeFingerprint:        rec.Fingerprint,
			ExpectedAfterFingerprint: "some-pre-rotation-target-fp",
		}},
	}
	_ = vault.BeginJournal(je)
	if err := p.RecoverJournal(ctx, je); err != nil {
		t.Fatalf("RecoverJournal roll-forward via JournalGen: %v", err)
	}
	liveAfterRec, _ := os.ReadFile(authFile)
	parsedRec, _ := ParseAuthJSON(liveAfterRec)
	if parsedRec.RefreshToken != "rt-p1-v3" {
		t.Fatalf("RecoverJournal rolled back a committed switch! got rt=%q want rt-p1-v3", parsedRec.RefreshToken)
	}

	// P1 #2: API-key login inside an OAuth isolated session dir must NOT replace OAuth snapshot.
	sessDir := p.sessionDirFor(rec.ID)
	_ = os.MkdirAll(sessDir, 0o700)
	sessAuth := filepath.Join(sessDir, "auth.json")
	_ = os.WriteFile(sessAuth, makeAPIKeyAuthJSON("sk-proj-roguekey1234567890abcdef"), 0o600)
	if err := p.syncBackSessionCredentials(ctx, rec.ID, sessAuth, ""); err != nil {
		t.Fatalf("syncBackSessionCredentials: %v", err)
	}
	snapCheck, _ := p.readSnapshot(rec.ID)
	authCheck, _ := snapCheck.ParseAuth()
	if authCheck.IsAPIKeyMode() {
		t.Fatalf("API-key login inside isolated session replaced OAuth snapshot!")
	}
}

func TestAuditP1FixesWorkspaceCollisionSpentCaptureAndStorageModes(t *testing.T) {
	p, _, _, codexHome := newTestCodexProvider(t)
	p.keyring = nil
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	p.now = func() time.Time { return now }

	// 1. Two ChatGPT workspaces sharing one email but different chatgpt_account_id must NOT collide.
	authFile := filepath.Join(codexHome, "auth.json")
	rawWS1 := makeCodexAuthJSON("shared@example.com", "org-workspace-1", "sub-1", "plus", "", "rt-ws1", now.Add(time.Hour))
	_ = os.WriteFile(authFile, rawWS1, 0o600)
	rec1, err := p.CaptureLive(ctx, "ws1")
	if err != nil {
		t.Fatalf("CaptureLive ws1: %v", err)
	}
	rawWS2 := makeCodexAuthJSON("shared@example.com", "org-workspace-2", "sub-1", "team", "", "rt-ws2", now.Add(time.Hour))
	_ = os.WriteFile(authFile, rawWS2, 0o600)
	rec2, err := p.CaptureLive(ctx, "ws2")
	if err != nil {
		t.Fatalf("CaptureLive ws2: %v", err)
	}
	if rec1.ID == rec2.ID {
		t.Fatalf("two workspaces sharing email collided onto the same slot %q", rec1.ID)
	}

	// 2. Recapturing a known spent ancestor token must be rejected instead of overwriting the successor.
	rawWS2New := makeCodexAuthJSON("shared@example.com", "org-workspace-2", "sub-1", "team", "", "rt-ws2-rotated", now.Add(2*time.Hour))
	_ = os.WriteFile(authFile, rawWS2New, 0o600)
	if _, err := p.CaptureLive(ctx, ""); err != nil {
		t.Fatalf("CaptureLive rotated ws2: %v", err)
	}
	_ = os.WriteFile(authFile, rawWS2, 0o600)
	if _, err := p.CaptureLive(ctx, ""); err == nil || !strings.Contains(err.Error(), "spent ancestor") {
		t.Fatalf("expected spent ancestor rejection, got err=%v", err)
	}

	// 3. Explicit keyring mode with unavailable keyring and explicit ephemeral mode must refuse persistent switch.
	cfgFile := filepath.Join(codexHome, "config.toml")
	_ = os.WriteFile(cfgFile, []byte("cli_auth_credentials_store = \"keyring\"\n"), 0o600)
	if _, err := p.Switch(ctx, rec1.ID, provider.SwitchOptions{}); err == nil || !strings.Contains(err.Error(), "keyring is unavailable") {
		t.Fatalf("expected keyring-unavailable error in explicit keyring mode, got %v", err)
	}
	_ = os.WriteFile(cfgFile, []byte("cli_auth_credentials_store = \"ephemeral\"\n"), 0o600)
	if _, err := p.Switch(ctx, rec1.ID, provider.SwitchOptions{}); err == nil || !strings.Contains(err.Error(), "ephemeral") {
		t.Fatalf("expected ephemeral refusal error, got %v", err)
	}
}
