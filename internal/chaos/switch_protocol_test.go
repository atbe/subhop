package chaos

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

// TestChaosSwitchProtocolFaultInjectionBeforeMidPostSaveRegistry replays the
// SwitchProtocol.tla crash/fault windows:
//   - Mid live write (after .credentials.json written, before ~/.claude.json written)
//   - Before SaveRegistry (all live surfaces written, SaveRegistry fails)
//   - Crash mid-switch before SaveRegistry (RecoverJournal rolls back to outgoing slot)
//   - Crash post-SaveRegistry before journal commit (RecoverJournal rolls forward to target)
//
// Invariants checked: NoUnjournaledSplitBrain, NoSlotPoisoning, preservation of
// mcpOAuth and non-oauthAccount global config keys.
func TestChaosSwitchProtocolFaultInjectionBeforeMidPostSaveRegistry(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)
	futureExp := env.clock.Now().Add(2 * time.Hour).UnixMilli()
	refExp := env.clock.Now().Add(30 * 24 * time.Hour).UnixMilli()

	mcpOAuth := map[string]any{"mcp-server-1": map[string]any{"token": "keep-mcp-secret"}}
	extraCfg := map[string]any{"theme": "dark", "customSetting": 42}

	// Capture Account A and Account B into the vault, leaving A active on disk.
	oauthB := claude.OAuthCredential{
		AccessToken:           "sk-ant-oat01-slot-b-v1",
		RefreshToken:          "sk-ant-ort01-slot-b-v1",
		ExpiresAt:             futureExp,
		RefreshTokenExpiresAt: refExp,
		Scopes:                []string{"user:profile", "user:inference"},
		SubscriptionType:      "max",
		AccountUUID:           "uuid-b",
		OrganizationUUID:      "org-b",
		EmailAddress:          "b@example.com",
	}
	acctB := claude.OAuthAccount{
		AccountUUID:      "uuid-b",
		EmailAddress:     "b@example.com",
		OrganizationUUID: "org-b",
		OrganizationName: "OrgB",
	}
	env.writeLive(t, oauthB, acctB, map[string]any{"mcpOAuth": mcpOAuth}, extraCfg)
	recB, err := env.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	oauthA := claude.OAuthCredential{
		AccessToken:           "sk-ant-oat01-slot-a-v1",
		RefreshToken:          "sk-ant-ort01-slot-a-v1",
		ExpiresAt:             futureExp,
		RefreshTokenExpiresAt: refExp,
		Scopes:                []string{"user:profile", "user:inference"},
		SubscriptionType:      "max",
		AccountUUID:           "uuid-a",
		OrganizationUUID:      "org-a",
		EmailAddress:          "a@example.com",
	}
	acctA := claude.OAuthAccount{
		AccountUUID:      "uuid-a",
		EmailAddress:     "a@example.com",
		OrganizationUUID: "org-a",
		OrganizationName: "OrgA",
	}
	env.writeLive(t, oauthA, acctA, map[string]any{"mcpOAuth": mcpOAuth}, extraCfg)
	recA, err := env.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// 1. Mid-write fault: .credentials.json writes B, then ~/.claude.json fails.
	//    Switch must roll back .credentials.json to A, preserve mcpOAuth + extraCfg,
	//    clear the journal, and keep ActiveID=A.
	env.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == env.cp.GlobalConfig {
			return errors.New("injected disk full on global config")
		}
		return store.WriteFileAtomic(path, data, perm)
	})
	if _, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to fail on injected GlobalConfig write fault")
	}
	env.prov.SetWriteFileAtomic(nil)

	gotOAuth, gotCredDoc := env.readLiveTokens(t)
	gotAcct, gotCfgDoc := env.readLiveGlobalConfig(t)
	if gotOAuth.RefreshToken != oauthA.RefreshToken || gotAcct.AccountUUID != acctA.AccountUUID {
		t.Fatalf("mid-write rollback failed: live oauth=%q acct=%q", gotOAuth.RefreshToken, gotAcct.AccountUUID)
	}
	if _, ok := gotCredDoc["mcpOAuth"]; !ok {
		t.Fatal("mid-write rollback clobbered mcpOAuth")
	}
	if gotCfgDoc["theme"] != "dark" {
		t.Fatalf("mid-write rollback clobbered non-oauthAccount config key: %+v", gotCfgDoc)
	}
	if pending, err := env.vault.PendingJournalFor(claude.ProviderName); err != nil || pending != nil {
		t.Fatalf("expected journal cleared after mid-write rollback, got %+v err=%v", pending, err)
	}

	// 2. Pre-SaveRegistry fault: both live files are written with B, then SaveRegistry fails.
	//    Switch must roll back BOTH live surfaces to A and clear the journal.
	env.vault.SetBeforeSaveRegistryHook(func() error {
		return errors.New("injected SaveRegistry I/O error")
	})
	if _, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected Switch to fail on injected SaveRegistry fault")
	}
	env.vault.SetBeforeSaveRegistryHook(nil)

	gotOAuth, _ = env.readLiveTokens(t)
	gotAcct, _ = env.readLiveGlobalConfig(t)
	if gotOAuth.RefreshToken != oauthA.RefreshToken || gotAcct.AccountUUID != acctA.AccountUUID {
		t.Fatalf("pre-SaveRegistry rollback failed: live oauth=%q acct=%q", gotOAuth.RefreshToken, gotAcct.AccountUUID)
	}
	reg, err := env.vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if reg.Providers[claude.ProviderName].ActiveID != recA.ID {
		t.Fatalf("expected ActiveID=%q after SaveRegistry fault, got %q", recA.ID, reg.Providers[claude.ProviderName].ActiveID)
	}
	if pending, err := env.vault.PendingJournalFor(claude.ProviderName); err != nil || pending != nil {
		t.Fatalf("expected journal cleared after SaveRegistry rollback, got %+v err=%v", pending, err)
	}

	// 3. Post-SaveRegistry crash (before CommitJournalFor): SaveRegistry commits ActiveID=B,
	//    live has B, and CommitJournalFor fails leaving .journal-claude.json on disk.
	//    RecoverJournal MUST roll FORWARD (keeping B) and clear the journal.
	env.vault.SetBeforeCommitJournalHook(func(prov string) error {
		if prov == claude.ProviderName {
			return errors.New("injected crash before journal cleanup")
		}
		return nil
	})
	res, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch should succeed with warning when only journal cleanup fails: %v", err)
	}
	if !res.Switched || len(res.Warnings) == 0 {
		t.Fatalf("expected Switched=true and journal cleanup warning, got %+v", res)
	}
	env.vault.SetBeforeCommitJournalHook(nil)

	pending, err := env.vault.PendingJournalFor(claude.ProviderName)
	if err != nil || pending == nil {
		t.Fatalf("expected pending journal left after post-SaveRegistry crash, got %+v err=%v", pending, err)
	}
	if err := env.prov.RecoverJournal(ctx, *pending); err != nil {
		t.Fatalf("RecoverJournal roll-forward failed: %v", err)
	}
	if pAfter, err := env.vault.PendingJournalFor(claude.ProviderName); err != nil || pAfter != nil {
		t.Fatalf("expected journal cleared after roll-forward, got %+v err=%v", pAfter, err)
	}
	gotOAuth, _ = env.readLiveTokens(t)
	gotAcct, _ = env.readLiveGlobalConfig(t)
	if gotOAuth.RefreshToken != oauthB.RefreshToken || gotAcct.AccountUUID != acctB.AccountUUID {
		t.Fatalf("RecoverJournal must roll forward to B, got oauth=%q acct=%q", gotOAuth.RefreshToken, gotAcct.AccountUUID)
	}

	// 4. Crash mid-switch BEFORE SaveRegistry (live partially mutated to A creds while
	//    registry still says ActiveID=B and .claude.json still says B):
	//    RecoverJournal MUST roll BACK to B and clear journal (NoUnjournaledSplitBrain).
	credRawB, err := os.ReadFile(env.cp.CredentialsFile)
	if err != nil {
		t.Fatalf("read B creds: %v", err)
	}
	cfgRawB, err := os.ReadFile(env.cp.GlobalConfig)
	if err != nil {
		t.Fatalf("read B config: %v", err)
	}
	bakCredB, err := env.vault.SaveBackup("active", claude.ProviderName, credRawB)
	if err != nil {
		t.Fatalf("SaveBackup cred B: %v", err)
	}
	bakCfgB, err := env.vault.SaveBackup("active", claude.ProviderName, cfgRawB)
	if err != nil {
		t.Fatalf("SaveBackup cfg B: %v", err)
	}
	// Simulate SwitchWriteCred writing A to .credentials.json then crashing before SwitchCommitMeta.
	env.writeLive(t, oauthA, acctB, map[string]any{"mcpOAuth": mcpOAuth}, extraCfg)
	crashEntry := store.JournalEntry{
		Provider:   claude.ProviderName,
		TargetID:   recA.ID,
		OutgoingID: recB.ID,
		BackupGen:  recB.Generation,
		JournalGen: recB.Generation,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{
				Surface:                  "claude_creds",
				Path:                     env.cp.CredentialsFile,
				Existed:                  true,
				BackupPath:               bakCredB,
				BeforeFingerprint:        recB.Fingerprint,
				ExpectedAfterFingerprint: recA.Fingerprint,
			},
			{
				Surface:    "claude_config",
				Path:       env.cp.GlobalConfig,
				Existed:    true,
				BackupPath: bakCfgB,
			},
		},
	}
	if err := env.vault.BeginJournal(crashEntry); err != nil {
		t.Fatalf("BeginJournal crashEntry: %v", err)
	}
	if err := env.prov.RecoverJournal(ctx, crashEntry); err != nil {
		t.Fatalf("RecoverJournal roll-back failed: %v", err)
	}
	gotOAuth, _ = env.readLiveTokens(t)
	gotAcct, _ = env.readLiveGlobalConfig(t)
	if gotOAuth.RefreshToken != oauthB.RefreshToken || gotAcct.AccountUUID != acctB.AccountUUID {
		t.Fatalf("RecoverJournal must roll back to B, got oauth=%q acct=%q", gotOAuth.RefreshToken, gotAcct.AccountUUID)
	}
	if pAfter, err := env.vault.PendingJournalFor(claude.ProviderName); err != nil || pAfter != nil {
		t.Fatalf("expected journal cleared after roll-back, got %+v err=%v", pAfter, err)
	}
}

// TestChaosSwitchProtocolStaleTokenRollbackPrevention replays the SwitchProtocol.tla
// trace where a switch A -> B crashes at gen 1, an intervening refresh advances A's
// vault snapshot to gen 2, and RecoverJournal rolls back to A.
//
// Invariant checked: LiveCredentialFresh & NoLostRefreshToken (bestGen = max(backupGen, journalGen) = 2;
// recovery MUST install A's gen-2 token, NEVER the spent gen-1 pre-switch backup).
func TestChaosSwitchProtocolStaleTokenRollbackPrevention(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "sk-ant-oat01-slot-a-gen2",
			"refresh_token": "sk-ant-ort01-slot-a-gen2",
			"expires_in": 3600
		}`))
	}))
	defer srv.Close()
	env.prov.SetEndpoints(srv.URL+"/token", "", "", "")
	env.prov.SetHTTPClient(srv.Client())

	pastExp := env.clock.Now().Add(-5 * time.Minute).UnixMilli()
	futureExp := env.clock.Now().Add(2 * time.Hour).UnixMilli()

	// Seed B and A (A has expired access token at gen 1 so RefreshAccount rotates it to gen 2).
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-slot-b-gen1",
			RefreshToken: "sk-ant-ort01-slot-b-gen1",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-rb-b",
			EmailAddress: "rbb@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-rb-b", EmailAddress: "rbb@example.com"},
		nil, nil,
	)
	recB, err := env.prov.CaptureLive(ctx, "rb-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-slot-a-gen1",
			RefreshToken: "sk-ant-ort01-slot-a-gen1",
			ExpiresAt:    pastExp,
			AccountUUID:  "uuid-rb-a",
			EmailAddress: "rba@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-rb-a", EmailAddress: "rba@example.com"},
		nil, nil,
	)
	recA, err := env.prov.CaptureLive(ctx, "rb-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// Capture A's gen-1 backup and simulate a crashed mid-switch A -> B.
	rawCredA1, err := os.ReadFile(env.cp.CredentialsFile)
	if err != nil {
		t.Fatalf("read A gen1 creds: %v", err)
	}
	rawCfgA1, err := os.ReadFile(env.cp.GlobalConfig)
	if err != nil {
		t.Fatalf("read A gen1 cfg: %v", err)
	}
	bakCredA1, err := env.vault.SaveBackup("active", claude.ProviderName, rawCredA1)
	if err != nil {
		t.Fatalf("SaveBackup A1 cred: %v", err)
	}
	bakCfgA1, err := env.vault.SaveBackup("active", claude.ProviderName, rawCfgA1)
	if err != nil {
		t.Fatalf("SaveBackup A1 cfg: %v", err)
	}
	// Live credentials file got overwritten with B before crash.
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-slot-b-gen1",
			RefreshToken: "sk-ant-ort01-slot-b-gen1",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-rb-b",
			EmailAddress: "rbb@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-rb-a", EmailAddress: "rba@example.com"},
		nil, nil,
	)
	journal := store.JournalEntry{
		Provider:   claude.ProviderName,
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		BackupGen:  recA.Generation,
		JournalGen: recA.Generation,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{
				Surface:                  "claude_creds",
				Path:                     env.cp.CredentialsFile,
				Existed:                  true,
				BackupPath:               bakCredA1,
				BeforeFingerprint:        recA.Fingerprint,
				ExpectedAfterFingerprint: recB.Fingerprint,
			},
			{
				Surface:    "claude_config",
				Path:       env.cp.GlobalConfig,
				Existed:    true,
				BackupPath: bakCfgA1,
			},
		},
	}
	if err := env.vault.BeginJournal(journal); err != nil {
		t.Fatalf("BeginJournal: %v", err)
	}

	// Intervening refresh rotates A in vault from gen 1 -> gen 2 while journal is pending.
	refreshedSnap, err := env.prov.RefreshAccount(ctx, recA.ID, false)
	if err != nil {
		t.Fatalf("RefreshAccount A: %v", err)
	}
	if refreshedSnap.Generation != 2 {
		t.Fatalf("expected refreshed snapshot generation 2, got %d", refreshedSnap.Generation)
	}

	// RecoverJournal rolls back to A and MUST reconcile max(vaultGen=2, journalGen=1)=2.
	if err := env.prov.RecoverJournal(ctx, journal); err != nil {
		t.Fatalf("RecoverJournal: %v", err)
	}
	gotOAuth, _ := env.readLiveTokens(t)
	if gotOAuth.RefreshToken != "sk-ant-ort01-slot-a-gen2" || gotOAuth.AccessToken != "sk-ant-oat01-slot-a-gen2" {
		t.Fatalf("stale token rollback violation: expected gen-2 token, got rt=%q at=%q", gotOAuth.RefreshToken, gotOAuth.AccessToken)
	}
}

// TestChaosSwitchProtocolConcurrentSwitchAndRefreshRace replays concurrent
// RefreshAccount(A) + Switch(B)/Switch(A) against a strict single-use OAuth
// server, plus concurrent stale-lock takeover serialization via .takeover mutex.
//
// Invariants checked: MutualExclusion, NoLostRefreshToken, LiveCredentialFresh,
// NoFreshLockStolen.
func TestChaosSwitchProtocolConcurrentSwitchAndRefreshRace(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)

	var (
		mu              sync.Mutex
		activeRT        = "sk-ant-ort01-race-a-gen1"
		spentTokens     = map[string]bool{}
		tokenLost       atomic.Bool
		refreshRequests atomic.Int32
		postArrived     = make(chan struct{})
		releasePost     = make(chan struct{})
		postOnce        sync.Once
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.Unmarshal(body, &req)
		refreshRequests.Add(1)

		// Hold first POST briefly so concurrent Switch goroutines overlap with in-flight HTTP.
		postOnce.Do(func() {
			close(postArrived)
			<-releasePost
		})

		mu.Lock()
		defer mu.Unlock()
		if spentTokens[req.RefreshToken] || req.RefreshToken != activeRT {
			tokenLost.Store(true)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		spentTokens[req.RefreshToken] = true
		activeRT = "sk-ant-ort01-race-a-gen2"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "sk-ant-oat01-race-a-gen2",
			"refresh_token": "sk-ant-ort01-race-a-gen2",
			"expires_in": 3600
		}`))
	}))
	defer srv.Close()
	env.prov.SetEndpoints(srv.URL+"/token", "", "", "")
	env.prov.SetHTTPClient(srv.Client())

	pastExp := env.clock.Now().Add(-5 * time.Minute).UnixMilli()
	futureExp := env.clock.Now().Add(2 * time.Hour).UnixMilli()

	// Seed A (expired access token) and B (fresh). Leave B active so RefreshAccount(A)
	// runs while Switch(A) races to activate A concurrently.
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-race-a-gen1",
			RefreshToken: "sk-ant-ort01-race-a-gen1",
			ExpiresAt:    pastExp,
			AccountUUID:  "uuid-race-a",
			EmailAddress: "racea@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-race-a", EmailAddress: "racea@example.com"},
		nil, nil,
	)
	recA, err := env.prov.CaptureLive(ctx, "race-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-race-b-gen1",
			RefreshToken: "sk-ant-ort01-race-b-gen1",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-race-b",
			EmailAddress: "raceb@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-race-b", EmailAddress: "raceb@example.com"},
		nil, nil,
	)
	recB, err := env.prov.CaptureLive(ctx, "race-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	// Launch two competing RefreshAccount(A) callers + concurrent Switch(A) while refresh is mid-POST.
	var wg sync.WaitGroup
	refreshErrs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, refreshErrs[idx] = env.prov.RefreshAccount(ctx, recA.ID, false)
		}(i)
	}

	// Wait until the single-use POST is in flight on the server.
	<-postArrived

	// While refreshIntent is present on disk, Switch(A) must block activation cleanly
	// instead of installing the spent gen-1 token!
	if _, swErr := env.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); swErr == nil || !strings.Contains(swErr.Error(), "refresh intent is pending") {
		close(releasePost)
		wg.Wait()
		t.Fatalf("expected Switch(A) to block while refresh intent is pending, got err=%v", swErr)
	}

	// Release POST and let both refresh goroutines finish (second caller sees fresh gen-2 and skips POST).
	close(releasePost)
	wg.Wait()

	for i, rerr := range refreshErrs {
		if rerr != nil {
			t.Fatalf("refresh goroutine %d failed: %v", i, rerr)
		}
	}
	if tokenLost.Load() {
		t.Fatal("NoLostRefreshToken violated: server saw a spent single-use refresh token")
	}
	if refreshRequests.Load() != 1 {
		t.Fatalf("expected exactly 1 single-use refresh POST across 2 concurrent callers, got %d", refreshRequests.Load())
	}

	// Now Switch(A) succeeds and installs gen-2 onto live (LiveCredentialFresh).
	if _, err := env.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch(A) after refresh: %v", err)
	}
	gotOAuth, _ := env.readLiveTokens(t)
	if gotOAuth.RefreshToken != "sk-ant-ort01-race-a-gen2" {
		t.Fatalf("expected live to hold gen-2 token, got %q", gotOAuth.RefreshToken)
	}
	// Switch back to B and verify zero split-brain.
	if _, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch(B): %v", err)
	}

	// Concurrent stale-lock takeover serialization (.takeover mutex): 6 goroutines race
	// to clear a stale proper-lockfile directory; none may steal another live actor's lock.
	lockTarget := filepath.Join(env.home, ".claude", "chaos-takeover.lock")
	if err := os.MkdirAll(lockTarget, 0o700); err != nil {
		t.Fatalf("mkdir stale lock: %v", err)
	}
	staleTime := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(lockTarget, staleTime, staleTime); err != nil {
		t.Fatalf("chtimes stale lock: %v", err)
	}

	var activeHolders atomic.Int32
	var maxHolders atomic.Int32
	var lockWG sync.WaitGroup
	errCh := make(chan error, 6)
	for i := 0; i < 6; i++ {
		lockWG.Add(1)
		go func() {
			defer lockWG.Done()
			h, err := lock.AcquireProperLock(ctx, lockTarget, lock.ProperLockOptions{
				StaleAfter:    500 * time.Millisecond,
				TouchInterval: 100 * time.Millisecond,
				Timeout:       5 * time.Second,
			})
			if err != nil {
				errCh <- err
				return
			}
			cur := activeHolders.Add(1)
			for {
				prev := maxHolders.Load()
				if cur <= prev || maxHolders.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			activeHolders.Add(-1)
			if uerr := h.Unlock(); uerr != nil {
				errCh <- uerr
			}
		}()
	}
	lockWG.Wait()
	close(errCh)
	for lerr := range errCh {
		t.Fatalf("concurrent stale takeover error: %v", lerr)
	}
	if maxHolders.Load() > 1 {
		t.Fatalf("MutualExclusion / NoFreshLockStolen violated: max concurrent holders=%d", maxHolders.Load())
	}
}

// TestChaosSwitchProtocolOutgoingClassificationProtectsSlots replays ExternalWipeLive
// and ExternalForeignLogin from SwitchProtocol.tla and asserts NoSlotPoisoning.
func TestChaosSwitchProtocolOutgoingClassificationProtectsSlots(t *testing.T) {
	ctx := context.Background()
	env := newClaudeChaosEnv(t)
	futureExp := env.clock.Now().Add(2 * time.Hour).UnixMilli()

	// Seed B and A.
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-prot-b",
			RefreshToken: "sk-ant-ort01-prot-b",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-prot-b",
			EmailAddress: "protb@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-prot-b", EmailAddress: "protb@example.com"},
		nil, nil,
	)
	recB, err := env.prov.CaptureLive(ctx, "prot-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-prot-a",
			RefreshToken: "sk-ant-ort01-prot-a",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-prot-a",
			EmailAddress: "prota@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-prot-a", EmailAddress: "prota@example.com"},
		nil, nil,
	)
	recA, err := env.prov.CaptureLive(ctx, "prot-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// Fault 1: ExternalWipeLive (empty tokens in .credentials.json while ~/.claude.json names A).
	env.writeLive(t,
		claude.OAuthCredential{},
		claude.OAuthAccount{AccountUUID: "uuid-prot-a", EmailAddress: "prota@example.com"},
		nil, nil,
	)
	res1, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch after ExternalWipeLive: %v", err)
	}
	if !res1.Switched || len(res1.Warnings) == 0 {
		t.Fatalf("expected wipe warning on switch, got %+v", res1)
	}

	// Switch back to A: A's vault snapshot MUST remain intact (not poisoned by wiped live!).
	if _, err := env.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch back to A: %v", err)
	}
	gotOAuth, _ := env.readLiveTokens(t)
	if gotOAuth.RefreshToken != "sk-ant-ort01-prot-a" {
		t.Fatalf("NoSlotPoisoning violated after ExternalWipeLive: got %q", gotOAuth.RefreshToken)
	}

	// Fault 2: ExternalForeignLogin (foreign account token written to .credentials.json while ~/.claude.json names A).
	env.writeLive(t,
		claude.OAuthCredential{
			AccessToken:  "sk-ant-oat01-foreign-x",
			RefreshToken: "sk-ant-ort01-foreign-x",
			ExpiresAt:    futureExp,
			AccountUUID:  "uuid-foreign-x",
			EmailAddress: "foreign@example.com",
		},
		claude.OAuthAccount{AccountUUID: "uuid-prot-a", EmailAddress: "prota@example.com"},
		nil, nil,
	)
	res2, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch after ExternalForeignLogin: %v", err)
	}
	if len(res2.Warnings) == 0 {
		t.Fatalf("expected foreign quarantine warning, got %+v", res2)
	}
	// Verify foreign credential was quarantined under backups/foreign-claude-* and A's slot stayed intact.
	backups, err := env.vault.ListBackups(claude.ProviderName)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	foundForeign := false
	for _, b := range backups {
		if strings.Contains(b, "foreign-claude-") {
			foundForeign = true
			break
		}
	}
	if !foundForeign {
		t.Fatalf("expected foreign credential quarantined in backups, got %v", backups)
	}
	if _, err := env.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch back to A after foreign login: %v", err)
	}
	gotOAuth, _ = env.readLiveTokens(t)
	if gotOAuth.RefreshToken != "sk-ant-ort01-prot-a" {
		t.Fatalf("NoSlotPoisoning violated after ExternalForeignLogin: got %q", gotOAuth.RefreshToken)
	}
}
