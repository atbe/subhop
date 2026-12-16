package agy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestUnifiedSignInCaptureAndBidirectionalSwitch(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// Seed settings.json with unrelated user key that must survive switches.
	origSettings := `{"trustedWorkspaces":["/repo/keep"]}`
	if err := os.WriteFile(p.agyPaths.SettingsFile, []byte(origSettings), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Capture legacy consumer account.
	consumerTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.legacy-consumer", RefreshToken: "1//legacy-consumer", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-u1", "user@example.com"),
		IDTokenEmail: "user@example.com",
		UserTier:     "g1-ultra-tier",
	}
	rawConsumer, _ := MarshalTokenFile(consumerTF)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, rawConsumer, 0o600); err != nil {
		t.Fatal(err)
	}
	recLegacy, err := p.CaptureLive(ctx, "consumer-main")
	if err != nil {
		t.Fatalf("CaptureLive legacy consumer: %v", err)
	}
	if recLegacy.Plan != "Ultra" || recLegacy.AuthMethod != AuthMethodConsumer {
		t.Fatalf("unexpected legacy record: %+v", recLegacy)
	}

	// 2. Simulate agy v1.5.31 unified GCP PayGo sign-in (writes -unified + empty -unified-session).
	unifiedTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.unified-paygo", RefreshToken: "1//unified-paygo", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "paygo@example.com",
		ProjectID:    "gcp-paygo-proj",
		Region:       "global",
	}
	rawUnified, _ := MarshalTokenFile(unifiedTF)
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawUnified, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Even if legacy file still sits on disk, unified session marker takes precedence (matching agy v1.5.31).
	recPayGo, err := p.CaptureLive(ctx, "paygo")
	if err != nil {
		t.Fatalf("CaptureLive unified paygo: %v", err)
	}
	if recPayGo.AuthMethod != AuthMethodGCP || recPayGo.Plan != "" || recPayGo.ProjectID != "gcp-paygo-proj" {
		t.Fatalf("unexpected unified paygo record: %+v", recPayGo)
	}
	if recPayGo.ID == recLegacy.ID {
		t.Fatalf("expected distinct slot IDs for consumer vs paygo")
	}

	// 3. Switch Unified -> Legacy: legacy file written, unified token + session marker removed, gcp block removed.
	if err := SyncSettingsJSON(p.agyPaths.SettingsFile, AuthMethodGCP, "gcp-paygo-proj", "global"); err != nil {
		t.Fatal(err)
	}
	resToLegacy, err := p.Switch(ctx, recLegacy.ID, provider.SwitchOptions{})
	if err != nil || !resToLegacy.Switched || resToLegacy.ToID != recLegacy.ID {
		t.Fatalf("Switch unified->legacy failed: res=%+v err=%v", resToLegacy, err)
	}
	if !pathExistsNoFollow(p.agyPaths.CLITokenFile) {
		t.Fatalf("expected legacy token file to exist after switch to legacy")
	}
	if pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) {
		t.Fatalf("expected unified token and session marker to be removed after switch to legacy")
	}
	settingsAfterLegacy, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if strings.Contains(string(settingsAfterLegacy), `"gcp"`) || !strings.Contains(string(settingsAfterLegacy), "/repo/keep") {
		t.Fatalf("unexpected settings.json after legacy switch: %s", settingsAfterLegacy)
	}

	// Idempotent no-op on legacy account.
	noopLegacy, err := p.Switch(ctx, recLegacy.ID, provider.SwitchOptions{})
	if err != nil || noopLegacy.Switched {
		t.Fatalf("expected idempotent no-op on legacy account: res=%+v err=%v", noopLegacy, err)
	}

	// 4. Switch Legacy -> Unified: unified token + 0-byte session marker written, legacy file removed, gcp block written.
	resToUnified, err := p.Switch(ctx, recPayGo.ID, provider.SwitchOptions{})
	if err != nil || !resToUnified.Switched || resToUnified.ToID != recPayGo.ID {
		t.Fatalf("Switch legacy->unified failed: res=%+v err=%v", resToUnified, err)
	}
	if pathExistsNoFollow(p.agyPaths.CLITokenFile) {
		t.Fatalf("expected legacy token file to be removed after switch to unified")
	}
	if !pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || !pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) {
		t.Fatalf("expected unified token and session marker to exist after switch to unified")
	}
	settingsAfterUnified, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if !strings.Contains(string(settingsAfterUnified), "gcp-paygo-proj") || !strings.Contains(string(settingsAfterUnified), "/repo/keep") {
		t.Fatalf("unexpected settings.json after unified switch: %s", settingsAfterUnified)
	}

	// Idempotent no-op on unified account.
	noopUnified, err := p.Switch(ctx, recPayGo.ID, provider.SwitchOptions{})
	if err != nil || noopUnified.Switched {
		t.Fatalf("expected idempotent no-op on unified account: res=%+v err=%v", noopUnified, err)
	}

	// InspectLive recognizes unified PayGo slot cleanly.
	reg, _ := p.vault.LoadRegistry()
	live, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || !live.Found || live.MatchedID != recPayGo.ID || live.AuthMethod != AuthMethodGCP {
		t.Fatalf("unexpected InspectLive on unified paygo: live=%+v err=%v", live, err)
	}

	// Doctor passes on unified layout.
	checks := p.Doctor(ctx, reg)
	for _, c := range checks {
		if c.Name == "agy.token_file" && c.Status != "ok" {
			t.Fatalf("expected agy.token_file ok for unified layout, got %+v", c)
		}
		if c.Name == "agy.active_drift" && c.Status != "ok" {
			t.Fatalf("expected agy.active_drift ok for unified layout, got %+v", c)
		}
	}

	// Doctor warns on orphaned unified session marker.
	if err := os.Remove(p.agyPaths.UnifiedCLITokenFile); err != nil {
		t.Fatal(err)
	}
	orphanChecks := p.Doctor(ctx, reg)
	foundOrphanWarn := false
	for _, c := range orphanChecks {
		if c.Name == "agy.token_file" && c.Status == "warn" && strings.Contains(c.Detail, "orphaned") {
			foundOrphanWarn = true
		}
	}
	if !foundOrphanWarn {
		t.Fatalf("expected orphaned unified session marker warning, got %+v", orphanChecks)
	}
}

func TestUnifiedSwitchRollbackAndRollForward(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// Seed legacy consumer + unified GCP PayGo (missing project_id so SyncSettingsJSON fails mid-switch!).
	reg, _ := p.vault.LoadRegistry()
	legacyTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.leg-1", RefreshToken: "1//leg-1", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-rb-1", "leg@example.com"),
		IDTokenEmail: "leg@example.com",
	}
	recLegacy, err := p.storeTokenLocked(reg, legacyTF, "leg", true)
	if err != nil {
		t.Fatal(err)
	}
	badPayGoTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.uni-bad", RefreshToken: "1//uni-bad", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "badpaygo@example.com",
		ProjectID:    "", // triggers SyncSettingsJSON error AFTER unified files are written!
	}
	recBadPayGo, err := p.storeTokenLocked(reg, badPayGoTF, "badpaygo", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	rawLegacy, _ := MarshalTokenFile(legacyTF)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, rawLegacy, 0o600); err != nil {
		t.Fatal(err)
	}

	// Attempt Legacy -> Unified switch: fails at settings.json sync, must roll back cleanly.
	if _, err := p.Switch(ctx, recBadPayGo.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch to fail on missing gcp project_id")
	}
	if pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) {
		t.Fatalf("rollback failed to remove newly created unified files")
	}
	restoredRaw, err := os.ReadFile(p.agyPaths.CLITokenFile)
	if err != nil || string(restoredRaw) != string(rawLegacy) {
		t.Fatalf("rollback failed to restore legacy token file: err=%v", err)
	}

	// Test roll-forward recovery for unified target when registry already committed TargetID.
	goodPayGoTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.uni-ok", RefreshToken: "1//uni-ok", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "okpaygo@example.com",
		ProjectID:    "proj-ok",
		Region:       "global",
	}
	reg, _ = p.vault.LoadRegistry()
	recGoodPayGo, err := p.storeTokenLocked(reg, goodPayGoTF, "okpaygo", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)
	rawGood, _ := MarshalTokenFile(goodPayGoTF)
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawGood, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Legacy file still on disk -> liveMatchesJournalTarget must return false until legacy is gone.
	bakLegacy, err := p.vault.SaveBackup("active", "agy", rawLegacy)
	if err != nil {
		t.Fatal(err)
	}
	entry := store.JournalEntry{
		Provider:   "agy",
		StartedAt:  time.Now().UTC(),
		TargetID:   recGoodPayGo.ID,
		OutgoingID: recLegacy.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_unified_file", Path: p.agyPaths.UnifiedCLITokenFile, Existed: false, ExpectedAfterFingerprint: store.SHA256Hex(rawGood)},
			{Surface: "agy_unified_session", Path: p.agyPaths.UnifiedSessionFile, Existed: false, ExpectedAfterFingerprint: store.SHA256Hex([]byte{})},
			{Surface: "agy_file", Path: p.agyPaths.CLITokenFile, Existed: true, BackupPath: bakLegacy, BeforeFingerprint: store.SHA256Hex(rawLegacy)},
		},
	}
	if p.liveMatchesJournalTarget(ctx, entry) {
		t.Fatalf("expected liveMatchesJournalTarget=false while legacy token file still exists")
	}
	_ = os.Remove(p.agyPaths.CLITokenFile)
	if !p.liveMatchesJournalTarget(ctx, entry) {
		t.Fatalf("expected liveMatchesJournalTarget=true once unified surface matches and legacy file is absent")
	}
}

func TestIsolatedNativeLoginUnifiedAndGCPSettings(t *testing.T) {
	fakeAgy := filepath.Join(t.TempDir(), "agy")
	script := `#!/bin/sh
set -e
mkdir -p "$HOME/.gemini/antigravity-cli"
cat > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified" <<'EOF'
{"token":{"access_token":"ya29.captured","refresh_token":"1//captured","token_type":"Bearer"},"auth_method":"gcp","unified":true,"id_token_email":"cap@example.com"}
EOF
: > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified-session"
cat > "$HOME/.gemini/antigravity-cli/settings.json" <<'EOF'
{"gcp":{"project":"proj-from-settings","location":"us-central1"}}
EOF
exit 1
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	tf, err := IsolatedNativeLogin(context.Background(), fakeAgy, strings.NewReader(""), nil, nil)
	if err != nil {
		t.Fatalf("IsolatedNativeLogin unified failed: %v", err)
	}
	if !tf.Unified || tf.CanonicalAuthMethod() != AuthMethodGCP || tf.Email() != "cap@example.com" {
		t.Fatalf("unexpected captured token: %+v", tf)
	}
	if tf.ProjectID != "proj-from-settings" || tf.Region != "us-central1" {
		t.Fatalf("expected project/region populated from settings.json, got project=%q region=%q", tf.ProjectID, tf.Region)
	}
}

func TestGCPPayGoQuotaSkipsSyntheticSummaryAndRefreshesWithUnifiedClient(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	t.Setenv("SUBHOP_AGY_CLIENT_ID", "consumer-client-id")
	t.Setenv("SUBHOP_AGY_CLIENT_SECRET", "consumer-client-secret")
	t.Setenv("SUBHOP_AGY_GCP_CLIENT_ID", "gcp-unified-client-id")
	t.Setenv("SUBHOP_AGY_GCP_CLIENT_SECRET", "gcp-unified-client-secret")

	var summaryHits atomic.Int32
	var loadCodeAssistHits atomic.Int32
	var refreshClientID atomic.Value
	var failRefresh atomic.Bool
	var enterpriseTier atomic.Bool
	var loadCodeAssist403 atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = r.ParseForm()
			refreshClientID.Store(r.FormValue("client_id"))
			if failRefresh.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.paygo-fresh",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case strings.HasSuffix(r.URL.Path, ":loadCodeAssist"):
			loadCodeAssistHits.Add(1)
			if loadCodeAssist403.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if enterpriseTier.Load() {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"cloudaicompanionProject": "ent-proj",
					"paidTier":                map[string]string{"id": "standard-tier"},
				})
				return
			}
			// Real Google PayGo response: no paidTier, no currentTier, only allowedTiers.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowedTiers": []map[string]any{{"id": "standard-tier", "isDefault": true}},
			})
		case strings.HasSuffix(r.URL.Path, ":retrieveUserQuotaSummary"):
			summaryHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"groups": []map[string]any{
					{
						"buckets": []map[string]any{
							{"bucketId": "gemini-4-carbon-medium", "remainingFraction": 1.0},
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

	// 1. Fresh tierless unified GCP PayGo account with expired token: refreshes via GCP/unified client,
	// discovers PlanPayGo from loadCodeAssist, NEVER calls retrieveUserQuotaSummary, and persists Plan="paygo".
	reg, _ := p.vault.LoadRegistry()
	paygoTF := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.paygo-expired",
			RefreshToken: "1//paygo-rt",
			Expiry:       time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339),
		},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "paygo@example.com",
		ProjectID:    "proj-paygo",
		Region:       "global",
	}
	recPayGo, err := p.storeTokenLocked(reg, paygoTF, "paygo", false)
	if err != nil {
		t.Fatal(err)
	}
	if recPayGo.Plan != "" {
		t.Fatalf("expected newly captured tierless GCP record to start with empty Plan, got %q", recPayGo.Plan)
	}
	_ = p.vault.SaveRegistry(reg)

	snap, err := p.FetchQuotaWithForce(ctx, recPayGo, true, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce on expired PayGo failed: %v", err)
	}
	if snap.Plan != PlanPayGo || snap.Source != PlanPayGo || len(snap.Buckets) != 0 {
		t.Fatalf("expected paygo snapshot with zero buckets, got %+v", snap)
	}
	if summaryHits.Load() != 0 {
		t.Fatalf("retrieveUserQuotaSummary must NOT be called for PayGo accounts, got %d hits", summaryHits.Load())
	}
	if gotCID, _ := refreshClientID.Load().(string); gotCID != "gcp-unified-client-id" {
		t.Fatalf("expected GCP/unified client_id for refresh, got %q", gotCID)
	}
	// Verify Plan="paygo" was persisted back to registry.json and subsequent fetches bypass loadCodeAssist.
	regAfter, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	persistedPayGo, ok := regAfter.FindAccount("agy", recPayGo.ID)
	if !ok || persistedPayGo.Plan != PlanPayGo {
		t.Fatalf("expected persisted Plan=%q in registry, got %+v", PlanPayGo, persistedPayGo)
	}
	lcaBefore := loadCodeAssistHits.Load()
	snap2, err := p.FetchQuotaWithForce(ctx, persistedPayGo, true, true)
	if err != nil || snap2.Plan != PlanPayGo || snap2.Source != PlanPayGo {
		t.Fatalf("subsequent PayGo FetchQuotaWithForce failed: snap=%+v err=%v", snap2, err)
	}
	if loadCodeAssistHits.Load() != lcaBefore || summaryHits.Load() != 0 {
		t.Fatalf("persisted PayGo should skip loadCodeAssist and summary: lca=%d->%d summary=%d", lcaBefore, loadCodeAssistHits.Load(), summaryHits.Load())
	}

	// 2. Revoked PayGo refresh token returns invalid_grant error so rank marks it unauthenticated.
	reg, _ = p.vault.LoadRegistry()
	paygoDeadTF := paygoTF
	paygoDeadTF.IDTokenEmail = "deadpaygo@example.com"
	paygoDeadTF.ProjectID = "proj-dead"
	recDead, err := p.storeTokenLocked(reg, paygoDeadTF, "deadpaygo", false)
	if err != nil {
		t.Fatal(err)
	}
	recDead.Plan = PlanPayGo
	reg.UpsertAccount(recDead)
	_ = p.vault.SaveRegistry(reg)
	failRefresh.Store(true)
	_, err = p.FetchQuotaWithForce(ctx, recDead, false, true)
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("expected invalid_grant error for revoked PayGo refresh token, got %v", err)
	}
	failRefresh.Store(false)

	// 3. Freshly captured tierless GCP Enterprise subscription (paidTier present) is NOT misclassified as PayGo:
	// it fetches retrieveUserQuotaSummary normally and persists Plan="Standard".
	enterpriseTier.Store(true)
	reg, _ = p.vault.LoadRegistry()
	entTF := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.ent-valid",
			RefreshToken: "1//ent-rt",
			Expiry:       time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		},
		AuthMethod:   AuthMethodGCP,
		IDTokenEmail: "ent@example.com",
		ProjectID:    "ent-proj",
		Region:       "global",
	}
	recEnt, err := p.storeTokenLocked(reg, entTF, "ent", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	snapEnt, err := p.FetchQuotaWithForce(ctx, recEnt, false, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce on GCP Enterprise subscription failed: %v", err)
	}
	if snapEnt.Plan != "Standard" || len(snapEnt.Buckets) != 1 || summaryHits.Load() != 1 {
		t.Fatalf("expected GCP Enterprise subscription to fetch real buckets, got snap=%+v summaryHits=%d", snapEnt, summaryHits.Load())
	}
	regEntAfter, _ := p.vault.LoadRegistry()
	if persistedEnt, ok := regEntAfter.FindAccount("agy", recEnt.ID); !ok || persistedEnt.Plan != "Standard" {
		t.Fatalf("expected persisted Plan=Standard for GCP Enterprise, got %+v", persistedEnt)
	}

	// 4. HTTP 403 from loadCodeAssist falls back to tf.ProjectID and still fetches retrieveUserQuotaSummary.
	enterpriseTier.Store(false)
	loadCodeAssist403.Store(true)
	reg, _ = p.vault.LoadRegistry()
	proj403TF := entTF
	proj403TF.IDTokenEmail = "ent403@example.com"
	proj403TF.ProjectID = "ent-403-proj"
	rec403, err := p.storeTokenLocked(reg, proj403TF, "ent403", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)
	snap403, err := p.FetchQuotaWithForce(ctx, rec403, false, true)
	if err != nil || len(snap403.Buckets) != 1 || summaryHits.Load() != 2 {
		t.Fatalf("expected loadCodeAssist 403 to fall back to tf.ProjectID and fetch summary, got snap=%+v err=%v summaryHits=%d", snap403, err, summaryHits.Load())
	}
}

func TestUnifiedSignInKeyringPlusFileNoFalseDrift(t *testing.T) {
	kr := &mockKeyring{available: true}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("auto")
	ctx := context.Background()

	// Seed a unified session on disk alongside a keyring entry written without "unified": true.
	unifiedTF := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.kr-unified",
			RefreshToken: "1//kr-unified",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "krunified@example.com",
		ProjectID:    "proj-kr-unified",
		Region:       "global",
	}
	rawUnified, _ := MarshalTokenFile(unifiedTF)
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawUnified, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	krWithoutUnified := unifiedTF
	krWithoutUnified.Unified = false
	rawKR, _ := MarshalTokenFile(krWithoutUnified)
	if err := kr.Set(ctx, rawKR); err != nil {
		t.Fatal(err)
	}

	// InspectLive must not report false drift and CaptureLive must retain Unified=true.
	live, err := p.InspectLive(ctx, nil)
	if err != nil {
		t.Fatalf("InspectLive keyring+unified: %v", err)
	}
	if !live.Found || live.Source != "both" || live.KeyringFileDrift {
		t.Fatalf("expected source=both with no false drift, got %+v", live)
	}
	recUnified, err := p.CaptureLive(ctx, "kr-paygo")
	if err != nil {
		t.Fatalf("CaptureLive keyring+unified: %v", err)
	}
	snapRaw, err := p.vault.ReadSnapshot("agy", recUnified.ID)
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseSnapshot(snapRaw)
	if err != nil || !env.Credential.Unified {
		t.Fatalf("expected captured snapshot to preserve Unified=true in keyring mode, got env=%+v err=%v", env, err)
	}

	// Add a legacy consumer account and verify bidirectional switch updates keyring + files without drift.
	reg, _ := p.vault.LoadRegistry()
	legacyTF := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.kr-legacy",
			RefreshToken: "1//kr-legacy",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-kr-legacy", "legacy@example.com"),
		IDTokenEmail: "legacy@example.com",
	}
	recLegacy, err := p.storeTokenLocked(reg, legacyTF, "kr-legacy", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	if _, err := p.Switch(ctx, recLegacy.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch unified->legacy in keyring mode: %v", err)
	}
	reg, _ = p.vault.LoadRegistry()
	liveLegacy, err := p.InspectLive(ctx, reg.AccountsForProvider("agy"))
	if err != nil || liveLegacy.MatchedID != recLegacy.ID || liveLegacy.KeyringFileDrift {
		t.Fatalf("post-switch legacy inspect failed: live=%+v err=%v", liveLegacy, err)
	}

	if _, err := p.Switch(ctx, recUnified.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch legacy->unified in keyring mode: %v", err)
	}
	reg, _ = p.vault.LoadRegistry()
	liveUnified, err := p.InspectLive(ctx, reg.AccountsForProvider("agy"))
	if err != nil || liveUnified.MatchedID != recUnified.ID || liveUnified.KeyringFileDrift {
		t.Fatalf("post-switch unified inspect failed: live=%+v err=%v", liveUnified, err)
	}
}

func TestIsolatedSessionUnifiedProfileSeedAndSyncBack(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	reg, _ := p.vault.LoadRegistry()
	unifiedTF := TokenFile{
		Token: OAuthToken{
			AccessToken:  "ya29.sess-old",
			RefreshToken: "1//sess-old",
			Expiry:       time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "sess@example.com",
		ProjectID:    "sess-proj",
		Region:       "global",
	}
	rec, err := p.storeTokenLocked(reg, unifiedTF, "sess-paygo", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	profPaths := resolveIsolatedProfilePaths(p.profileHomeFor(rec.ID), p.paths.DataDir)
	if err := p.seedIsolatedProfile(rec, unifiedTF, profPaths, false); err != nil {
		t.Fatalf("seedIsolatedProfile unified: %v", err)
	}
	if pathExistsNoFollow(profPaths.CLITokenFile) {
		t.Fatalf("isolated unified profile should not leave legacy token file")
	}
	if !pathExistsNoFollow(profPaths.UnifiedCLITokenFile) || !pathExistsNoFollow(profPaths.UnifiedSessionFile) {
		t.Fatalf("isolated unified profile missing unified token or session marker")
	}

	// Simulate agy refreshing the unified token inside the isolated profile.
	rotatedTF := unifiedTF
	rotatedTF.Token.AccessToken = "ya29.sess-new"
	rotatedTF.Token.RefreshToken = "1//sess-new"
	rotatedBytes, _ := MarshalTokenFile(rotatedTF)
	if err := os.WriteFile(profPaths.UnifiedCLITokenFile, rotatedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := p.syncBackSessionToken(ctx, rec, profPaths, unifiedTF.Fingerprint()); err != nil {
		t.Fatalf("syncBackSessionToken unified: %v", err)
	}
	rawSnap, err := p.vault.ReadSnapshot("agy", rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	envAfter, err := ParseSnapshot(rawSnap)
	if err != nil || !envAfter.Credential.Unified || envAfter.Credential.Token.RefreshToken != "1//sess-new" {
		t.Fatalf("expected rotated unified token synced back to vault, got env=%+v err=%v", envAfter, err)
	}
}
