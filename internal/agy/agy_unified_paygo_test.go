package agy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestUnifiedSignInCaptureAndBidirectionalSwitch(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// Seed settings.json with unrelated user key that must survive switches.
	origSettings := `{"model":"Gemini 4 Neon (High)","trustedWorkspaces":["/repo/keep"]}`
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
	if pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionMarker) {
		t.Fatalf("expected unified token and both session markers to be removed after switch to legacy")
	}
	settingsAfterLegacy, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if strings.Contains(string(settingsAfterLegacy), `"gcp"`) || !strings.Contains(string(settingsAfterLegacy), "/repo/keep") || !strings.Contains(string(settingsAfterLegacy), "Gemini 4 Neon (High)") {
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
	if !pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || !pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) || !pathExistsNoFollow(p.agyPaths.UnifiedSessionMarker) {
		t.Fatalf("expected unified token and both session markers to exist after switch to unified")
	}
	settingsAfterUnified, _ := os.ReadFile(p.agyPaths.SettingsFile)
	if !strings.Contains(string(settingsAfterUnified), "gcp-paygo-proj") || !strings.Contains(string(settingsAfterUnified), "/repo/keep") || !strings.Contains(string(settingsAfterUnified), "Gemini 4 Neon (High)") {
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
	if pathExistsNoFollow(p.agyPaths.UnifiedCLITokenFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) || pathExistsNoFollow(p.agyPaths.UnifiedSessionMarker) {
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

	// 4. HTTP 403 from loadCodeAssist:
	//    (a) tierless GCP fails closed (never falls through to synthetic 100% summary).
	//    (b) known-tier GCP Enterprise falls back to tf.ProjectID and fetches summary.
	enterpriseTier.Store(false)
	loadCodeAssist403.Store(true)
	reg, _ = p.vault.LoadRegistry()
	tierless403TF := entTF
	tierless403TF.IDTokenEmail = "tierless403@example.com"
	tierless403TF.ProjectID = "tierless-403-proj"
	tierless403TF.UserTier = ""
	recTierless403, err := p.storeTokenLocked(reg, tierless403TF, "tierless403", false)
	if err != nil {
		t.Fatal(err)
	}
	proj403TF := entTF
	proj403TF.IDTokenEmail = "ent403@example.com"
	proj403TF.ProjectID = "ent-403-proj"
	proj403TF.UserTier = "standard-tier"
	rec403, err := p.storeTokenLocked(reg, proj403TF, "ent403", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	if _, err := p.FetchQuotaWithForce(ctx, recTierless403, false, true); err == nil {
		t.Fatalf("expected tierless GCP loadCodeAssist 403 to fail closed instead of trusting synthetic summary")
	}
	if summaryHits.Load() != 1 {
		t.Fatalf("tierless GCP 403 must not call retrieveUserQuotaSummary, got summaryHits=%d", summaryHits.Load())
	}

	snap403, err := p.FetchQuotaWithForce(ctx, rec403, false, true)
	if err != nil || len(snap403.Buckets) != 1 || summaryHits.Load() != 2 {
		t.Fatalf("expected known-tier GCP loadCodeAssist 403 to fall back to tf.ProjectID and fetch summary, got snap=%+v err=%v summaryHits=%d", snap403, err, summaryHits.Load())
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
	if !pathExistsNoFollow(profPaths.UnifiedCLITokenFile) || !pathExistsNoFollow(profPaths.UnifiedSessionFile) || !pathExistsNoFollow(profPaths.UnifiedSessionMarker) {
		t.Fatalf("isolated unified profile missing unified token or session markers")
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

	// Simulate agy refreshing token WITHOUT project_id/region inside isolated profile:
	// syncBackSessionToken must preserve ProjectID/Region from settings.json / curRec.
	strippedTF := rotatedTF
	strippedTF.Token.AccessToken = "ya29.sess-new-2"
	strippedTF.Token.RefreshToken = "1//sess-new-2"
	strippedTF.ProjectID = ""
	strippedTF.Region = ""
	strippedBytes, _ := MarshalTokenFile(strippedTF)
	if err := os.WriteFile(profPaths.UnifiedCLITokenFile, strippedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.syncBackSessionToken(ctx, rec, profPaths, rotatedTF.Fingerprint()); err != nil {
		t.Fatalf("syncBackSessionToken stripped project: %v", err)
	}
	rawSnap2, _ := p.vault.ReadSnapshot("agy", rec.ID)
	envAfter2, err := ParseSnapshot(rawSnap2)
	if err != nil || envAfter2.Credential.ProjectID != "sess-proj" || envAfter2.Credential.Region != "global" {
		t.Fatalf("expected syncBackSessionToken to preserve GCP project/region, got env=%+v err=%v", envAfter2, err)
	}

	// Simulate foreign GCP login (different email/project, no OIDC subject) inside isolated profile:
	// syncBackSessionToken must quarantine to foreign backup and leave original slot untouched.
	foreignTF := strippedTF
	foreignTF.Token.AccessToken = "ya29.foreign-gcp"
	foreignTF.Token.RefreshToken = "1//foreign-gcp"
	foreignTF.IDTokenEmail = "other@example.com"
	foreignTF.ProjectID = "other-proj"
	foreignBytes, _ := MarshalTokenFile(foreignTF)
	if err := os.WriteFile(profPaths.UnifiedCLITokenFile, foreignBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.syncBackSessionToken(ctx, rec, profPaths, strippedTF.Fingerprint()); err != nil {
		t.Fatalf("syncBackSessionToken foreign: %v", err)
	}
	rawSnap3, _ := p.vault.ReadSnapshot("agy", rec.ID)
	envAfter3, err := ParseSnapshot(rawSnap3)
	if err != nil || envAfter3.Credential.Token.RefreshToken != "1//sess-new-2" || envAfter3.Credential.Email() != "sess@example.com" {
		t.Fatalf("foreign GCP login must not overwrite isolated slot, got env=%+v err=%v", envAfter3, err)
	}
}

func TestGCPActiveTierlessPayGoBypassesCLIUsageFastPath(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// Fake agy CLI returning synthetic 100% usage JSON that must NOT be trusted for tierless GCP.
	fakeAgy := filepath.Join(t.TempDir(), "agy")
	cliScript := `#!/bin/sh
echo '{"status":"ok","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","window":"weekly","remaining_fraction":1.0}]}]}}}'
`
	if err := os.WriteFile(fakeAgy, []byte(cliScript), 0o700); err != nil {
		t.Fatal(err)
	}
	p.agyBin = fakeAgy

	var lcaHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":loadCodeAssist") {
			lcaHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowedTiers": []map[string]any{{"id": "standard-tier", "isDefault": true}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.prodBase = srv.URL + "/v1internal"
	p.quota.baseClient = srv.Client()

	reg, _ := p.vault.LoadRegistry()
	paygoTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.active-paygo", RefreshToken: "1//active-paygo", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "activepaygo@example.com",
		ProjectID:    "proj-active-paygo",
		Region:       "global",
	}
	rec, err := p.storeTokenLocked(reg, paygoTF, "active-paygo", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	snap, err := p.FetchQuotaWithForce(ctx, rec, true, true)
	if err != nil {
		t.Fatalf("FetchQuotaWithForce active tierless GCP: %v", err)
	}
	if snap.Plan != PlanPayGo || snap.Source != PlanPayGo || len(snap.Buckets) != 0 || lcaHits.Load() != 1 {
		t.Fatalf("expected active tierless GCP to bypass CLI usage fast-path and classify as PayGo, got snap=%+v lcaHits=%d", snap, lcaHits.Load())
	}
}

func TestUnifiedGCPSettingsFallbackInReadLiveAndSwitch(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, _ := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// Seed settings.json with GCP project/location, and unified token omitting project_id/region.
	if err := SyncSettingsJSON(p.agyPaths.SettingsFile, AuthMethodGCP, "settings-only-proj", "us-central1"); err != nil {
		t.Fatal(err)
	}
	liveNoProj := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.paygo-v1", RefreshToken: "1//paygo-v1", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "paygo@example.com",
	}
	rawV1, _ := MarshalTokenFile(liveNoProj)
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawV1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}

	recPayGo, err := p.CaptureLive(ctx, "paygo")
	if err != nil || recPayGo.ProjectID != "settings-only-proj" {
		t.Fatalf("CaptureLive settings-only GCP: rec=%+v err=%v", recPayGo, err)
	}

	// Simulate native agy refreshing token file without project_id/region.
	liveV2 := liveNoProj
	liveV2.Token.AccessToken = "ya29.paygo-v2"
	liveV2.Token.RefreshToken = "1//paygo-v2"
	rawV2, _ := MarshalTokenFile(liveV2)
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawV2, 0o600); err != nil {
		t.Fatal(err)
	}

	reg, _ := p.vault.LoadRegistry()
	live, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || !live.Found || live.MatchedID != recPayGo.ID || live.ProjectID != "settings-only-proj" {
		t.Fatalf("expected InspectLive to populate project_id from settings.json and match slot, got live=%+v err=%v", live, err)
	}

	// Add consumer account and verify Switch away from refreshed PayGo succeeds without --force
	// and preserves PayGo's ProjectID in vault.
	consumerTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.cons", RefreshToken: "1//cons", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-cons", "cons@example.com"),
		IDTokenEmail: "cons@example.com",
	}
	recCons, err := p.storeTokenLocked(reg, consumerTF, "cons", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	sw, err := p.Switch(ctx, recCons.ID, provider.SwitchOptions{})
	if err != nil || !sw.Switched || sw.FromID != recPayGo.ID {
		t.Fatalf("Switch away from settings-only PayGo failed: sw=%+v err=%v", sw, err)
	}
	regAfter, _ := p.vault.LoadRegistry()
	if updatedPayGo, ok := regAfter.FindAccount("agy", recPayGo.ID); !ok || updatedPayGo.ProjectID != "settings-only-proj" {
		t.Fatalf("expected PayGo ProjectID preserved on outgoing reconcile, got %+v", updatedPayGo)
	}

	// Doctor warns on orphaned antigravity-oauth-token-unified without session marker.
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawV2, 0o600); err != nil {
		t.Fatal(err)
	}
	checks := p.Doctor(ctx, regAfter)
	foundOrphan := false
	for _, c := range checks {
		if c.Name == "agy.unified_token_file" && c.Status == "warn" {
			foundOrphan = true
		}
	}
	if !foundOrphan {
		t.Fatalf("expected Doctor warning for orphaned unified token file without session marker, got %+v", checks)
	}
}

func TestSameAccountUnifiedMigrationPreservesVaultAndBackupRetentionRollback(t *testing.T) {
	kr := &mockKeyring{available: false}
	// Seed vault with BackupRetention=1 to prove backing up both legacy and unified surfaces
	// during a failed switch never prunes the first surface's backup.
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
	settings.BackupRetention = 1
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	p := New(paths, vault, settings)
	p.keyring = kr
	p.desktop = fakeDesktop{}
	p.agyBin = ""
	p.SetStorageMode("file")
	ctx := context.Background()

	reg, _ := p.vault.LoadRegistry()
	vaultUnifiedTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.vault-newer", RefreshToken: "1//vault-newer", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "migrate@example.com",
		ProjectID:    "mig-proj",
		Region:       "global",
	}
	rec, err := p.storeTokenLocked(reg, vaultUnifiedTF, "mig", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// Put older legacy credential for the SAME account on disk.
	staleLegacyTF := vaultUnifiedTF
	staleLegacyTF.Unified = false
	staleLegacyTF.Token.AccessToken = "ya29.disk-older"
	staleLegacyTF.Token.RefreshToken = "1//disk-older"
	rawLegacy, _ := MarshalTokenFile(staleLegacyTF)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, rawLegacy, 0o600); err != nil {
		t.Fatal(err)
	}

	// Same-account migration switch must write vaultUnifiedTF live AND keep vaultUnifiedTF in vault.
	sw, err := p.Switch(ctx, rec.ID, provider.SwitchOptions{})
	if err != nil || !sw.Switched {
		t.Fatalf("same-account unified migration switch failed: sw=%+v err=%v", sw, err)
	}
	snapRaw, err := p.vault.ReadSnapshot("agy", rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	envAfter, err := ParseSnapshot(snapRaw)
	if err != nil || envAfter.Credential.Token.RefreshToken != "1//vault-newer" || !envAfter.Credential.Unified {
		t.Fatalf("same-account migration overwrote authoritative vault snapshot: env=%+v err=%v", envAfter, err)
	}

	// Verify liveMatchesJournalTarget refuses roll-forward if agy_settings is inconsistent
	// (e.g. crash after writing token files but before SyncSettingsJSON on same-account repair).
	rawUnified, _ := MarshalTokenFile(vaultUnifiedTF)
	if err := os.WriteFile(p.agyPaths.SettingsFile, []byte(`{"trustedWorkspaces":["/keep"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entryWithSettings := store.JournalEntry{
		Provider: "agy",
		TargetID: rec.ID,
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_unified_file", Path: p.agyPaths.UnifiedCLITokenFile, ExpectedAfterFingerprint: store.SHA256Hex(rawUnified)},
			{Surface: "agy_unified_session", Path: p.agyPaths.UnifiedSessionFile, ExpectedAfterFingerprint: store.SHA256Hex([]byte{})},
			{Surface: "agy_file", Path: p.agyPaths.CLITokenFile},
			{Surface: "agy_settings", Path: p.agyPaths.SettingsFile},
		},
	}
	if p.liveMatchesJournalTarget(ctx, entryWithSettings) {
		t.Fatalf("expected liveMatchesJournalTarget=false when settings.json lacks target GCP project")
	}
	if err := SyncSettingsJSON(p.agyPaths.SettingsFile, AuthMethodGCP, "mig-proj", "global"); err != nil {
		t.Fatal(err)
	}
	if !p.liveMatchesJournalTarget(ctx, entryWithSettings) {
		t.Fatalf("expected liveMatchesJournalTarget=true once settings.json matches target GCP project")
	}

	// Same-account failed switch (missing ProjectID causes SyncSettingsJSON error while
	// reg.ActiveID == recBad.ID already!) with BOTH token files present and BackupRetention=1:
	// must roll back BOTH token files instead of rolling forward or pruning the first backup.
	reg, _ = p.vault.LoadRegistry()
	badSameTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.bad-same", RefreshToken: "1//bad-same", Expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDTokenEmail: "badsame@example.com",
		ProjectID:    "",
	}
	recBad, err := p.storeTokenLocked(reg, badSameTF, "badsame", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	preLegacy := []byte(`{"token":{"access_token":"ya29.pre-leg","refresh_token":"1//pre-leg"},"auth_method":"gcp","id_token_email":"badsame@example.com"}`)
	preUnified := []byte(`{"token":{"access_token":"ya29.pre-uni","refresh_token":"1//pre-uni"},"auth_method":"gcp","unified":true,"id_token_email":"badsame@example.com"}`)
	if err := os.WriteFile(p.agyPaths.CLITokenFile, preLegacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, preUnified, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Switch(ctx, recBad.ID, provider.SwitchOptions{Force: true}); err == nil {
		t.Fatalf("expected same-account switch with empty GCP ProjectID to fail")
	}
	gotLeg, errLeg := os.ReadFile(p.agyPaths.CLITokenFile)
	gotUni, errUni := os.ReadFile(p.agyPaths.UnifiedCLITokenFile)
	if errLeg != nil || string(gotLeg) != string(preLegacy) || errUni != nil || string(gotUni) != string(preUnified) {
		t.Fatalf("expected BackupRetention=1 rollback to restore both token files cleanly: leg=(%q,%v) uni=(%q,%v)", gotLeg, errLeg, gotUni, errUni)
	}
}

func TestFetchQuotaPayGoSanitizesLegacyPoisonedCacheOnHitErrorAndUpgrade(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestProvider(t, &mockKeyring{available: true})

	now := time.Now().UTC()
	p.SetClock(func() time.Time { return now })

	var lcaHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "loadCodeAssist"):
			lcaHits.Add(1)
			_, _ = w.Write([]byte(`{"allowedTiers":[{"id":"standard-tier","isDefault":true}]}`))
		case strings.Contains(r.URL.Path, "token"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	p.quota.dailyBase = srv.URL + "/v1internal"
	p.quota.prodBase = srv.URL + "/v1internal"
	p.quota.tokenURL = srv.URL + "/token"
	p.quota.baseClient = srv.Client()

	pct100 := 100.0
	poisonedBuckets := []provider.Bucket{
		{ID: "gemini-3-pro", Group: "Gemini Models", RemainingPct: 100},
		{ID: "claude-sonnet", Group: "All Models", RemainingPct: 100},
	}

	// Case A: fresh cache hit for an already-classified PayGo account strips poisoned legacy buckets.
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	paygoTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.paygo-hit", RefreshToken: "1//paygo-hit", Expiry: now.Add(time.Hour).Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		ProjectID:    "gcp-paygo-proj",
		Region:       "global",
		IDTokenEmail: "paygo-hit@example.com",
	}
	recPayGo, err := p.storeTokenLocked(reg, paygoTF, "paygo-hit", false)
	if err != nil {
		t.Fatal(err)
	}
	recPayGo.Plan = PlanPayGo
	reg.UpsertAccount(recPayGo)
	if err := p.vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	keyA := provider.CacheKey("agy", recPayGo.ID)
	if err := p.cache.RecordSuccess(ctx, keyA, "", provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     recPayGo.ID,
		Plan:          PlanPayGo,
		Source:        "api",
		FetchedAt:     now,
		Buckets:       poisonedBuckets,
		BindingRemPct: &pct100,
		LimitingGroup: "Gemini Models",
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	snapA, err := p.FetchQuotaWithForce(ctx, recPayGo, false, false)
	if err != nil {
		t.Fatalf("cache-hit FetchQuotaWithForce: %v", err)
	}
	if snapA.Plan != PlanPayGo || snapA.Source != PlanPayGo || len(snapA.Buckets) != 0 || snapA.BindingRemPct != nil {
		t.Fatalf("expected sanitized PayGo cache hit, got %+v", snapA)
	}

	// Case B: forced refresh failure on a PayGo account with poisoned stale cache strips buckets on error fallback.
	badPayGoTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.expired", RefreshToken: "", Expiry: now.Add(-time.Hour).Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		ProjectID:    "gcp-paygo-err",
		Region:       "global",
		IDTokenEmail: "paygo-err@example.com",
	}
	recErr, err := p.storeTokenLocked(reg, badPayGoTF, "paygo-err", false)
	if err != nil {
		t.Fatal(err)
	}
	recErr.Plan = PlanPayGo
	reg.UpsertAccount(recErr)
	if err := p.vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}
	keyB := provider.CacheKey("agy", recErr.ID)
	if err := p.cache.RecordSuccess(ctx, keyB, "", provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     recErr.ID,
		Plan:          PlanPayGo,
		Source:        "api",
		FetchedAt:     now.Add(-2 * time.Hour),
		Buckets:       poisonedBuckets,
		BindingRemPct: &pct100,
		LimitingGroup: "Gemini Models",
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	snapB, errB := p.FetchQuotaWithForce(ctx, recErr, false, true)
	if errB == nil {
		t.Fatalf("expected error for expired PayGo token without refresh_token")
	}
	if !snapB.Stale || snapB.Plan != PlanPayGo || len(snapB.Buckets) != 0 || snapB.BindingRemPct != nil || snapB.Error == "" {
		t.Fatalf("expected sanitized stale error PayGo snapshot, got %+v", snapB)
	}

	// Case C: legacy upgrade where accounts.json has AuthMethod="gcp", Plan="" and usage-cache.json
	// has a fresh unclassified entry (Plan="") with synthetic 100% buckets: non-forced FetchQuota
	// immediately classifies via loadCodeAssist, persists Plan="paygo", and overwrites the cache.
	upgradeTF := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.upgrade", RefreshToken: "1//upgrade", Expiry: now.Add(time.Hour).Format(time.RFC3339)},
		AuthMethod:   AuthMethodGCP,
		ProjectID:    "gcp-upgrade-proj",
		Region:       "global",
		IDTokenEmail: "paygo-upgrade@example.com",
	}
	recUpgrade, err := p.storeTokenLocked(reg, upgradeTF, "paygo-upgrade", false)
	if err != nil {
		t.Fatal(err)
	}
	recUpgrade.Plan = ""
	reg.UpsertAccount(recUpgrade)
	if err := p.vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}
	keyC := provider.CacheKey("agy", recUpgrade.ID)
	if err := p.cache.RecordSuccess(ctx, keyC, "", provider.QuotaSnapshot{
		Provider:      "agy",
		AccountID:     recUpgrade.ID,
		Plan:          "",
		Source:        "api",
		FetchedAt:     now,
		Buckets:       poisonedBuckets,
		BindingRemPct: &pct100,
		LimitingGroup: "Gemini Models",
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	snapC, err := p.FetchQuotaWithForce(ctx, recUpgrade, false, false)
	if err != nil {
		t.Fatalf("upgrade FetchQuotaWithForce: %v", err)
	}
	if lcaHits.Load() != 1 || snapC.Plan != PlanPayGo || snapC.Source != PlanPayGo || len(snapC.Buckets) != 0 || snapC.BindingRemPct != nil {
		t.Fatalf("expected upgrade path to classify PayGo immediately: lcaHits=%d snap=%+v", lcaHits.Load(), snapC)
	}
	regAfter, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	persisted, ok := regAfter.FindAccount("agy", recUpgrade.ID)
	if !ok || persisted.Plan != PlanPayGo {
		t.Fatalf("expected persisted Plan=%q after upgrade classification, got %+v", PlanPayGo, persisted)
	}
}

// agy v1.5.32 reads its unified session marker from ~/.gemini/antigravity-unified-session and
// ignores the v1.5.31 marker beside the token file. Without it agy starts a fresh browser login.
func TestUnifiedSessionMarkerV1532Location(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, home := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	if want := filepath.Join(home, ".gemini", "antigravity-unified-session"); p.agyPaths.UnifiedSessionMarker != want {
		t.Fatalf("UnifiedSessionMarker = %q, want %q", p.agyPaths.UnifiedSessionMarker, want)
	}

	// Native agy v1.5.32 sign-in writes only the new marker; capture must still see a unified account.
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
	if err := os.WriteFile(p.agyPaths.UnifiedSessionMarker, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	recPayGo, err := p.CaptureLive(ctx, "paygo")
	if err != nil {
		t.Fatalf("CaptureLive with only the v1.5.32 marker: %v", err)
	}
	if recPayGo.AuthMethod != AuthMethodGCP {
		t.Fatalf("CaptureLive AuthMethod = %q, want %q", recPayGo.AuthMethod, AuthMethodGCP)
	}

	// Live state left by older subhop: v1.5.31 marker only. Doctor must warn, and
	// re-selecting the same account must repair it instead of returning an idempotent no-op.
	if err := os.Remove(p.agyPaths.UnifiedSessionMarker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedSessionFile, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	foundMissingV1532Warn := false
	for _, c := range p.Doctor(ctx, reg) {
		if c.Name == "agy.unified_session_markers" && c.Status == "warn" {
			foundMissingV1532Warn = true
		}
	}
	if !foundMissingV1532Warn {
		t.Fatalf("expected Doctor warning when v1.5.32 unified marker is missing")
	}
	res, err := p.Switch(ctx, recPayGo.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch to repair markers: %v", err)
	}
	if !res.Switched {
		t.Fatalf("expected repair switch, got idempotent no-op: %+v", res)
	}
	if !pathExistsNoFollow(p.agyPaths.UnifiedSessionMarker) || !pathExistsNoFollow(p.agyPaths.UnifiedSessionFile) {
		t.Fatalf("expected both unified session markers after repair switch")
	}
	// After repair, Doctor must not warn about unified session markers.
	reg, _ = p.vault.LoadRegistry()
	for _, c := range p.Doctor(ctx, reg) {
		if c.Name == "agy.unified_session_markers" {
			t.Fatalf("unexpected Doctor warning after marker repair: %+v", c)
		}
	}
}

func TestResolveAgyPathsUnifiedSessionMarkerOverride(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	dataDir := filepath.Join(t.TempDir(), "data")

	// Default home layout places v1.5.32 marker under ~/.gemini/.
	t.Setenv("SUBHOP_AGY_TOKEN_FILE", "")
	def := ResolveAgyPaths(home, dataDir)
	if want := filepath.Join(home, ".gemini", "antigravity-unified-session"); def.UnifiedSessionMarker != want {
		t.Fatalf("default UnifiedSessionMarker = %q, want %q", def.UnifiedSessionMarker, want)
	}

	// Standard nested override under .../antigravity-cli/ places marker in parent directory.
	nestedRoot := filepath.Join(t.TempDir(), "custom", ".gemini")
	t.Setenv("SUBHOP_AGY_TOKEN_FILE", filepath.Join(nestedRoot, "antigravity-cli", "antigravity-oauth-token"))
	nested := ResolveAgyPaths(home, dataDir)
	if want := filepath.Join(nestedRoot, "antigravity-unified-session"); nested.UnifiedSessionMarker != want {
		t.Fatalf("nested UnifiedSessionMarker = %q, want %q", nested.UnifiedSessionMarker, want)
	}

	// Flat override (e.g. /tmp/tok or <tmpdir>/token) keeps marker inside cliDir instead of escaping to parent/root.
	flatDir := filepath.Join(t.TempDir(), "isolated")
	t.Setenv("SUBHOP_AGY_TOKEN_FILE", filepath.Join(flatDir, "tok"))
	flat := ResolveAgyPaths(home, dataDir)
	if want := filepath.Join(flatDir, "antigravity-unified-session"); flat.UnifiedSessionMarker != want {
		t.Fatalf("flat UnifiedSessionMarker = %q, want %q", flat.UnifiedSessionMarker, want)
	}
	if want := filepath.Join(flatDir, "cache", "onboarding.json"); flat.OnboardingFile != want {
		t.Fatalf("flat OnboardingFile = %q, want %q", flat.OnboardingFile, want)
	}
}

func TestAgyOnboardingSyncAcrossTracksRollbackLoginAndRun(t *testing.T) {
	kr := &mockKeyring{available: false}
	p, home := newTestProvider(t, kr)
	p.SetStorageMode("file")
	ctx := context.Background()

	// 1. Seed live consumer account with consumer-only onboarding.json + custom key.
	initialOnboarding := "{\n  \"consumerOnboardingComplete\": true,\n  \"customFlag\": \"keep-me\",\n  \"previousAuthMethod\": \"\"\n}\n"
	if err := os.MkdirAll(filepath.Dir(p.agyPaths.OnboardingFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.OnboardingFile, []byte(initialOnboarding), 0o600); err != nil {
		t.Fatal(err)
	}
	if need, detail := NeedsOnboardingSync(p.agyPaths.OnboardingFile, AuthMethodConsumer); !need || detail != "missing onboardingComplete in cache/onboarding.json" {
		t.Fatalf("NeedsOnboardingSync(consumer with only consumerOnboardingComplete) = (%v, %q), want (true, missing onboardingComplete)", need, detail)
	}

	tfConsumer := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.cons", RefreshToken: "1//cons", TokenType: "Bearer"},
		AuthMethod:   AuthMethodConsumer,
		Unified:      true,
		IDToken:      makeJWT("sub-cons-onb", "cons@example.com"),
		IDTokenEmail: "cons@example.com",
	}
	rawConsumer, err := MarshalTokenFile(tfConsumer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.agyPaths.UnifiedCLITokenFile, rawConsumer, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range p.agyPaths.UnifiedSessionFiles() {
		if err := os.MkdirAll(filepath.Dir(m), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(m, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	recConsumer, err := p.CaptureLive(ctx, "consumer-main")
	if err != nil {
		t.Fatalf("CaptureLive consumer: %v", err)
	}

	// CaptureLive backfills onboardingComplete while keeping customFlag intact.
	gotAfterCapture, err := os.ReadFile(p.agyPaths.OnboardingFile)
	if err != nil {
		t.Fatal(err)
	}
	wantAfterCapture := "{\n  \"consumerOnboardingComplete\": true,\n  \"customFlag\": \"keep-me\",\n  \"onboardingComplete\": true,\n  \"previousAuthMethod\": \"\"\n}\n"
	if string(gotAfterCapture) != wantAfterCapture {
		t.Fatalf("CaptureLive onboarding.json =\n%s\nwant:\n%s", string(gotAfterCapture), wantAfterCapture)
	}

	// 2. Store a GCP PayGo account directly in the vault (simulating `subhop import`).
	reg, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	tfPayGo := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.paygo", RefreshToken: "1//paygo", TokenType: "Bearer"},
		AuthMethod:   AuthMethodGCP,
		Unified:      true,
		IDToken:      makeJWT("sub-paygo-onb", "paygo@example.com"),
		IDTokenEmail: "paygo@example.com",
		ProjectID:    "onb-gcp-proj",
		Region:       "global",
	}
	recPayGo, err := p.storeTokenLocked(reg, tfPayGo, "paygo", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.vault.SaveRegistry(reg); err != nil {
		t.Fatal(err)
	}

	// NeedsLocalConfigSync and Doctor detect missing enterpriseOnboardingComplete before switching.
	needSync, needDetail := p.NeedsLocalConfigSync(ctx)
	if !needSync || needDetail != "missing enterpriseOnboardingComplete in cache/onboarding.json" {
		t.Fatalf("NeedsLocalConfigSync = (%v, %q), want (true, missing enterpriseOnboardingComplete)", needSync, needDetail)
	}
	foundOnbWarn := false
	for _, c := range p.Doctor(ctx, reg) {
		if c.Name == "agy.onboarding" {
			if c.Status != "warn" {
				t.Fatalf("expected agy.onboarding warn before sync, got %+v", c)
			}
			foundOnbWarn = true
		}
	}
	if !foundOnbWarn {
		t.Fatal("expected agy.onboarding check in Doctor output")
	}

	// 3. Corrupt onboarding.json before switching consumer -> PayGo: Switch must roll back ALL surfaces cleanly.
	corruptOnboarding := "{corrupt-onboarding-json"
	if err := os.WriteFile(p.agyPaths.OnboardingFile, []byte(corruptOnboarding), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, serr := p.Switch(ctx, recPayGo.ID, provider.SwitchOptions{}); serr == nil {
		t.Fatal("expected Switch to fail and roll back when onboarding.json is corrupt")
	}
	restoredOnb, _ := os.ReadFile(p.agyPaths.OnboardingFile)
	if string(restoredOnb) != corruptOnboarding {
		t.Fatalf("expected corrupt onboarding.json restored on rollback, got %q", string(restoredOnb))
	}
	liveAfterRollback, err := p.InspectLive(ctx, reg.Accounts)
	if err != nil || liveAfterRollback.MatchedID != recConsumer.ID {
		t.Fatalf("expected live token rolled back to consumer, got %+v err=%v", liveAfterRollback, err)
	}

	// Restore valid consumer-only onboarding.json, then SyncLocalConfig converges both tracks and is a 0-write no-op on repeat.
	if err := os.WriteFile(p.agyPaths.OnboardingFile, []byte(wantAfterCapture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.SyncLocalConfig(ctx); err != nil {
		t.Fatalf("SyncLocalConfig: %v", err)
	}
	gotSynced, err := os.ReadFile(p.agyPaths.OnboardingFile)
	if err != nil {
		t.Fatal(err)
	}
	wantBothTracks := "{\n  \"consumerOnboardingComplete\": true,\n  \"customFlag\": \"keep-me\",\n  \"enterpriseOnboardingComplete\": true,\n  \"onboardingComplete\": true,\n  \"previousAuthMethod\": \"\"\n}\n"
	if string(gotSynced) != wantBothTracks {
		t.Fatalf("synced onboarding.json =\n%s\nwant:\n%s", string(gotSynced), wantBothTracks)
	}
	past := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(p.agyPaths.OnboardingFile, past, past); err != nil {
		t.Fatal(err)
	}
	if err := p.SyncLocalConfig(ctx); err != nil {
		t.Fatalf("second SyncLocalConfig: %v", err)
	}
	if st, err := os.Stat(p.agyPaths.OnboardingFile); err != nil || !st.ModTime().Equal(past) {
		t.Fatalf("expected idempotent SyncLocalConfig to perform 0 writes, mtime=%v want=%v err=%v", st.ModTime(), past, err)
	}

	// Switch consumer -> PayGo succeeds and preserves both tracks.
	if _, err := p.Switch(ctx, recPayGo.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to PayGo: %v", err)
	}
	regAfterSwitch, _ := p.vault.LoadRegistry()
	for _, c := range p.Doctor(ctx, regAfterSwitch) {
		if c.Name == "agy.onboarding" && (c.Status != "ok" || c.Detail != "onboarding tracks synced (consumer, gcp)") {
			t.Fatalf("unexpected agy.onboarding after switch: %+v", c)
		}
	}

	// 4. Symlinked onboarding.json is rejected by SyncOnboardingJSON and flagged as fail by Doctor.
	if runtime.GOOS != "windows" {
		targetFile := filepath.Join(home, "outside-onboarding.json")
		if err := os.WriteFile(targetFile, []byte(wantBothTracks), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(p.agyPaths.OnboardingFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetFile, p.agyPaths.OnboardingFile); err != nil {
			t.Fatal(err)
		}
		if err := SyncOnboardingJSON(p.agyPaths.OnboardingFile, AuthMethodGCP); err == nil {
			t.Fatal("expected SyncOnboardingJSON to reject symlink target")
		}
		foundSymlinkFail := false
		for _, c := range p.Doctor(ctx, regAfterSwitch) {
			if c.Name == "agy.onboarding" && c.Status == "fail" {
				foundSymlinkFail = true
			}
		}
		if !foundSymlinkFail {
			t.Fatal("expected Doctor fail on symlinked onboarding.json")
		}
		if err := os.Remove(p.agyPaths.OnboardingFile); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.agyPaths.OnboardingFile, []byte(wantBothTracks), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 5. Login seeds live onboarding.json into temp HOME and syncs new track into live onboarding.json even with Activate=false.
	if runtime.GOOS != "windows" {
		// Reset live onboarding to consumer-only, then run Login(GCP=true, Activate=false).
		if err := os.WriteFile(p.agyPaths.OnboardingFile, []byte(wantAfterCapture), 0o600); err != nil {
			t.Fatal(err)
		}
		seedObservedPath := filepath.Join(t.TempDir(), "observed-seed.json")
		fakeLoginBin := filepath.Join(t.TempDir(), "fake-agy-login-onb")
		loginScript := "#!/bin/sh\nset -e\ncp \"$HOME/.gemini/antigravity-cli/cache/onboarding.json\" \"" + seedObservedPath + "\"\ncat > \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified\" <<'EOF'\n{\"token\":{\"access_token\":\"ya29.login-gcp\",\"refresh_token\":\"1//login-gcp\",\"token_type\":\"Bearer\"},\"auth_method\":\"gcp\",\"unified\":true,\"id_token_email\":\"login-gcp@example.com\"}\nEOF\n: > \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified-session\"\n"
		if err := os.WriteFile(fakeLoginBin, []byte(loginScript), 0o700); err != nil {
			t.Fatal(err)
		}
		p.SetAgyBin(fakeLoginBin)
		if _, err := p.Login(ctx, provider.LoginOptions{GCP: true, ProjectID: "login-proj", Region: "global", Alias: "login-gcp", Activate: false}); err != nil {
			t.Fatalf("Login GCP: %v", err)
		}
		seededBytes, err := os.ReadFile(seedObservedPath)
		if err != nil {
			t.Fatalf("expected live onboarding.json seeded into isolated login temp HOME: %v", err)
		}
		if string(seededBytes) != wantAfterCapture {
			t.Fatalf("seeded login onboarding.json =\n%s\nwant:\n%s", string(seededBytes), wantAfterCapture)
		}
		afterLoginOnb, err := os.ReadFile(p.agyPaths.OnboardingFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterLoginOnb) != wantBothTracks {
			t.Fatalf("live onboarding.json after Login(Activate=false) =\n%s\nwant:\n%s", string(afterLoginOnb), wantBothTracks)
		}

		// 6. Isolated `subhop run agy` seeds cache/onboarding.json inside the isolated profile HOME.
		runObservedPath := filepath.Join(t.TempDir(), "observed-run-onb.json")
		fakeRunBin := filepath.Join(t.TempDir(), "fake-agy-run-onb")
		runScript := "#!/bin/sh\nset -e\ncp \"$HOME/.gemini/antigravity-cli/cache/onboarding.json\" \"" + runObservedPath + "\"\n"
		if err := os.WriteFile(fakeRunBin, []byte(runScript), 0o700); err != nil {
			t.Fatal(err)
		}
		p.SetAgyBin(fakeRunBin)
		exitCode, err := p.Run(ctx, recPayGo, provider.RunOptions{Args: []string{"-p", "hi"}})
		if err != nil || exitCode != 0 {
			t.Fatalf("Run isolated PayGo: exit=%d err=%v", exitCode, err)
		}
		runOnbBytes, err := os.ReadFile(runObservedPath)
		if err != nil {
			t.Fatalf("expected cache/onboarding.json seeded inside isolated Run profile: %v", err)
		}
		if string(runOnbBytes) != wantBothTracks {
			t.Fatalf("isolated Run onboarding.json =\n%s\nwant:\n%s", string(runOnbBytes), wantBothTracks)
		}
	}
}
