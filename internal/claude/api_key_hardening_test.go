package claude

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestClaudeAPIKeyRunIsolatedStripsHostHelperAndMigratesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed OAuth account + API-key account, then activate API-key account on host
	// so host ~/.claude/settings.json has subhop's apiKeyHelper installed.
	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-iso-access-1234567890","refreshToken":"sk-ant-ort01-iso-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-iso","organizationUuid":"org-iso"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-iso","emailAddress":"iso@example.com","organizationUuid":"org-iso"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	if err := os.WriteFile(cp.SettingsFile, []byte(`{"theme":"dark"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	oauthRec, err := te.prov.CaptureLive(ctx, "iso-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	hostAPIKey := "sk-ant-api03-hostkeyisolated1111111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, hostAPIKey, "iso-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to host API key: %v", err)
	}

	// Pre-seed a legacy symlink in the OAuth session dir pointing at host settings.json.
	oauthSessDir := te.prov.sessionDirFor(oauthRec.ID)
	if err := os.MkdirAll(oauthSessDir, 0o700); err != nil {
		t.Fatalf("mkdir sess dir: %v", err)
	}
	if err := os.Symlink(cp.SettingsFile, filepath.Join(oauthSessDir, "settings.json")); err != nil {
		t.Fatalf("seed legacy symlink: %v", err)
	}

	fakeBin := filepath.Join(t.TempDir(), "fake-claude")
	script := "#!/bin/sh\nprintf 'KEY=%s|DIR=%s\\n' \"$ANTHROPIC_API_KEY\" \"$CLAUDE_CONFIG_DIR\"\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake claude: %v", err)
	}
	te.prov.SetClaudeBin(fakeBin)
	te.envMap["ANTHROPIC_API_KEY"] = "sk-ant-api03-unrelatedambient99999999999"

	// 1. Isolated OAuth run must migrate legacy symlink -> isolated regular file with subhop apiKeyHelper stripped.
	var outBuf bytes.Buffer
	te.prov.stdout = &outBuf
	code, err := te.prov.RunIsolated(ctx, oauthRec, nil, false)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated OAuth failed: code=%d err=%v", code, err)
	}
	if !strings.HasPrefix(outBuf.String(), "KEY=|") {
		t.Fatalf("expected ambient ANTHROPIC_API_KEY stripped for OAuth run, got %q", outBuf.String())
	}
	sessSettingsPath := filepath.Join(oauthSessDir, "settings.json")
	info, err := os.Lstat(sessSettingsPath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected isolated regular settings.json (not symlink), err=%v mode=%v", err, info.Mode())
	}
	sessSettingsBytes, _ := os.ReadFile(sessSettingsPath)
	if _, hasHelper, _ := extractSettingsAPIKeyHelper(sessSettingsBytes); hasHelper {
		t.Fatalf("isolated OAuth settings.json still contains host apiKeyHelper: %s", string(sessSettingsBytes))
	}
	if !strings.Contains(string(sessSettingsBytes), `"theme": "dark"`) {
		t.Fatalf("expected user settings preserved in isolated settings.json, got %s", string(sessSettingsBytes))
	}
	// Host settings.json must still retain its active apiKeyHelper untouched.
	hostSettingsBytes, _ := os.ReadFile(cp.SettingsFile)
	if _, hasHostHelper, _ := extractSettingsAPIKeyHelper(hostSettingsBytes); !hasHostHelper {
		t.Fatalf("host settings.json apiKeyHelper was unexpectedly removed")
	}

	// 2. Active API-key shortcut path must replace an unrelated ambient ANTHROPIC_API_KEY with the active API key.
	outBuf.Reset()
	code, err = te.prov.RunIsolated(ctx, apiRec, nil, false)
	if err != nil || code != 0 {
		t.Fatalf("RunIsolated active API-key failed: code=%d err=%v", code, err)
	}
	if !strings.HasPrefix(outBuf.String(), "KEY="+hostAPIKey+"|") {
		t.Fatalf("expected active API-key shortcut to override ambient key with %q, got %q", hostAPIKey, outBuf.String())
	}
}

func TestClaudeAPIKeySevenSurfaceBackupNeverPrunesAndCleansUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	// Force tiny BackupRetention=2 to prove 7-surface switches use journal-scoped
	// backups that are never pruned mid-switch.
	settings := config.DefaultSettings()
	settings.BackupRetention = 2
	_ = te.vault.Close()
	v2, err := store.OpenVault(te.paths, settings)
	if err != nil {
		t.Fatalf("reopen vault: %v", err)
	}
	t.Cleanup(func() { _ = v2.Close() })
	te.vault = v2
	te.keychain = newMockKeychain(true)
	te.prov = New(te.paths, te.vault, settings)
	te.prov.SetKeychain(te.keychain)
	te.prov.SetAPIKeyHelperSettle(0)
	te.prov.envLookup = func(k string) (string, bool) { v, ok := te.envMap[k]; return v, ok }
	te.prov.envList = func() []string { return nil }

	ctx := context.Background()
	cp := te.prov.claudePaths()

	// Seed OAuth in both .credentials.json and Keychain with mcpOAuth + settings.json + global config.
	oauthDoc := `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-seven-access-1234567890","refreshToken":"sk-ant-ort01-seven-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-7","organizationUuid":"org-7"},"mcpOAuth":{"s":{"t":"k"}}}`
	if err := os.WriteFile(cp.CredentialsFile, []byte(oauthDoc), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, []byte(oauthDoc)); err != nil {
		t.Fatalf("write kc: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-7","emailAddress":"seven@example.com","organizationUuid":"org-7"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	if err := os.WriteFile(cp.SettingsFile, []byte(`{"theme":"light"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	// Pre-populate stale helper files + API-key Keychain so all 7 surfaces exist and get backed up!
	if err := os.WriteFile(cp.APIKeyHelperScript, []byte("#!/bin/sh\necho old\n"), 0o700); err != nil {
		t.Fatalf("write old script: %v", err)
	}
	if err := os.WriteFile(cp.APIKeyHelperKeyFile, []byte("old-key\n"), 0o600); err != nil {
		t.Fatalf("write old key: %v", err)
	}
	if err := te.keychain.Write(ctx, cp.APIKeyKeychainService, cp.KeychainAccount, []byte("sk-ant-api03-oldkey000000000000000000000")); err != nil {
		t.Fatalf("write old api kc: %v", err)
	}

	oauthRec, err := te.prov.CaptureLive(ctx, "seven-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-sevensurface1111111111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "seven-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// Fault-inject failure on final global config write -> rollback must succeed using ALL 7 backups!
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			return errors.New("simulated failure on final surface")
		}
		return store.WriteFileAtomic(path, data, perm)
	})
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch to fail on final surface")
	}

	// Verify OAuth creds, Keychain, settings, and pre-existing helper script were ALL restored intact!
	gotCreds, _ := os.ReadFile(cp.CredentialsFile)
	if !bytes.Contains(gotCreds, []byte("sk-ant-oat01-seven-access-1234567890")) {
		t.Fatalf("first backup (.credentials.json) was pruned or failed to restore: %s", string(gotCreds))
	}
	gotKC, okKC, _ := te.keychain.Read(ctx, cp.KeychainService, cp.KeychainAccount)
	if !okKC || !bytes.Contains(gotKC, []byte("sk-ant-oat01-seven-access-1234567890")) {
		t.Fatalf("second backup (OAuth Keychain) was pruned or failed to restore")
	}
	gotSettings, _ := os.ReadFile(cp.SettingsFile)
	if _, hasHelper, _ := extractSettingsAPIKeyHelper(gotSettings); hasHelper {
		t.Fatalf("settings.json rollback failed: %s", string(gotSettings))
	}
	// Verify committed journal cleaned up journal-claude-* backup files.
	entries, _ := os.ReadDir(te.paths.BackupsDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "journal-claude-") {
			t.Fatalf("expected journal-scoped backup cleaned up after commit, found %s", e.Name())
		}
	}
	_ = oauthRec
}

func TestClaudeAPIKeyHelperDriftShadowingSymlinksAndDoctor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-drf-access-1234567890","refreshToken":"sk-ant-ort01-drf-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-drf","organizationUuid":"org-drf"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-drf","emailAddress":"drf@example.com","organizationUuid":"org-drf"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	oauthRec, err := te.prov.CaptureLive(ctx, "drf-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-driftkey1111111111111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "drf-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to API key: %v", err)
	}

	// 1. Tamper with .subhop-api-key content -> InspectLive must report drift, Doctor must warn,
	// and Switch(apiRec.ID) must NOT no-op and must repair the key file.
	if err := os.WriteFile(cp.APIKeyHelperKeyFile, []byte("sk-ant-api03-wrongkey9999999999999999999\n"), 0o600); err != nil {
		t.Fatalf("tamper key file: %v", err)
	}
	reg, _ := te.vault.LoadRegistry()
	liveID, err := te.prov.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive: %v", err)
	}
	if !liveID.KeyringFileDrift {
		t.Fatalf("expected KeyringFileDrift=true when .subhop-api-key content drifted")
	}
	foundHelperWarn := false
	for _, chk := range te.prov.DoctorReadOnly(ctx, reg) {
		if chk.Name == "claude.apikey_helper" && chk.Status == "warn" {
			foundHelperWarn = true
		}
	}
	if !foundHelperWarn {
		t.Fatalf("expected doctor claude.apikey_helper warn on drifted key file")
	}
	repairRes, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{})
	if err != nil || !repairRes.Switched {
		t.Fatalf("expected Switch to repair drifted helper key file (not no-op): res=%+v err=%v", repairRes, err)
	}
	repairedKey, _ := os.ReadFile(cp.APIKeyHelperKeyFile)
	if strings.TrimSpace(string(repairedKey)) != apiKey {
		t.Fatalf("repaired key file = %q, want %q", strings.TrimSpace(string(repairedKey)), apiKey)
	}

	// 2. Live OAuth credentials coexisting with leftover subhop apiKeyHelper (e.g. `claude /login`
	// while in API-key mode): InspectLive must NOT claim a clean OAuth match, and Doctor must warn!
	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-drf-access-1234567890","refreshToken":"sk-ant-ort01-drf-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-drf","organizationUuid":"org-drf"}}`), 0o600); err != nil {
		t.Fatalf("write oauth creds: %v", err)
	}
	liveShadow, err := te.prov.InspectLive(ctx, reg.AccountsForProvider(ProviderName))
	if err != nil {
		t.Fatalf("InspectLive shadowed: %v", err)
	}
	if !liveShadow.KeyringFileDrift || liveShadow.MatchedID != "" {
		t.Fatalf("expected shadowed OAuth to clear MatchedID and set KeyringFileDrift, got %+v", liveShadow)
	}

	// 3. Symlinked settings.json when switching back to OAuth must NOT delete helper script/key files.
	targetSettings := filepath.Join(t.TempDir(), "dotfiles-settings.json")
	curSettingsBytes, _ := os.ReadFile(cp.SettingsFile)
	if err := os.WriteFile(targetSettings, curSettingsBytes, 0o600); err != nil {
		t.Fatalf("write dotfiles settings: %v", err)
	}
	_ = os.Remove(cp.SettingsFile)
	if err := os.Symlink(targetSettings, cp.SettingsFile); err != nil {
		t.Fatalf("symlink settings.json: %v", err)
	}
	swBack, err := te.prov.Switch(ctx, oauthRec.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch to OAuth with symlinked settings.json: %v", err)
	}
	if !strings.Contains(strings.Join(swBack.Warnings, "\n"), "is a symlink") {
		t.Fatalf("expected symlink warning, got %v", swBack.Warnings)
	}
	if _, err := os.Stat(cp.APIKeyHelperScript); err != nil {
		t.Fatalf("helper script must NOT be deleted when symlinked settings.json still references it: %v", err)
	}
	if _, err := os.Stat(cp.APIKeyHelperKeyFile); err != nil {
		t.Fatalf("helper key file must NOT be deleted when symlinked settings.json still references it: %v", err)
	}

	// 4. Symlink on helper script path must be rejected before Switch mutates anything.
	_ = os.Remove(cp.SettingsFile)
	if err := os.WriteFile(cp.SettingsFile, []byte(`{}`+"\n"), 0o600); err != nil {
		t.Fatalf("restore regular settings.json: %v", err)
	}
	decoy := filepath.Join(t.TempDir(), "decoy.sh")
	_ = os.WriteFile(decoy, []byte("#!/bin/sh\n"), 0o700)
	_ = os.Remove(cp.APIKeyHelperScript)
	if err := os.Symlink(decoy, cp.APIKeyHelperScript); err != nil {
		t.Fatalf("symlink helper script: %v", err)
	}
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err == nil {
		t.Fatalf("expected Switch to reject symlinked apiKeyHelper script")
	}
	if info, lerr := os.Lstat(cp.APIKeyHelperScript); lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlinked apiKeyHelper script must remain untouched after rejection")
	}
}

func TestClaudeAPIKeyRollbackCorruptSettingsEmptyFileAndCanceledSettle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	te.keychain = newMockKeychain(true)
	te.prov.SetKeychain(te.keychain)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	oauthDoc := `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-can-access-1234567890","refreshToken":"sk-ant-ort01-can-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-can","organizationUuid":"org-can"}}`
	if err := te.keychain.Write(ctx, cp.KeychainService, cp.KeychainAccount, []byte(oauthDoc)); err != nil {
		t.Fatalf("write kc: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-can","emailAddress":"can@example.com","organizationUuid":"org-can"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	if _, err := te.prov.CaptureLive(ctx, "can-oauth"); err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-cancelkey111111111111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "can-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// 1. Cancel ctx during settle window while lock is still held -> rollback must use
	// context.WithoutCancel and cleanly delete API-key Keychain item + remove settings.json hook!
	te.prov.SetAPIKeyHelperSettle(2 * time.Second)
	cancelCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	_, err = te.prov.Switch(cancelCtx, apiRec.ID, provider.SwitchOptions{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during settle, got %v", err)
	}
	if _, found, _ := te.keychain.Read(ctx, cp.APIKeyKeychainService, cp.KeychainAccount); found {
		t.Fatalf("API-key Keychain item must be rolled back even when caller ctx was canceled")
	}
	if _, err := os.Stat(cp.APIKeyHelperScript); !os.IsNotExist(err) {
		t.Fatalf("helper script must be rolled back after canceled settle")
	}
	if pending, _ := te.vault.PendingJournalFor(ProviderName); pending != nil {
		t.Fatalf("expected journal committed after clean rollback, got %+v", pending)
	}

	// 2. Corrupt settings.json during rollback -> rollback must return an error, keep journal
	// pending, and NOT delete helper files while settings.json failed to roll back.
	te.prov.SetAPIKeyHelperSettle(0)
	te.prov.SetKeychain(nil) // Linux file mode so .subhop-api-key is created
	// Pre-create a 0-byte .subhop-api-key to also verify empty-file rollback does not leave secret bytes.
	if err := os.WriteFile(cp.CredentialsFile, []byte(oauthDoc), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.APIKeyHelperKeyFile, nil, 0o600); err != nil {
		t.Fatalf("write 0-byte key file: %v", err)
	}
	te.prov.SetWriteFileAtomic(func(path string, data []byte, perm os.FileMode) error {
		if path == cp.GlobalConfig {
			// Corrupt settings.json before returning failure so rollback hits corrupt settings.json.
			_ = os.WriteFile(cp.SettingsFile, []byte("{corrupt"), 0o600)
			return errors.New("simulated global config write error")
		}
		return store.WriteFileAtomic(path, data, perm)
	})
	_, err = te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{})
	if err == nil || !strings.Contains(err.Error(), "rollback also failed") {
		t.Fatalf("expected rollback failure on corrupt settings.json, got %v", err)
	}
	if pending, _ := te.vault.PendingJournalFor(ProviderName); pending == nil {
		t.Fatalf("expected pending journal retained when settings.json rollback failed")
	}
	// Helper script was newly created (!Existed) and must NOT be deleted when settings.json rollback failed.
	if _, err := os.Stat(cp.APIKeyHelperScript); err != nil {
		t.Fatalf("expected newly created helper script preserved while settings.json rollback failed: %v", err)
	}
	// Pre-existing 0-byte key file must be restored to 0 bytes (never left holding secret key!).
	restoredKeyBytes, _ := os.ReadFile(cp.APIKeyHelperKeyFile)
	if len(restoredKeyBytes) != 0 {
		t.Fatalf("expected 0-byte key file restored to empty, got %d bytes", len(restoredKeyBytes))
	}
}

func TestClaudeAPIKeyRollForwardChecksHelperAndCASAndIDCollision(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX apiKeyHelper test requires Unix")
	}
	t.Parallel()
	te := newTestEnv(t)
	ctx := context.Background()
	cp := te.prov.claudePaths()

	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-rf-access-1234567890","refreshToken":"sk-ant-ort01-rf-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-rf","organizationUuid":"org-rf"}}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(cp.GlobalConfig, []byte(`{"oauthAccount":{"accountUuid":"uuid-rf","emailAddress":"rf@example.com","organizationUuid":"org-rf"}}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	oauthRec, err := te.prov.CaptureLive(ctx, "rf-oauth")
	if err != nil {
		t.Fatalf("CaptureLive: %v", err)
	}
	apiKey := "sk-ant-api03-rollforwardkey1111111111111"
	apiRec, err := te.prov.AddAPIKey(ctx, apiKey, "rf-api")
	if err != nil {
		t.Fatalf("AddAPIKey: %v", err)
	}

	// 1. CAS guard prevents overwriting concurrent manual switch.
	casRes, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{
		ExpectVaultActiveID: "different-account-id",
	})
	if err != nil || casRes.Switched {
		t.Fatalf("expected ExpectVaultActiveID mismatch to abort without switching: res=%+v err=%v", casRes, err)
	}
	casLiveRes, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{
		ExpectVaultActiveID: oauthRec.ID,
		ExpectLiveID:        "different-live-id",
	})
	if err != nil || casLiveRes.Switched {
		t.Fatalf("expected ExpectLiveID mismatch to abort without switching: res=%+v err=%v", casLiveRes, err)
	}

	// 2. Roll-forward must NOT commit an OAuth switch journal if subhop apiKeyHelper is still installed.
	if _, err := te.prov.Switch(ctx, apiRec.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to API key: %v", err)
	}
	// Simulate crash mid API-key -> OAuth: OAuth creds written + registry updated, but settings.json still has subhop helper.
	if err := os.WriteFile(cp.CredentialsFile, []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat01-rf-access-1234567890","refreshToken":"sk-ant-ort01-rf-refresh-1234567890","expiresAt":4102444800000,"accountUuid":"uuid-rf","organizationUuid":"org-rf"}}`), 0o600); err != nil {
		t.Fatalf("write oauth creds: %v", err)
	}
	entry := store.JournalEntry{
		Provider:   ProviderName,
		StartedAt:  time.Now().UTC(),
		OutgoingID: apiRec.ID,
		TargetID:   oauthRec.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: surfaceCreds, Path: cp.CredentialsFile, Existed: true, ExpectedAfterFingerprint: oauthRec.Fingerprint},
			{Surface: surfaceSettings, Path: cp.SettingsFile, Existed: true},
		},
	}
	if te.prov.liveMatchesJournalTarget(ctx, cp, entry) {
		t.Fatalf("liveMatchesJournalTarget must return false when OAuth target still has subhop apiKeyHelper installed")
	}

	// 3. API-key ID prefix collision guard: seed an existing record with the same 8-hex prefix
	// but different fingerprint, then add the colliding key -> must assign extended ID without overwriting.
	key2 := "sk-ant-api03-collisioncheck2222222222222"
	fp2 := APIKeyFingerprint(key2)
	collidingID := DeriveAPIKeyAccountID(fp2)
	reg, _ := te.vault.LoadRegistry()
	reg.UpsertAccount(store.AccountRecord{
		ID:          collidingID,
		Provider:    ProviderName,
		Email:       "api-key:other",
		AuthMethod:  AuthMethodAPIKey,
		Plan:        PlanAPIKey,
		Fingerprint: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	})
	if err := te.vault.SaveRegistry(reg); err != nil {
		t.Fatalf("save colliding reg: %v", err)
	}
	rec2, err := te.prov.AddAPIKey(ctx, key2, "no-overwrite")
	if err != nil {
		t.Fatalf("AddAPIKey on prefix collision: %v", err)
	}
	if rec2.ID == collidingID {
		t.Fatalf("expected extended ID on prefix collision, got colliding %q", rec2.ID)
	}
	regAfter, _ := te.vault.LoadRegistry()
	if other, ok := regAfter.FindAccount(ProviderName, collidingID); !ok || other.Fingerprint != "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" {
		t.Fatalf("existing account with colliding prefix was overwritten: ok=%v rec=%+v", ok, other)
	}
}
