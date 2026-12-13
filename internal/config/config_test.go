package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolvePathsEnvOverride(t *testing.T) {
	tmp := t.TempDir()
	custom := filepath.Join(tmp, "custom-home")
	t.Setenv("SUBHOP_HOME", custom)

	paths, err := ResolvePaths()
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if paths.DataDir != custom {
		t.Fatalf("DataDir = %q, want %q", paths.DataDir, custom)
	}
	if paths.RegistryFile != filepath.Join(custom, "registry.json") {
		t.Fatalf("RegistryFile = %q", paths.RegistryFile)
	}
	if paths.JournalFile != filepath.Join(custom, ".journal.json") {
		t.Fatalf("JournalFile = %q", paths.JournalFile)
	}
}

func TestSettingsRoundTripAndDefaults(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("SUBHOP_NO_UPDATE_CHECK", "")
	t.Setenv("DO_NOT_TRACK", "")
	t.Setenv("SUBHOP_AGY_STORAGE", "")
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "sub", "config.json")

	// Missing file returns defaults.
	s, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings missing: %v", err)
	}
	if !s.EncryptSnapshots || !s.ClaudeAutoApproveMoves || s.RotateThreshold != 10 || s.MinBackupQuota != 25 || s.BackupRetention != 5 {
		t.Fatalf("unexpected defaults: %+v", s)
	}

	s.DefaultProvider = "claude"
	s.RotateThreshold = 15
	s.AgyStorageMode = "file"
	s.EncryptSnapshots = false
	if err := SaveSettings(cfgPath, s); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if mode := st.Mode().Perm(); mode != 0o600 {
			t.Fatalf("perm = %o, want 0600", mode)
		}
	}

	loaded, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings saved: %v", err)
	}
	if loaded.DefaultProvider != "claude" || loaded.RotateThreshold != 15 || loaded.AgyStorageMode != "file" || loaded.EncryptSnapshots {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}

	// Env overrides apply dynamically.
	t.Setenv("NO_COLOR", "1")
	t.Setenv("SUBHOP_AGY_STORAGE", "keyring")
	envLoaded, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings env: %v", err)
	}
	if !envLoaded.NoColor || envLoaded.AgyStorageMode != "keyring" {
		t.Fatalf("env overrides failed: %+v", envLoaded)
	}
}

func TestSaveSettingsRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires privilege on windows")
	}
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := SaveSettings(link, DefaultSettings()); err == nil {
		t.Fatal("expected error writing through symlink")
	}
}

func TestRuntimeBuildInfo(t *testing.T) {
	bi := RuntimeBuildInfo("v1.0.0", "abc123", "2026-12-08")
	if bi.Version != "v1.0.0" || bi.Commit != "abc123" || bi.Date != "2026-12-08" {
		t.Fatalf("unexpected build info: %+v", bi)
	}
	bi2 := RuntimeBuildInfo("", "", "")
	if bi2.Version == "" || bi2.GoVer == "" {
		t.Fatalf("missing fallback build info: %+v", bi2)
	}
}

func TestExpandTildeAndDefaultDataDir(t *testing.T) {
	home := "/home/tester"
	if got := expandTilde(home, "~"); got != home {
		t.Fatalf("expandTilde(~) = %q", got)
	}
	if got := expandTilde(home, "~/sub"); got != filepath.Join(home, "sub") {
		t.Fatalf("expandTilde(~/sub) = %q", got)
	}
	if got := expandTilde(home, "/abs/path"); got != "/abs/path" {
		t.Fatalf("expandTilde(/abs/path) = %q", got)
	}
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg-test")
	if got := defaultDataDir(home); got != filepath.Join("/tmp/xdg-test", "subhop") && runtime.GOOS != "windows" {
		t.Fatalf("defaultDataDir with XDG = %q", got)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := defaultDataDir(home); got == "" {
		t.Fatal("defaultDataDir without XDG returned empty")
	}
	// Invalid values normalize to defaults.
	bad := Settings{
		DefaultProvider:   "invalid",
		DefaultStrategy:   "bogus",
		WarnPct:           150,
		UsageFreshnessSec: -10,
		AgyStorageMode:    "bogus",
		RotateThreshold:   200,
		MinBackupQuota:    -5,
		BackupRetention:   0,
	}.Normalize()
	if bad.DefaultProvider != "" || bad.DefaultStrategy != "" || bad.WarnPct != 0 || bad.UsageFreshnessSec != 0 || bad.AgyStorageMode != "auto" || bad.RotateThreshold != 10 || bad.MinBackupQuota != 25 || bad.BackupRetention != 5 {
		t.Fatalf("Normalize did not fix invalid fields: %+v", bad)
	}
	good := Settings{
		DefaultStrategy:   "weekly-first",
		WarnPct:           20,
		UsageFreshnessSec: 300,
	}.NormalizeStored()
	if good.DefaultStrategy != "weekly-first" || good.WarnPct != 20 || good.UsageFreshnessSec != 300 {
		t.Fatalf("NormalizeStored dropped valid fields: %+v", good)
	}
	// Corrupted settings JSON returns error.
	badFile := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badFile, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(badFile); err == nil {
		t.Fatal("expected parse error for corrupted settings")
	}
}

func TestClaudeAutoApproveMovesDefaultsLegacyAndEnvOverrides(t *testing.T) {
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	// 1. DefaultSettings enables ClaudeAutoApproveMoves.
	def := DefaultSettings()
	if !def.ClaudeAutoApproveMoves {
		t.Fatal("expected DefaultSettings().ClaudeAutoApproveMoves to be true")
	}

	// 2. Older config.json without claude_auto_approve_moves inherits true.
	legacyJSON := `{"schema_version":1,"encrypt_snapshots":true,"share_history_on_run":true}`
	if err := os.WriteFile(cfgPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedLegacy, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings legacy: %v", err)
	}
	if !loadedLegacy.ClaudeAutoApproveMoves {
		t.Fatal("expected legacy config.json without claude_auto_approve_moves to default to true")
	}

	// 3. Explicit false persists across SaveSettings / LoadSettingsStored.
	loadedLegacy.ClaudeAutoApproveMoves = false
	if err := SaveSettings(cfgPath, loadedLegacy); err != nil {
		t.Fatalf("SaveSettings false: %v", err)
	}
	loadedFalse, err := LoadSettingsStored(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettingsStored false: %v", err)
	}
	if loadedFalse.ClaudeAutoApproveMoves {
		t.Fatal("expected explicit false to persist in config.json")
	}

	// 4. Env overrides work in both directions without altering stored file.
	for _, truthy := range []string{"1", "true", "yes", "on", "TRUE"} {
		t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", truthy)
		s, err := LoadSettings(cfgPath)
		if err != nil {
			t.Fatalf("LoadSettings env=%q: %v", truthy, err)
		}
		if !s.ClaudeAutoApproveMoves {
			t.Fatalf("expected SUBHOP_CLAUDE_AUTO_APPROVE_MOVES=%q to override false -> true", truthy)
		}
	}

	loadedFalse.ClaudeAutoApproveMoves = true
	if err := SaveSettings(cfgPath, loadedFalse); err != nil {
		t.Fatalf("SaveSettings true: %v", err)
	}
	for _, falsy := range []string{"0", "false", "no", "off", "FALSE"} {
		t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", falsy)
		s, err := LoadSettings(cfgPath)
		if err != nil {
			t.Fatalf("LoadSettings env=%q: %v", falsy, err)
		}
		if s.ClaudeAutoApproveMoves {
			t.Fatalf("expected SUBHOP_CLAUDE_AUTO_APPROVE_MOVES=%q to override true -> false", falsy)
		}
	}

	// Invalid env value leaves stored setting untouched.
	t.Setenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES", "maybe")
	sInvalid, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings invalid env: %v", err)
	}
	if !sInvalid.ClaudeAutoApproveMoves {
		t.Fatal("invalid SUBHOP_CLAUDE_AUTO_APPROVE_MOVES must leave stored true untouched")
	}
}

func TestAutoIncludeAPIKeyDefaultsAndEnvOverrides(t *testing.T) {
	t.Setenv("SUBHOP_AUTO_INCLUDE_API_KEY", "")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	def := DefaultSettings()
	if def.AutoIncludeAPIKey {
		t.Fatal("expected DefaultSettings().AutoIncludeAPIKey to be false")
	}

	if err := SaveSettings(cfgPath, def); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	t.Setenv("SUBHOP_AUTO_INCLUDE_API_KEY", "true")
	loaded, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings: %v", err)
	}
	if !loaded.AutoIncludeAPIKey {
		t.Fatal("expected SUBHOP_AUTO_INCLUDE_API_KEY=true to override stored false")
	}
	stored, err := LoadSettingsStored(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettingsStored: %v", err)
	}
	if stored.AutoIncludeAPIKey {
		t.Fatal("LoadSettingsStored must not bake transient env var")
	}
}
