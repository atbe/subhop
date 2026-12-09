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

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "sub", "config.json")

	// Missing file returns defaults.
	s, err := LoadSettings(cfgPath)
	if err != nil {
		t.Fatalf("LoadSettings missing: %v", err)
	}
	if !s.EncryptSnapshots || s.RotateThreshold != 10 || s.MinBackupQuota != 25 || s.BackupRetention != 5 {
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
