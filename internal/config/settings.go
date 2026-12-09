package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const CurrentSettingsSchema = 1

// Settings holds persisted user preferences in config.json.
type Settings struct {
	SchemaVersion     int    `json:"schema_version"`
	DefaultProvider   string `json:"default_provider,omitempty"`
	DefaultStrategy   string `json:"default_strategy,omitempty"`
	WarnPct           int    `json:"warn_pct,omitempty"`
	UsageFreshnessSec int    `json:"usage_freshness_sec,omitempty"`
	EncryptSnapshots  bool   `json:"encrypt_snapshots"`
	NoColor           bool   `json:"no_color,omitempty"`
	NoUpdateCheck     bool   `json:"no_update_check,omitempty"`
	AgyStorageMode    string `json:"agy_storage_mode,omitempty"`
	AgyDesktopSync    bool   `json:"agy_desktop_sync,omitempty"`
	AutoReload        bool   `json:"auto_reload,omitempty"`
	ShareHistoryOnRun bool   `json:"share_history_on_run"`
	RotateThreshold   int    `json:"rotate_threshold_pct"`
	MinBackupQuota    int    `json:"min_backup_quota_pct"`
	BackupRetention   int    `json:"backup_retention"`
}

// DefaultSettings returns safe baseline settings.
func DefaultSettings() Settings {
	return Settings{
		SchemaVersion:     CurrentSettingsSchema,
		EncryptSnapshots:  true,
		AgyStorageMode:    "auto",
		AgyDesktopSync:    false,
		ShareHistoryOnRun: true,
		RotateThreshold:   10,
		MinBackupQuota:    25,
		BackupRetention:   5,
	}
}

// NormalizeStored applies defaults to zero/invalid fields without baking transient env vars.
func (s Settings) NormalizeStored() Settings {
	d := DefaultSettings()
	if s.SchemaVersion <= 0 {
		s.SchemaVersion = d.SchemaVersion
	}
	switch strings.ToLower(strings.TrimSpace(s.DefaultProvider)) {
	case "claude", "agy", "codex":
		s.DefaultProvider = strings.ToLower(strings.TrimSpace(s.DefaultProvider))
	default:
		s.DefaultProvider = ""
	}
	switch strings.ToLower(strings.TrimSpace(s.DefaultStrategy)) {
	case "most-headroom", "weekly-first", "5h-first", "priority-weekly-first":
		s.DefaultStrategy = strings.ToLower(strings.TrimSpace(s.DefaultStrategy))
	default:
		s.DefaultStrategy = ""
	}
	if s.WarnPct < 0 || s.WarnPct > 100 {
		s.WarnPct = 0
	}
	if s.UsageFreshnessSec < 0 || s.UsageFreshnessSec > 86400 {
		s.UsageFreshnessSec = 0
	}
	switch strings.ToLower(strings.TrimSpace(s.AgyStorageMode)) {
	case "auto", "file", "keyring":
		s.AgyStorageMode = strings.ToLower(strings.TrimSpace(s.AgyStorageMode))
	default:
		s.AgyStorageMode = d.AgyStorageMode
	}
	if s.RotateThreshold <= 0 || s.RotateThreshold >= 100 {
		s.RotateThreshold = d.RotateThreshold
	}
	if s.MinBackupQuota <= 0 || s.MinBackupQuota > 100 {
		s.MinBackupQuota = d.MinBackupQuota
	}
	if s.BackupRetention <= 0 {
		s.BackupRetention = d.BackupRetention
	}
	return s
}

// Normalize applies defaults to zero/invalid fields and applies env overrides.
func (s Settings) Normalize() Settings {
	s = s.NormalizeStored()
	if envTruthy(os.Getenv("NO_COLOR")) {
		s.NoColor = true
	}
	if envTruthy(os.Getenv("SUBHOP_NO_UPDATE_CHECK")) || envTruthy(os.Getenv("DO_NOT_TRACK")) {
		s.NoUpdateCheck = true
	}
	if mode := strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_AGY_STORAGE"))); mode == "auto" || mode == "file" || mode == "keyring" {
		s.AgyStorageMode = mode
	}
	if envTruthy(os.Getenv("SUBHOP_AUTO_RELOAD")) {
		s.AutoReload = true
	}
	return s
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// LoadSettingsStored reads Settings from path without applying transient env overrides.
func LoadSettingsStored(path string) (Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultSettings().NormalizeStored(), nil
		}
		return Settings{}, fmt.Errorf("read settings: %w", err)
	}
	s := DefaultSettings()
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, fmt.Errorf("parse settings: %w", err)
	}
	return s.NormalizeStored(), nil
}

// LoadSettings reads Settings from path, returning DefaultSettings if absent.
func LoadSettings(path string) (Settings, error) {
	s, err := LoadSettingsStored(path)
	if err != nil {
		return Settings{}, err
	}
	return s.Normalize(), nil
}

// SaveSettings atomically persists Settings to path with 0600 permissions.
func SaveSettings(path string, s Settings) error {
	s = s.NormalizeStored()
	if err := EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("ensure settings dir: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("settings path %s is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat settings path: %w", err)
	}
	encoded, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}
	encoded = append(encoded, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp settings: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(PrivateFileMode()); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp settings: %w", err)
		}
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp settings: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp settings: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp settings: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename settings: %w", err)
	}
	success = true
	return nil
}
