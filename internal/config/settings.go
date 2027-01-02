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
	SchemaVersion          int    `json:"schema_version"`
	DefaultProvider        string `json:"default_provider,omitempty"`
	DefaultStrategy        string `json:"default_strategy,omitempty"`
	TUILayout              string `json:"tui_layout,omitempty"`
	TUITab                 string `json:"tui_tab,omitempty"`
	TUISort                string `json:"tui_sort,omitempty"`
	WarnPct                int    `json:"warn_pct,omitempty"`
	UsageFreshnessSec      int    `json:"usage_freshness_sec,omitempty"`
	EncryptSnapshots       bool   `json:"encrypt_snapshots"`
	NoColor                bool   `json:"no_color,omitempty"`
	NoUpdateCheck          bool   `json:"no_update_check,omitempty"`
	AgyStorageMode         string `json:"agy_storage_mode,omitempty"`
	AgyDesktopSync         bool   `json:"agy_desktop_sync,omitempty"`
	ClaudeAutoApproveMoves bool   `json:"claude_auto_approve_moves"`
	AutoReload             bool   `json:"auto_reload,omitempty"`
	ShareHistoryOnRun      bool   `json:"share_history_on_run"`
	RotateThreshold        int    `json:"rotate_threshold_pct"`
	MinBackupQuota         int    `json:"min_backup_quota_pct"`
	BackupRetention        int    `json:"backup_retention"`
	AutoFailover           bool   `json:"auto_failover,omitempty"`
	AutoProviders          string `json:"auto_providers,omitempty"`
	AutoStrategy           string `json:"auto_strategy,omitempty"`
	AutoBucket             string `json:"auto_bucket,omitempty"`
	AutoTriggerPct         int    `json:"auto_trigger_pct"`
	AutoMinPct             int    `json:"auto_min_pct"`
	AutoMinGainPct         int    `json:"auto_min_gain_pct"`
	AutoCooldownSec        int    `json:"auto_cooldown_sec"`
	AutoMaxSwitchesPerHour int    `json:"auto_max_switches_per_hour"`
	AutoIntervalSec        int    `json:"auto_interval_sec"`
	AutoFailoverReload     bool   `json:"auto_failover_reload"`
	AutoIncludeAPIKey      bool   `json:"auto_include_api_key,omitempty"`
	AutoInclude3P          bool   `json:"auto_include_3p,omitempty"`
}

// DefaultSettings returns safe baseline settings.
func DefaultSettings() Settings {
	return Settings{
		SchemaVersion:          CurrentSettingsSchema,
		EncryptSnapshots:       true,
		AgyStorageMode:         "auto",
		AgyDesktopSync:         false,
		ClaudeAutoApproveMoves: true,
		ShareHistoryOnRun:      true,
		RotateThreshold:        10,
		MinBackupQuota:         25,
		BackupRetention:        5,
		AutoFailover:           false,
		AutoTriggerPct:         1,
		AutoMinPct:             5,
		AutoMinGainPct:         5,
		AutoCooldownSec:        300,
		AutoMaxSwitchesPerHour: 6,
		AutoIntervalSec:        60,
		AutoFailoverReload:     true,
	}
}

// NormalizeStored applies defaults to zero/invalid fields without baking transient env vars.
func (s Settings) NormalizeStored() Settings {
	d := DefaultSettings()
	if s.SchemaVersion <= 0 {
		s.SchemaVersion = d.SchemaVersion
	}
	switch strings.ToLower(strings.TrimSpace(s.DefaultProvider)) {
	case "claude", "agy", "codex", "grok":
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
	switch strings.ToLower(strings.TrimSpace(s.TUILayout)) {
	case "matrix", "table", "split", "cards", "classic":
		s.TUILayout = strings.ToLower(strings.TrimSpace(s.TUILayout))
	default:
		s.TUILayout = ""
	}
	switch strings.ToLower(strings.TrimSpace(s.TUITab)) {
	case "all", "claude", "agy", "codex", "grok":
		s.TUITab = strings.ToLower(strings.TrimSpace(s.TUITab))
	default:
		s.TUITab = ""
	}
	switch strings.ToLower(strings.TrimSpace(s.TUISort)) {
	case "headroom", "reset":
		s.TUISort = strings.ToLower(strings.TrimSpace(s.TUISort))
	default:
		s.TUISort = ""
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
	s.AutoProviders = normalizeProviderList(s.AutoProviders)
	switch strings.ToLower(strings.TrimSpace(s.AutoStrategy)) {
	case "most-headroom", "weekly-first", "5h-first", "priority-weekly-first":
		s.AutoStrategy = strings.ToLower(strings.TrimSpace(s.AutoStrategy))
	default:
		s.AutoStrategy = ""
	}
	s.AutoBucket = strings.ToLower(strings.TrimSpace(s.AutoBucket))
	if s.AutoTriggerPct < 0 || s.AutoTriggerPct > 99 {
		s.AutoTriggerPct = d.AutoTriggerPct
	}
	if s.AutoMinPct <= 0 || s.AutoMinPct > 100 {
		s.AutoMinPct = d.AutoMinPct
	}
	if s.AutoMinGainPct <= 0 || s.AutoMinGainPct > 100 {
		s.AutoMinGainPct = d.AutoMinGainPct
	}
	if s.AutoCooldownSec < 30 || s.AutoCooldownSec > 86400 {
		s.AutoCooldownSec = d.AutoCooldownSec
	}
	if s.AutoMaxSwitchesPerHour < 1 || s.AutoMaxSwitchesPerHour > 60 {
		s.AutoMaxSwitchesPerHour = d.AutoMaxSwitchesPerHour
	}
	if s.AutoIntervalSec < 15 || s.AutoIntervalSec > 3600 {
		s.AutoIntervalSec = d.AutoIntervalSec
	}
	return s
}

func normalizeProviderList(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	seen := make(map[string]bool, 4)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		switch p {
		case "claude", "agy", "codex", "grok":
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return strings.Join(out, ",")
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
	if envTruthy(os.Getenv("SUBHOP_AUTO_DISABLE")) {
		s.AutoFailover = false
	}
	if v, ok := envBool(os.Getenv("SUBHOP_CLAUDE_AUTO_APPROVE_MOVES")); ok {
		s.ClaudeAutoApproveMoves = v
	}
	if v, ok := envBool(os.Getenv("SUBHOP_AUTO_INCLUDE_API_KEY")); ok {
		s.AutoIncludeAPIKey = v
	}
	if v, ok := envBool(os.Getenv("SUBHOP_AUTO_INCLUDE_3P")); ok {
		s.AutoInclude3P = v
	}
	if layout := strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_LAYOUT"))); layout != "" {
		switch layout {
		case "matrix", "table", "split", "cards", "classic":
			s.TUILayout = layout
		case "default":
			s.TUILayout = ""
		}
	}
	if tab := strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_TUI_TAB"))); tab != "" {
		switch tab {
		case "all", "claude", "agy", "codex", "grok":
			s.TUITab = tab
		case "default", "none", "unset":
			s.TUITab = ""
		}
	}
	if sortMode := strings.ToLower(strings.TrimSpace(os.Getenv("SUBHOP_TUI_SORT"))); sortMode != "" {
		switch sortMode {
		case "headroom", "reset":
			s.TUISort = sortMode
		case "default", "none", "unset":
			s.TUISort = ""
		}
	}
	return s
}

func envTruthy(v string) bool {
	b, ok := envBool(v)
	return ok && b
}

func envBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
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
