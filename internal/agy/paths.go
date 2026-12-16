package agy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// AgyPaths holds resolved filesystem locations for Antigravity CLI and Desktop.
// Generic Gemini CLI files (~/.gemini/oauth_creds.json, google_accounts.json)
// are intentionally excluded and never touched.
type AgyPaths struct {
	Home                string
	CLIDir              string
	CLITokenFile        string
	UnifiedCLITokenFile string
	UnifiedSessionFile  string
	SettingsFile        string
	InstallIDFile       string
	IDETokenFile        string
	JetskiTokenFile     string
	DefaultProjectFile  string
	SessionLockFile     string
	BypassMarkers       []string
	DesktopDataDir      string
}

// ResolveAgyPaths constructs Antigravity paths rooted at home (with optional
// SUBHOP_AGY_TOKEN_FILE override for isolated environments).
func ResolveAgyPaths(home, dataDir string) AgyPaths {
	home = filepath.Clean(home)
	cliDir := filepath.Join(home, ".gemini", "antigravity-cli")
	tokenFile := filepath.Join(cliDir, "antigravity-oauth-token")
	if override := strings.TrimSpace(os.Getenv("SUBHOP_AGY_TOKEN_FILE")); override != "" {
		tokenFile = filepath.Clean(override)
		cliDir = filepath.Dir(tokenFile)
	}
	return AgyPaths{
		Home:                home,
		CLIDir:              cliDir,
		CLITokenFile:        tokenFile,
		UnifiedCLITokenFile: tokenFile + "-unified",
		UnifiedSessionFile:  tokenFile + "-unified-session",
		SettingsFile:        filepath.Join(cliDir, "settings.json"),
		InstallIDFile:       filepath.Join(cliDir, "installation_id"),
		IDETokenFile:        filepath.Join(home, ".gemini", "antigravity", "antigravity-oauth-token"),
		JetskiTokenFile:     filepath.Join(home, ".gemini", "jetski-standalone-oauth-token"),
		DefaultProjectFile:  filepath.Join(cliDir, "cache", "default_project_id.txt"),
		SessionLockFile:     filepath.Join(dataDir, ".agy-session.lock"),
		BypassMarkers: []string{
			filepath.Join(home, ".gemini", "cache", "antigravity-keyring-unavailable"),
			filepath.Join(cliDir, "cache", "antigravity-keyring-unavailable"),
			filepath.Join(home, ".gemini", "antigravity", "cache", "antigravity-keyring-unavailable"),
		},
		DesktopDataDir: defaultDesktopDataDir(home),
	}
}

func defaultDesktopDataDir(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Antigravity")
	case "windows":
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "Antigravity")
		}
		return filepath.Join(home, "AppData", "Roaming", "Antigravity")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(xdg, "Antigravity")
		}
		return filepath.Join(home, ".config", "Antigravity")
	}
}

// ActiveBypassMarkers returns existing antigravity-keyring-unavailable marker paths.
func (p AgyPaths) ActiveBypassMarkers() []string {
	var found []string
	for _, m := range p.BypassMarkers {
		if _, err := os.Stat(m); err == nil {
			found = append(found, m)
		}
	}
	return found
}

// ExistingMirrorFiles returns optional mirror token files that already exist on disk.
func (p AgyPaths) ExistingMirrorFiles() []string {
	var out []string
	for _, candidate := range []string{p.IDETokenFile, p.JetskiTokenFile} {
		if candidate == "" || candidate == p.CLITokenFile {
			continue
		}
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() {
			out = append(out, candidate)
		}
	}
	return out
}
