package agy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/atbe/subhop/internal/store"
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
	// UnifiedSessionMarker is where agy v1.5.32+ looks for the unified session
	// marker; it ignores UnifiedSessionFile (the v1.5.31 location).
	UnifiedSessionMarker string
	SettingsFile         string
	OnboardingFile       string
	InstallIDFile        string
	IDETokenFile         string
	JetskiTokenFile      string
	DefaultProjectFile   string
	SessionLockFile      string
	BypassMarkers        []string
	DesktopDataDir       string
}

// ResolveAgyPaths constructs Antigravity paths rooted at home (with optional
// SUBHOP_AGY_TOKEN_FILE override for isolated environments).
func ResolveAgyPaths(home, dataDir string) AgyPaths {
	home = filepath.Clean(home)
	cliDir := filepath.Join(home, ".gemini", "antigravity-cli")
	tokenFile := filepath.Join(cliDir, "antigravity-oauth-token")
	unifiedMarker := filepath.Join(home, ".gemini", "antigravity-unified-session")
	if override := strings.TrimSpace(os.Getenv("SUBHOP_AGY_TOKEN_FILE")); override != "" {
		tokenFile = filepath.Clean(override)
		cliDir = filepath.Dir(tokenFile)
		if filepath.Base(cliDir) == "antigravity-cli" && filepath.Dir(cliDir) != cliDir {
			unifiedMarker = filepath.Join(filepath.Dir(cliDir), "antigravity-unified-session")
		} else {
			unifiedMarker = filepath.Join(cliDir, "antigravity-unified-session")
		}
	}
	return AgyPaths{
		Home:                 home,
		CLIDir:               cliDir,
		CLITokenFile:         tokenFile,
		UnifiedCLITokenFile:  tokenFile + "-unified",
		UnifiedSessionFile:   tokenFile + "-unified-session",
		UnifiedSessionMarker: unifiedMarker,
		SettingsFile:         filepath.Join(cliDir, "settings.json"),
		OnboardingFile:       filepath.Join(cliDir, "cache", "onboarding.json"),
		InstallIDFile:        filepath.Join(cliDir, "installation_id"),
		IDETokenFile:         filepath.Join(home, ".gemini", "antigravity", "antigravity-oauth-token"),
		JetskiTokenFile:      filepath.Join(home, ".gemini", "jetski-standalone-oauth-token"),
		DefaultProjectFile:   filepath.Join(cliDir, "cache", "default_project_id.txt"),
		SessionLockFile:      filepath.Join(dataDir, ".agy-session.lock"),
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

// UnifiedSessionFiles returns every configured unified session marker path.
// subhop writes and removes all of them so each agy version sees the same mode.
func (p AgyPaths) UnifiedSessionFiles() []string {
	var out []string
	for _, f := range []string{p.UnifiedSessionFile, p.UnifiedSessionMarker} {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		clean := filepath.Clean(f)
		dup := false
		for _, prev := range out {
			if filepath.Clean(prev) == clean {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, f)
		}
	}
	return out
}

// UnifiedSessionActive reports whether any unified session marker exists,
// refusing symlinked markers.
func (p AgyPaths) UnifiedSessionActive() (bool, error) {
	active := false
	for _, f := range p.UnifiedSessionFiles() {
		if err := store.CheckRegularOrAbsent(f); err != nil {
			return false, err
		}
		if _, err := os.Lstat(f); err == nil {
			active = true
		}
	}
	return active, nil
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
