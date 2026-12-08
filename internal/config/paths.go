package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Paths holds resolved filesystem paths for cliswap state and locks.
type Paths struct {
	Home          string
	DataDir       string
	ConfigFile    string
	EncryptionKey string
	RegistryFile  string
	UsageCache    string
	ToolLock      string
	UsageLock     string
	JournalFile   string
	AccountsDir   string
	BackupsDir    string
	SessionsDir   string
}

// ResolvePaths resolves cliswap paths from the current process environment.
func ResolvePaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return Paths{}, errors.New("cannot determine user home directory")
	}
	dataDir := strings.TrimSpace(os.Getenv("CLISWAP_HOME"))
	if dataDir != "" {
		dataDir = expandTilde(home, dataDir)
	} else {
		dataDir = defaultDataDir(home)
	}
	return ResolvePathsFor(home, dataDir), nil
}

// ResolvePathsFor constructs Paths anchored to explicit home and dataDir locations.
func ResolvePathsFor(home, dataDir string) Paths {
	home = filepath.Clean(home)
	dataDir = filepath.Clean(dataDir)
	return Paths{
		Home:          home,
		DataDir:       dataDir,
		ConfigFile:    filepath.Join(dataDir, "config.json"),
		EncryptionKey: filepath.Join(dataDir, "encryption.key"),
		RegistryFile:  filepath.Join(dataDir, "registry.json"),
		UsageCache:    filepath.Join(dataDir, "usage-cache.json"),
		ToolLock:      filepath.Join(dataDir, ".cliswap.lock"),
		UsageLock:     filepath.Join(dataDir, ".usage-cache.lock"),
		JournalFile:   filepath.Join(dataDir, ".journal.json"),
		AccountsDir:   filepath.Join(dataDir, "accounts"),
		BackupsDir:    filepath.Join(dataDir, "backups"),
		SessionsDir:   filepath.Join(dataDir, "sessions"),
	}
}

func defaultDataDir(home string) string {
	switch runtime.GOOS {
	case "darwin":
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			p := expandTilde(home, xdg)
			if filepath.IsAbs(p) {
				return filepath.Join(p, "cliswap")
			}
		}
		return filepath.Join(home, "Library", "Application Support", "cliswap")
	case "windows":
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "cliswap")
		}
		return filepath.Join(home, "AppData", "Roaming", "cliswap")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			p := expandTilde(home, xdg)
			if filepath.IsAbs(p) {
				return filepath.Join(p, "cliswap")
			}
		}
		return filepath.Join(home, ".config", "cliswap")
	}
}

func expandTilde(home, p string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}

// PrivateDirMode returns 0700 on Unix systems.
func PrivateDirMode() os.FileMode {
	return 0o700
}

// PrivateFileMode returns 0600 on Unix systems.
func PrivateFileMode() os.FileMode {
	return 0o600
}

// EnsurePrivateDir creates dir (and parents) with strict 0700 permissions.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, PrivateDirMode()); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return os.Chmod(dir, PrivateDirMode())
	}
	return nil
}
