package claude

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ProviderName is the canonical provider identifier for Claude Code.
	ProviderName = "claude"

	defaultKeychainService       = "Claude Code-credentials"
	defaultAPIKeyKeychainService = "Claude Code"
)

// ClaudePaths holds resolved filesystem and Keychain locations for Claude Code.
type ClaudePaths struct {
	Home                  string
	ConfigHome            string
	SecureDir             string
	CredentialsFile       string
	GlobalConfig          string
	SettingsFile          string
	APIKeyHelperScript    string
	APIKeyHelperKeyFile   string
	KeychainService       string
	APIKeyKeychainService string
	KeychainAccount       string
	CustomConfigDir       bool
}

// ResolveClaudePaths resolves Claude Code paths from home and envLookup.
//
// Resolution rules:
//   - ConfigHome: CLAUDE_CONFIG_DIR if non-empty, else ~/.claude.
//   - SecureDir: if CLAUDE_SECURESTORAGE_CONFIG_DIR is defined, uses its value
//     (or ~/.claude when defined-but-empty); otherwise uses ConfigHome.
//   - CredentialsFile: <SecureDir>/.credentials.json.
//   - GlobalConfig: <ConfigHome>/.config.json when it exists as a regular
//     non-empty file (or as an empty regular file when .claude.json is absent);
//     otherwise (CLAUDE_CONFIG_DIR || $HOME)/.claude.json.
//   - KeychainService: "Claude Code-credentials" by default, or with an 8-hex
//     SHA-256 suffix when CLAUDE_CONFIG_DIR or CLAUDE_SECURESTORAGE_CONFIG_DIR
//     specifies a non-empty custom directory.
func ResolveClaudePaths(home string, envLookup func(string) (string, bool)) ClaudePaths {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	home = filepath.Clean(home)
	defaultClaudeDir := filepath.Join(home, ".claude")

	rawConfigDir, hasConfigDir := envLookup("CLAUDE_CONFIG_DIR")
	rawConfigDir = strings.TrimSpace(rawConfigDir)
	configHome := defaultClaudeDir
	if hasConfigDir && rawConfigDir != "" {
		configHome = filepath.Clean(expandTilde(home, rawConfigDir))
	}

	rawSecureDir, hasSecureDir := envLookup("CLAUDE_SECURESTORAGE_CONFIG_DIR")
	rawSecureDir = strings.TrimSpace(rawSecureDir)
	secureDir := configHome
	if hasSecureDir {
		if rawSecureDir == "" {
			secureDir = defaultClaudeDir
		} else {
			secureDir = filepath.Clean(expandTilde(home, rawSecureDir))
		}
	}

	globalDefault := filepath.Join(home, ".claude.json")
	if hasConfigDir && rawConfigDir != "" {
		globalDefault = filepath.Join(configHome, ".claude.json")
	}
	legacyConfig := filepath.Join(configHome, ".config.json")
	globalConfig := selectGlobalConfigPath(legacyConfig, globalDefault)

	keychainService := defaultKeychainService
	hashInput := ""
	if hasSecureDir && rawSecureDir != "" {
		hashInput = rawSecureDir
	} else if hasConfigDir && rawConfigDir != "" {
		hashInput = rawConfigDir
	}
	if hashInput != "" {
		sum := sha256.Sum256([]byte(hashInput))
		keychainService = defaultKeychainService + "-" + hex.EncodeToString(sum[:])[:8]
	}

	acctName, _ := envLookup("USER")
	if acctName == "" {
		acctName, _ = envLookup("USERNAME")
	}

	return ClaudePaths{
		Home:                  home,
		ConfigHome:            configHome,
		SecureDir:             secureDir,
		CredentialsFile:       filepath.Join(secureDir, ".credentials.json"),
		GlobalConfig:          globalConfig,
		SettingsFile:          filepath.Join(configHome, "settings.json"),
		APIKeyHelperScript:    filepath.Join(configHome, "subhop-api-key-helper.sh"),
		APIKeyHelperKeyFile:   filepath.Join(configHome, ".subhop-api-key"),
		KeychainService:       keychainService,
		APIKeyKeychainService: defaultAPIKeyKeychainService,
		KeychainAccount:       strings.TrimSpace(acctName),
		CustomConfigDir:       (hasConfigDir && rawConfigDir != "") || (hasSecureDir && rawSecureDir != ""),
	}
}

func selectGlobalConfigPath(legacyPath, defaultPath string) string {
	legacyInfo, legacyErr := os.Lstat(legacyPath)
	if legacyErr != nil || !legacyInfo.Mode().IsRegular() {
		return defaultPath
	}
	if legacyInfo.Size() > 0 {
		return legacyPath
	}
	// Empty legacy .config.json is only preferred if default .claude.json is absent.
	if _, err := os.Lstat(defaultPath); errors.Is(err, os.ErrNotExist) {
		return legacyPath
	}
	return defaultPath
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
