package codex

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/atbe/subhop/internal/store"
)

const (
	ProviderName   = "codex"
	KeyringService = "Codex Auth"

	storageModeFile      = "file"
	storageModeKeyring   = "keyring"
	storageModeAuto      = "auto"
	storageModeEphemeral = "ephemeral"
)

// CodexPaths holds resolved filesystem and OS keyring locations for OpenAI Codex CLI.
type CodexPaths struct {
	CodexHome      string
	AuthFile       string
	AuthLockFile   string
	ConfigFile     string
	KeyringService string
	KeyringAccount string
	StorageMode    string
}

// ResolveCodexPaths resolves Codex CLI paths from CODEX_HOME (or ~/.codex) and
// computes the canonical OS keyring account key matching Codex CLI's storage.rs.
func ResolveCodexPaths(home string, envLookup func(string) (string, bool)) CodexPaths {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	codexHome := ""
	if v, ok := envLookup("CODEX_HOME"); ok {
		codexHome = expandTildePath(home, strings.TrimSpace(v))
	}
	if codexHome == "" {
		codexHome = filepath.Join(home, ".codex")
	}
	codexHome = filepath.Clean(codexHome)
	cfgFile := filepath.Join(codexHome, "config.toml")

	return CodexPaths{
		CodexHome:      codexHome,
		AuthFile:       filepath.Join(codexHome, "auth.json"),
		AuthLockFile:   filepath.Join(codexHome, "auth.lock"),
		ConfigFile:     cfgFile,
		KeyringService: KeyringService,
		KeyringAccount: ComputeKeyringAccount(codexHome),
		StorageMode:    readStorageMode(cfgFile),
	}
}

// ComputeKeyringAccount computes Codex CLI's canonical keyring username for codexHome:
// "cli|" + first 16 hex chars of SHA-256(canonical(codexHome)).
func ComputeKeyringAccount(codexHome string) string {
	canonical := filepath.Clean(codexHome)
	if resolved, err := filepath.EvalSymlinks(canonical); err == nil && strings.TrimSpace(resolved) != "" {
		canonical = resolved
	}
	sum := sha256.Sum256([]byte(canonical))
	hexStr := hex.EncodeToString(sum[:])
	return "cli|" + hexStr[:16]
}

func expandTildePath(home, p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}

// readStorageMode extracts top-level cli_auth_credentials_store from config.toml
// without external TOML dependencies. Defaults to "file" when absent or unknown.
func readStorageMode(configFile string) string {
	data, err := store.ReadFileNoFollow(configFile, 1<<20)
	if err != nil {
		return storageModeFile
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	inTopLevel := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inTopLevel = false
			continue
		}
		if !inTopLevel {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) != "cli_auth_credentials_store" {
			continue
		}
		// Strip inline comments outside quotes.
		v = stripTOMLInlineComment(strings.TrimSpace(v))
		v = strings.Trim(v, `"'`)
		switch strings.ToLower(strings.TrimSpace(v)) {
		case storageModeFile:
			return storageModeFile
		case storageModeKeyring:
			return storageModeKeyring
		case storageModeAuto:
			return storageModeAuto
		case storageModeEphemeral:
			return storageModeEphemeral
		}
	}
	return storageModeFile
}

func stripTOMLInlineComment(v string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			return strings.TrimSpace(v[:i])
		}
	}
	return strings.TrimSpace(v)
}
