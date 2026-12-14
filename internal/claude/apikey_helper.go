package claude

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	// defaultAPIKeyHelperSettle is the brief window waited after newly installing
	// or updating settings.json's apiKeyHelper and BEFORE stripping live OAuth
	// credentials so running Claude Code sessions hot-reload settings.json first
	// and never observe a transient "Not logged in" gap.
	defaultAPIKeyHelperSettle = 3 * time.Second

	apiKeyHelperTagLen = 12
)

// apiKeyHelperState describes the current state of <ConfigHome>/settings.json
// with respect to subhop's managed apiKeyHelper hook.
type apiKeyHelperState struct {
	Existed       bool
	RawBytes      []byte
	Perm          os.FileMode
	Symlink       bool
	Corrupt       bool
	HasKey        bool
	CurrentCmd    string
	OwnedBySubhop bool
	Foreign       bool
}

// shellSingleQuote wraps s in POSIX single quotes so paths containing spaces,
// quotes, or shell metacharacters are safe inside /bin/sh scripts and commands.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isHexToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return true
}

// apiKeyHelperCommand builds the settings.json "apiKeyHelper" command string.
// Including a short SHA-256 fingerprint suffix busts Claude Code's in-process
// apiKeyHelper output cache whenever switching between two API-key accounts.
func apiKeyHelperCommand(scriptPath, fingerprint string) string {
	tag := strings.TrimSpace(fingerprint)
	if len(tag) > apiKeyHelperTagLen {
		tag = tag[:apiKeyHelperTagLen]
	}
	quoted := shellSingleQuote(scriptPath)
	if tag == "" {
		return quoted
	}
	return quoted + " " + tag
}

// isSubhopAPIKeyHelper reports whether cmd is a settings.json apiKeyHelper
// command installed by subhop for scriptPath. Any user-configured or third-party
// helper command returns false so subhop never overwrites or removes it.
func isSubhopAPIKeyHelper(cmd, scriptPath string) bool {
	cmd = strings.TrimSpace(cmd)
	scriptPath = strings.TrimSpace(scriptPath)
	if cmd == "" || scriptPath == "" {
		return false
	}
	for _, prefix := range []string{shellSingleQuote(scriptPath), scriptPath} {
		if cmd == prefix {
			return true
		}
		if strings.HasPrefix(cmd, prefix+" ") {
			rest := strings.TrimSpace(cmd[len(prefix):])
			if isHexToken(rest) {
				return true
			}
		}
	}
	return false
}

// buildAPIKeyHelperScript returns the POSIX shell script executed by Claude Code's
// apiKeyHelper hook. On macOS default profiles with Keychain available it reads the
// "Claude Code" Keychain item directly (no plaintext key file on disk); on Linux
// and custom CLAUDE_CONFIG_DIR profiles it reads the 0600 key file.
func buildAPIKeyHelperScript(useKeychain bool, cp ClaudePaths) []byte {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# Managed by subhop - do not edit.\n")
	if useKeychain {
		b.WriteString("exec /usr/bin/security find-generic-password -s ")
		b.WriteString(shellSingleQuote(cp.APIKeyKeychainService))
		if acct := strings.TrimSpace(cp.KeychainAccount); acct != "" {
			b.WriteString(" -a ")
			b.WriteString(shellSingleQuote(acct))
		}
		b.WriteString(" -w\n")
	} else {
		b.WriteString("exec cat ")
		b.WriteString(shellSingleQuote(cp.APIKeyHelperKeyFile))
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// readAPIKeyHelperState inspects <ConfigHome>/settings.json without modifying it.
func readAPIKeyHelperState(settingsPath, scriptPath string) apiKeyHelperState {
	st := apiKeyHelperState{Perm: 0o600}
	if info, err := os.Lstat(settingsPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			st.Existed = true
			st.Symlink = true
			return st
		}
		if !info.Mode().IsRegular() {
			st.Existed = true
			st.Corrupt = true
			return st
		}
		if perm := info.Mode().Perm(); perm != 0 {
			st.Perm = perm
		}
	}
	raw, ok, err := readFileIfPresent(settingsPath)
	if err != nil {
		st.Existed = true
		st.Corrupt = true
		return st
	}
	if !ok {
		return st
	}
	st.Existed = true
	st.RawBytes = raw

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return st
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		st.Corrupt = true
		return st
	}
	rawHelper, exists := top["apiKeyHelper"]
	if !exists {
		return st
	}
	trimmedVal := bytes.TrimSpace(rawHelper)
	if len(trimmedVal) == 0 || string(trimmedVal) == "null" {
		return st
	}
	var cmd string
	if err := json.Unmarshal(trimmedVal, &cmd); err != nil {
		// Non-string value owned by the user; treat as foreign so we never clobber it.
		st.HasKey = true
		st.Foreign = true
		return st
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return st
	}
	st.HasKey = true
	st.CurrentCmd = cmd
	if isSubhopAPIKeyHelper(cmd, scriptPath) {
		st.OwnedBySubhop = true
	} else {
		st.Foreign = true
	}
	return st
}

// extractSettingsAPIKeyHelper extracts the top-level "apiKeyHelper" string from
// a Claude settings.json document.
func extractSettingsAPIKeyHelper(docBytes []byte) (string, bool, error) {
	trimmed := bytes.TrimSpace(docBytes)
	if len(trimmed) == 0 {
		return "", false, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return "", false, err
	}
	if top == nil {
		return "", false, fmt.Errorf("expected JSON object, got null")
	}
	raw, ok := top["apiKeyHelper"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return "", false, nil
	}
	var cmd string
	if err := json.Unmarshal(raw, &cmd); err != nil {
		return "", true, err
	}
	return strings.TrimSpace(cmd), true, nil
}

// mergeSettingsAPIKeyHelper replaces or deletes ONLY the "apiKeyHelper" key in
// existingDoc, preserving all other Claude settings keys (hooks, permissions,
// plugins, env, statusLine, etc.).
func mergeSettingsAPIKeyHelper(existingDoc []byte, cmd string) ([]byte, bool, error) {
	top, err := parseGlobalConfigObject(existingDoc)
	if err != nil {
		return nil, false, fmt.Errorf("parse settings.json: %w", err)
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		delete(top, "apiKeyHelper")
	} else {
		encoded, err := json.Marshal(cmd)
		if err != nil {
			return nil, false, fmt.Errorf("encode apiKeyHelper: %w", err)
		}
		top["apiKeyHelper"] = encoded
	}
	encoded, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("encode settings.json: %w", err)
	}
	return append(encoded, '\n'), len(top) == 0, nil
}

// helperArtifactsMatch verifies that subhop's apiKeyHelper script and backing
// key file exist as regular files with strict permissions and expected content
// (and that no stale plaintext key file remains when macOS Keychain mode is active).
func helperArtifactsMatch(cp ClaudePaths, useKeychain bool, expectedKey string) (bool, string) {
	scriptInfo, err := os.Lstat(cp.APIKeyHelperScript)
	if err != nil {
		return false, "apiKeyHelper script is missing"
	}
	if !scriptInfo.Mode().IsRegular() {
		return false, "apiKeyHelper script is not a regular file"
	}
	scriptPerm := scriptInfo.Mode().Perm()
	if scriptPerm&0o077 != 0 || scriptPerm&0o100 == 0 {
		return false, fmt.Sprintf("apiKeyHelper script has mode %04o (want 0700)", scriptPerm)
	}
	scriptBytes, ok, err := readFileIfPresent(cp.APIKeyHelperScript)
	if err != nil || !ok {
		return false, "apiKeyHelper script is unreadable"
	}
	wantScript := buildAPIKeyHelperScript(useKeychain, cp)
	if !bytes.Equal(scriptBytes, wantScript) {
		return false, "apiKeyHelper script content drifted"
	}

	if useKeychain {
		if _, err := os.Lstat(cp.APIKeyHelperKeyFile); err == nil {
			return false, "stale plaintext apiKeyHelper key file exists in Keychain mode"
		}
		return true, ""
	}

	keyInfo, err := os.Lstat(cp.APIKeyHelperKeyFile)
	if err != nil {
		return false, "apiKeyHelper key file is missing"
	}
	if !keyInfo.Mode().IsRegular() {
		return false, "apiKeyHelper key file is not a regular file"
	}
	keyPerm := keyInfo.Mode().Perm()
	if keyPerm&0o077 != 0 {
		return false, fmt.Sprintf("apiKeyHelper key file has mode %04o (want 0600)", keyPerm)
	}
	keyBytes, ok, err := readFileIfPresent(cp.APIKeyHelperKeyFile)
	if err != nil || !ok {
		return false, "apiKeyHelper key file is unreadable"
	}
	if strings.TrimSpace(string(keyBytes)) != strings.TrimSpace(expectedKey) {
		return false, "apiKeyHelper key file content does not match active API key"
	}
	return true, ""
}
